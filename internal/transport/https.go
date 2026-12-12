package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bvesroy/ciphy/internal/androiddns"
	"github.com/Bvesroy/ciphy/internal/core"
)

const (
	httpsFramePath  = "/api/v1/transport/frame"
	httpsPollPath   = "/api/v1/transport/poll"
	httpsHealthPath = "/healthz"

	// httpsPollTimeout is the server-side long-poll hold time sent to the
	// poll endpoint. The default client timeout is set slightly above it so a
	// normal 204 (no frame) response is not mistaken for a client timeout.
	httpsPollTimeout = 25 * time.Second

	httpsHealthTimeout = 10 * time.Second
	httpsBodySnippet   = 512
)

var errHTTPSConnClosed = errors.New("https transport: connection closed")

// HTTPSTransport is a REST/long-poll transport: frames are POSTed to
// {base}/api/v1/transport/frame and received by long-polling
// {base}/api/v1/transport/poll. It is stateless per connection apart from the
// last-connected base URL remembered for Health (Health has no endpoint arg).
type HTTPSTransport struct {
	Token  string
	Client *http.Client

	mu        sync.Mutex
	lastBase  string
	lastToken string
}

// NewHTTPSTransport returns an HTTPS transport using token as the default
// bearer token. Per-connection tokens in Endpoint.Metadata["token"] override it.
func NewHTTPSTransport(token string) *HTTPSTransport {
	return &HTTPSTransport{
		Token: token,
		Client: &http.Client{
			Timeout: httpsPollTimeout + 10*time.Second,
		},
	}
}

func (t *HTTPSTransport) Name() string { return "https" }

// Start is a no-op: the transport holds no listening sockets or goroutines.
// Idempotent.
func (t *HTTPSTransport) Start(_ context.Context) error { return nil }

// Stop is a no-op success. Idempotent.
func (t *HTTPSTransport) Stop(_ context.Context) error { return nil }

func (t *HTTPSTransport) client() *http.Client {
	if t.Client != nil {
		return t.Client
	}
	return &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, DialContext: androiddns.DialContext,
		ForceAttemptHTTP2: true,
	}}
}

// Connect validates target.Address as an https base URL (http only when
// Metadata["allow_insecure"] == "1") and returns a connection bound to it.
// It performs no network I/O.
func (t *HTTPSTransport) Connect(ctx context.Context, target Endpoint) (Connection, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("https transport: connect: %w", err)
	}
	address := strings.TrimSpace(target.Address)
	if address == "" {
		return nil, fmt.Errorf("https transport: connect: address required: %w", core.ErrValidation)
	}
	u, err := url.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("https transport: connect: parse address %q: %w: %w", address, core.ErrValidation, err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if target.Metadata["allow_insecure"] != "1" && !isLoopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("https transport: connect: address %q must use https (set metadata allow_insecure=1, or use a loopback host, to permit http): %w", address, core.ErrValidation)
		}
	default:
		return nil, fmt.Errorf("https transport: connect: address %q has unsupported scheme %q, want https: %w", address, u.Scheme, core.ErrValidation)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("https transport: connect: address %q has no host: %w", address, core.ErrValidation)
	}
	base := u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/")

	token := target.Metadata["token"]
	if token == "" {
		token = t.Token
	}

	t.mu.Lock()
	t.lastBase = base
	t.lastToken = token
	t.mu.Unlock()

	return &httpsConn{
		transport: t,
		endpoint:  cloneEndpoint(target),
		base:      base,
		token:     token,
	}, nil
}

// Send delivers data over conn (which must be an *httpsConn from Connect).
func (t *HTTPSTransport) Send(ctx context.Context, conn Connection, data []byte) error {
	c, ok := conn.(*httpsConn)
	if !ok {
		return fmt.Errorf("https transport: send: connection is %T, want *httpsConn: %w", conn, core.ErrValidation)
	}
	return c.Send(ctx, data)
}

// Health probes GET {lastBase}/healthz. Before any Connect it reports
// unhealthy with detail "no endpoint connected yet".
func (t *HTTPSTransport) Health(ctx context.Context) HealthStatus {
	t.mu.Lock()
	base, token := t.lastBase, t.lastToken
	t.mu.Unlock()

	if base == "" {
		return HealthStatus{
			Healthy:   false,
			Detail:    "no endpoint connected yet",
			CheckedAt: time.Now(),
		}
	}

	hctx, cancel := context.WithTimeout(ctx, httpsHealthTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(hctx, http.MethodGet, base+httpsHealthPath, nil)
	if err != nil {
		return HealthStatus{Healthy: false, Detail: err.Error(), CheckedAt: time.Now()}
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	start := time.Now()
	resp, err := t.client().Do(req)
	latency := time.Since(start)
	if err != nil {
		return HealthStatus{
			Healthy:   false,
			Latency:   latency,
			Detail:    fmt.Sprintf("healthz request failed: %v", err),
			CheckedAt: time.Now(),
		}
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return HealthStatus{
			Healthy:   false,
			Latency:   latency,
			Detail:    fmt.Sprintf("healthz: unexpected status %s: %s", resp.Status, httpsSnippet(resp.Body)),
			CheckedAt: time.Now(),
		}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return HealthStatus{
		Healthy:   true,
		Latency:   latency,
		CheckedAt: time.Now(),
	}
}

// httpsConn is one REST/long-poll channel to a base URL.
type httpsConn struct {
	transport *HTTPSTransport
	endpoint  Endpoint
	base      string
	token     string
	closed    atomic.Bool
}

// Send POSTs a single frame to {base}/api/v1/transport/frame. Status 200 or
// 202 is success; anything else is an error carrying status and a body snippet.
func (c *httpsConn) Send(ctx context.Context, data []byte) error {
	if c.closed.Load() {
		return errHTTPSConnClosed
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("https transport: send: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+httpsFramePath, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("https transport: send: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.transport.client().Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("https transport: send: %w", ctxErr)
		}
		return fmt.Errorf("https transport: send: POST %s: %w", c.base+httpsFramePath, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("https transport: send: POST %s: unexpected status %s: %s",
			c.base+httpsFramePath, resp.Status, httpsSnippet(resp.Body))
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// Recv long-polls {base}/api/v1/transport/poll?timeout=25s until a frame
// arrives (200, body returned), the server answers 204 No Content (retry),
// ctx is done, or the connection is closed.
func (c *httpsConn) Recv(ctx context.Context) ([]byte, error) {
	pollURL := c.base + httpsPollPath + "?timeout=25s"
	for {
		if c.closed.Load() {
			return nil, errHTTPSConnClosed
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("https transport: recv: %w", err)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
		if err != nil {
			return nil, fmt.Errorf("https transport: recv: build request: %w", err)
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}

		resp, err := c.transport.client().Do(req)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, fmt.Errorf("https transport: recv: %w", ctxErr)
			}
			return nil, fmt.Errorf("https transport: recv: GET %s: %w", pollURL, err)
		}

		switch resp.StatusCode {
		case http.StatusOK:
			body, rerr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if rerr != nil {
				return nil, fmt.Errorf("https transport: recv: read body: %w", rerr)
			}
			return unwrapHTTPSFrame(body), nil
		case http.StatusNoContent:
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			// No frame yet: poll again. Brief pause so a server that
			// answers 204 immediately cannot spin this loop hot.
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("https transport: recv: %w", ctx.Err())
			case <-time.After(100 * time.Millisecond):
			}
		default:
			snippet := httpsSnippet(resp.Body)
			_ = resp.Body.Close()
			return nil, fmt.Errorf("https transport: recv: GET %s: unexpected status %s: %s", pollURL, resp.Status, snippet)
		}
	}
}

// unwrapHTTPSFrame accepts both poll payload shapes: a raw frame (the
// Ciphy server's /transport/poll returns frames verbatim) and a JSON
// envelope {"frames":["<b64>",...]} / {"data":"<b64>"} (some relays wrap).
// A raw frame that is itself a core.Event JSON has no data/frames keys and
// is returned unchanged.
func unwrapHTTPSFrame(body []byte) []byte {
	var env struct {
		Data   string   `json:"data"`
		Frames []string `json:"frames"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return body
	}
	candidate := ""
	if len(env.Frames) > 0 {
		candidate = env.Frames[0]
	} else if env.Data != "" {
		candidate = env.Data
	}
	if candidate == "" {
		return body
	}
	if decoded, err := base64.StdEncoding.DecodeString(candidate); err == nil {
		return decoded
	}
	return body
}

// Close marks the connection closed. Idempotent; in-flight Recv observes it on
// its next loop iteration (an in-progress poll still respects ctx).
func (c *httpsConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *httpsConn) Remote() Endpoint { return cloneEndpoint(c.endpoint) }

// httpsSnippet reads up to httpsBodySnippet bytes for error messages.
func httpsSnippet(body io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(body, httpsBodySnippet))
	return strings.TrimSpace(string(b))
}

// cloneEndpoint deep-copies an Endpoint (shared with websocket_transport.go).
func cloneEndpoint(e Endpoint) Endpoint {
	out := Endpoint{Address: e.Address}
	if e.Metadata != nil {
		out.Metadata = make(map[string]string, len(e.Metadata))
		for k, v := range e.Metadata {
			out.Metadata[k] = v
		}
	}
	return out
}

// isLoopbackHost reports whether host is a loopback name/IP. Plain HTTP to
// loopback is allowed for local development and tests; it never leaves the
// machine, so it does not weaken remote transport security.
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
