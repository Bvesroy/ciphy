package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bvesroy/ciphy/internal/androiddns"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/gorilla/websocket"
)

const websocketHandshakeTimeout = 15 * time.Second

var errWebSocketConnClosed = errors.New("websocket transport: connection closed")

// WebSocketTransport dials ws/wss endpoints with gorilla/websocket. A single
// pump goroutine per connection reads frames into an internal queue, so Recv
// can honor ctx cancellation with a select instead of blocking the caller in
// ReadMessage (and a cancelled Recv never orphans a second concurrent reader,
// which gorilla forbids, nor discards a frame that raced the cancellation).
type WebSocketTransport struct {
	Dialer *websocket.Dialer

	mu   sync.Mutex
	last *websocketConn
}

// NewWebSocketTransport returns a WebSocket transport whose dialer uses a 15s
// handshake timeout.
func NewWebSocketTransport() *WebSocketTransport {
	return &WebSocketTransport{
		Dialer: &websocket.Dialer{HandshakeTimeout: websocketHandshakeTimeout, NetDialContext: androiddns.DialContext},
	}
}

func (t *WebSocketTransport) Name() string { return "websocket" }

// Start is a no-op: connections are dialed on demand. Idempotent.
func (t *WebSocketTransport) Start(_ context.Context) error { return nil }

// Stop is a no-op success. Idempotent.
func (t *WebSocketTransport) Stop(_ context.Context) error { return nil }

// Connect dials target.Address (a ws:// or wss:// URL). If
// Metadata["token"] is set it is appended as ?token= (the server also accepts
// a Bearer header; the query form is what this transport sends). Handshake is
// bounded by 15s combined with ctx.
func (t *WebSocketTransport) Connect(ctx context.Context, target Endpoint) (Connection, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("websocket transport: connect: %w", err)
	}
	address := strings.TrimSpace(target.Address)
	if address == "" {
		return nil, fmt.Errorf("websocket transport: connect: address required: %w", core.ErrValidation)
	}
	u, err := url.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("websocket transport: connect: parse address %q: %w: %w", address, core.ErrValidation, err)
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return nil, fmt.Errorf("websocket transport: connect: address %q has unsupported scheme %q, want ws or wss: %w", address, u.Scheme, core.ErrValidation)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("websocket transport: connect: address %q has no host: %w", address, core.ErrValidation)
	}
	if token := target.Metadata["token"]; token != "" {
		q := u.Query()
		q.Set("token", token)
		u.RawQuery = q.Encode()
	}

	dialer := websocket.Dialer{HandshakeTimeout: websocketHandshakeTimeout, NetDialContext: androiddns.DialContext}
	if t.Dialer != nil {
		dialer = *t.Dialer // shallow copy: never mutate the caller's dialer
		if dialer.HandshakeTimeout == 0 {
			dialer.HandshakeTimeout = websocketHandshakeTimeout
		}
	}

	dctx, cancel := context.WithTimeout(ctx, websocketHandshakeTimeout)
	defer cancel()

	ws, resp, err := dialer.DialContext(dctx, u.String(), nil)
	if resp != nil && resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("websocket transport: connect %s: handshake failed with status %s: %s: %w",
				u.Redacted(), resp.Status, websocketSnippet(resp), err)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("websocket transport: connect %s: %w", u.Redacted(), ctxErr)
		}
		return nil, fmt.Errorf("websocket transport: connect %s: %w", u.Redacted(), err)
	}

	c := &websocketConn{
		ws:       ws,
		endpoint: cloneEndpoint(target),
		notify:   make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
	go c.pump()

	t.mu.Lock()
	t.last = c
	t.mu.Unlock()

	return c, nil
}

// Send delivers data over conn (which must be a *websocketConn from Connect).
func (t *WebSocketTransport) Send(ctx context.Context, conn Connection, data []byte) error {
	c, ok := conn.(*websocketConn)
	if !ok {
		return fmt.Errorf("websocket transport: send: connection is %T, want *websocketConn: %w", conn, core.ErrValidation)
	}
	return c.Send(ctx, data)
}

// Health pings the most recent connection (websocket Ping control message).
// Before any Connect, or after that connection closed, it reports unhealthy.
func (t *WebSocketTransport) Health(ctx context.Context) HealthStatus {
	t.mu.Lock()
	last := t.last
	t.mu.Unlock()

	if last == nil {
		return HealthStatus{
			Healthy:   false,
			Detail:    "no endpoint connected yet",
			CheckedAt: time.Now(),
		}
	}
	if last.closed.Load() {
		return HealthStatus{
			Healthy:   false,
			Detail:    "connection closed",
			CheckedAt: time.Now(),
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	start := time.Now()
	err := last.ws.WriteControl(websocket.PingMessage, []byte("ping"), deadline)
	latency := time.Since(start)
	if err != nil {
		return HealthStatus{
			Healthy:   false,
			Latency:   latency,
			Detail:    fmt.Sprintf("ping failed: %v", err),
			CheckedAt: time.Now(),
		}
	}
	return HealthStatus{
		Healthy:   true,
		Latency:   latency,
		CheckedAt: time.Now(),
	}
}

// websocketConn is one live WebSocket channel.
type websocketConn struct {
	ws       *websocket.Conn
	endpoint Endpoint

	writeMu sync.Mutex // gorilla allows one concurrent writer

	mu      sync.Mutex
	queue   [][]byte
	readErr error

	notify    chan struct{} // buffered(1): "queue or readErr changed"
	done      chan struct{} // closed by Close
	closeOnce sync.Once
	closed    atomic.Bool
}

// pump is the sole reader. It runs until the socket errors or Close shuts it.
func (c *websocketConn) pump() {
	for {
		_, msg, err := c.ws.ReadMessage()
		if err != nil {
			c.mu.Lock()
			if c.readErr == nil {
				c.readErr = err
			}
			c.mu.Unlock()
			c.signal()
			return
		}
		cp := append([]byte(nil), msg...)
		c.mu.Lock()
		c.queue = append(c.queue, cp)
		c.mu.Unlock()
		c.signal()
	}
}

func (c *websocketConn) signal() {
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

// Send writes one binary message. Writes are serialized (gorilla permits one
// concurrent writer) and bounded by ctx's deadline when it has one.
func (c *websocketConn) Send(ctx context.Context, data []byte) error {
	if c.closed.Load() {
		return errWebSocketConnClosed
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("websocket transport: send: %w", err)
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed.Load() {
		return errWebSocketConnClosed
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.ws.SetWriteDeadline(deadline)
	} else {
		_ = c.ws.SetWriteDeadline(time.Time{})
	}
	err := c.ws.WriteMessage(websocket.BinaryMessage, data)
	_ = c.ws.SetWriteDeadline(time.Time{})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("websocket transport: send: %w", ctxErr)
		}
		return fmt.Errorf("websocket transport: send: %w", err)
	}
	return nil
}

// Recv returns the next queued frame, blocking until one arrives, the read
// side fails, the connection is closed, or ctx is done. A frame that races
// ctx cancellation stays queued for the next Recv instead of being lost.
func (c *websocketConn) Recv(ctx context.Context) ([]byte, error) {
	for {
		c.mu.Lock()
		if len(c.queue) > 0 {
			msg := c.queue[0]
			c.queue[0] = nil
			c.queue = c.queue[1:]
			c.mu.Unlock()
			return msg, nil
		}
		readErr := c.readErr
		c.mu.Unlock()

		if readErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(readErr, websocket.ErrCloseSent) {
				return nil, fmt.Errorf("websocket transport: recv: %w", ctxErr)
			}
			return nil, fmt.Errorf("websocket transport: recv: %w", readErr)
		}
		if c.closed.Load() {
			return nil, errWebSocketConnClosed
		}

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("websocket transport: recv: %w", ctx.Err())
		case <-c.notify:
		case <-c.done:
		}
	}
}

// Close closes the socket, unblocking the pump and any pending Recv.
// Idempotent: subsequent calls return nil.
func (c *websocketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		err = c.ws.Close()
		close(c.done)
		c.signal()
	})
	return err
}

func (c *websocketConn) Remote() Endpoint { return cloneEndpoint(c.endpoint) }

// websocketSnippet reads a bounded body snippet from a failed handshake resp.
func websocketSnippet(resp *http.Response) string {
	if resp == nil || resp.Body == nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	s := strings.TrimSpace(string(b))
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}
