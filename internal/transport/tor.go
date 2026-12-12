package transport

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// TorTransport reaches peers through a local Tor SOCKS5 proxy
// (RFC 1928, no authentication). It never claims to work without that
// proxy: Connect and Health both dial the proxy for real and surface
// the underlying error when it is unreachable.
type TorTransport struct {
	// SOCKS5 is the host:port of the local SOCKS5 proxy.
	// Empty means the default 127.0.0.1:9050.
	SOCKS5 string
}

// NewTorTransport returns a TorTransport using the default local Tor
// proxy at 127.0.0.1:9050.
func NewTorTransport() *TorTransport {
	return &TorTransport{SOCKS5: "127.0.0.1:9050"}
}

const (
	torDefaultProxy    = "127.0.0.1:9050"
	torHandshakeLimit  = 30 * time.Second
	torHealthLimit     = 5 * time.Second
	torMaxFrameSize    = 32 << 20 // 32 MiB sanity bound on one frame
	torSocksVersion    = 0x05
	torSocksNoAuth     = 0x00
	torSocksCmdConnect = 0x01
	torSocksAtypDomain = 0x03
	torSocksAtypIPv4   = 0x01
	torSocksAtypIPv6   = 0x04
)

var _ Transport = TorTransport{}
var _ Transport = (*TorTransport)(nil)

// Name identifies this transport.
func (t TorTransport) Name() string { return "tor" }

// Start is a no-op: TorTransport holds no state. Reachability of the
// proxy is reported honestly by Health, not assumed here.
func (t TorTransport) Start(_ context.Context) error { return nil }

// Stop is a no-op: TorTransport holds no state.
func (t TorTransport) Stop(_ context.Context) error { return nil }

func (t TorTransport) torProxy(defaultProxy string) string {
	if strings.TrimSpace(t.SOCKS5) != "" {
		return t.SOCKS5
	}
	return defaultProxy
}

// torConn adapts a (possibly TLS-wrapped) net.Conn speaking SOCKS5 to
// the length-prefixed frame Connection contract.
type torConn struct {
	conn   net.Conn
	remote Endpoint
	closed atomic.Bool
}

var _ Connection = (*torConn)(nil)

func (c *torConn) Remote() Endpoint { return c.remote }

func (c *torConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	return c.conn.Close()
}

// Send writes data as one length-prefixed frame.
func (c *torConn) Send(ctx context.Context, data []byte) error {
	if c.closed.Load() {
		return fmt.Errorf("tor: connection to %q is closed", c.remote.Address)
	}
	stop := torWatchContext(ctx, c.conn, false)
	defer stop()
	return torWriteFrame(c.conn, data)
}

// Recv reads one length-prefixed frame, blocking until a frame arrives
// or ctx is done.
func (c *torConn) Recv(ctx context.Context) ([]byte, error) {
	if c.closed.Load() {
		return nil, fmt.Errorf("tor: connection to %q is closed", c.remote.Address)
	}
	stop := torWatchContext(ctx, c.conn, true)
	defer stop()
	return torReadFrame(c.conn)
}

// Connect dials target through the SOCKS5 proxy without letting the
// local machine resolve the target name (so .onion names work): the
// CONNECT request always carries the domain form (ATYP=3, RFC 1928 §5).
//
// target.Address is "host:port" or "https://host[:port]". TLS wrapping
// (crypto/tls client, ServerName = host) happens when
// target.Metadata["tls"] is "1"/"true", or — when the metadata key is
// absent — when the address has an https/wss scheme. A
// target.Metadata["socks5"] override replaces the configured proxy.
func (t TorTransport) Connect(ctx context.Context, target Endpoint) (Connection, error) {
	host, port, useTLS, err := torParseTarget(target)
	if err != nil {
		return nil, err
	}

	proxy := torProxyFor(t, target)
	dialer := net.Dialer{}
	raw, err := dialer.DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, fmt.Errorf("tor: dial socks5 proxy %s: %w", proxy, err)
	}

	// Bound the handshake, then clear the deadline so the returned
	// connection is long-lived; Send/Recv set per-call deadlines.
	handshakeDeadline := time.Now().Add(torHandshakeLimit)
	if dl, ok := ctx.Deadline(); ok {
		handshakeDeadline = dl
	}
	_ = raw.SetDeadline(handshakeDeadline)
	fail := func(err error) (Connection, error) {
		_ = raw.Close()
		return nil, err
	}

	if err := torSocksGreet(raw); err != nil {
		return fail(fmt.Errorf("tor: socks5 handshake with proxy %s: %w", proxy, err))
	}
	if err := torSocksConnect(raw, host, port); err != nil {
		return fail(fmt.Errorf("tor: socks5 connect to %s:%d via proxy %s: %w", host, port, proxy, err))
	}

	conn := raw
	if useTLS {
		tlsConn := tls.Client(raw, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
		hsCtx, hsCancel := torHandshakeContext(ctx)
		err := tlsConn.HandshakeContext(hsCtx)
		hsCancel()
		if err != nil {
			return fail(fmt.Errorf("tor: tls handshake with %s:%d via proxy %s: %w", host, port, proxy, err))
		}
		conn = tlsConn
	}
	_ = conn.SetDeadline(time.Time{})

	return &torConn{conn: conn, remote: target}, nil
}

// Send writes data as one frame on a connection returned by Connect.
// For a foreign Connection it delegates to that connection's Send.
func (t TorTransport) Send(ctx context.Context, conn Connection, data []byte) error {
	if conn == nil {
		return fmt.Errorf("tor: Send called with nil connection")
	}
	if tc, ok := conn.(*torConn); ok {
		return tc.Send(ctx, data)
	}
	return conn.Send(ctx, data)
}

// Health performs a real SOCKS5 greeting handshake (no CONNECT) against
// the proxy and measures its latency. An unreachable or non-SOCKS5 proxy
// yields Healthy=false with the error in Detail — never a false claim
// that Tor works.
func (t TorTransport) Health(ctx context.Context) HealthStatus {
	proxy := t.torProxy(torDefaultProxy)
	start := time.Now()
	probeCtx, cancel := torHandshakeContext(ctx)
	defer cancel()

	dialer := net.Dialer{}
	conn, err := dialer.DialContext(probeCtx, "tcp", proxy)
	if err == nil {
		if dl, ok := probeCtx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		err = torSocksGreet(conn)
		_ = conn.Close()
	}
	latency := time.Since(start)
	if err != nil {
		return HealthStatus{
			Healthy:   false,
			Latency:   latency,
			Detail:    fmt.Sprintf("socks5 proxy %s unreachable: %v", proxy, err),
			CheckedAt: time.Now(),
		}
	}
	return HealthStatus{
		Healthy:   true,
		Latency:   latency,
		Detail:    fmt.Sprintf("socks5 proxy %s reachable (no-auth handshake ok)", proxy),
		CheckedAt: time.Now(),
	}
}

func torProxyFor(t TorTransport, target Endpoint) string {
	if override := strings.TrimSpace(target.Metadata["socks5"]); override != "" {
		return override
	}
	return t.torProxy(torDefaultProxy)
}

// torHandshakeContext bounds a handshake/flight when ctx has no deadline.
func torHandshakeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, torHealthLimit)
}

// torWatchContext expires the relevant deadline when ctx is done so a
// blocking Read/Write unblocks on cancellation even without a ctx
// deadline. The returned func must be called when the operation ends;
// it waits for the watcher goroutine to exit before returning, so no
// late deadline mutation can leak into the next operation.
func torWatchContext(ctx context.Context, conn net.Conn, read bool) func() {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			if read {
				_ = conn.SetReadDeadline(time.Now().Add(-time.Second))
			} else {
				_ = conn.SetWriteDeadline(time.Now().Add(-time.Second))
			}
		case <-stop:
		}
	}()
	return func() {
		close(stop)
		<-done
		if read {
			_ = conn.SetReadDeadline(time.Time{})
		} else {
			_ = conn.SetWriteDeadline(time.Time{})
		}
	}
}

// torWriteFull writes all of b, looping over short writes.
func torWriteFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// torWriteFrame writes data as a 4-byte big-endian length-prefixed frame.
func torWriteFrame(w io.Writer, data []byte) error {
	if len(data) > torMaxFrameSize {
		return fmt.Errorf("tor: frame too large: %d bytes (max %d)", len(data), torMaxFrameSize)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data))) // #nosec G115 -- len(data) checked against torMaxFrameSize above
	if err := torWriteFull(w, hdr[:]); err != nil {
		return fmt.Errorf("tor: write frame header: %w", err)
	}
	if len(data) > 0 {
		if err := torWriteFull(w, data); err != nil {
			return fmt.Errorf("tor: write frame body: %w", err)
		}
	}
	return nil
}

// torReadFrame reads one 4-byte big-endian length-prefixed frame.
func torReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("tor: read frame header: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > torMaxFrameSize {
		return nil, fmt.Errorf("tor: frame too large: %d bytes (max %d)", n, torMaxFrameSize)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("tor: read frame body: %w", err)
	}
	return buf, nil
}

// torSocksGreet performs the RFC 1928 §3 greeting offering only
// no-authentication (0x00) and requires the proxy to select it.
func torSocksGreet(conn net.Conn) error {
	if _, err := conn.Write([]byte{torSocksVersion, 0x01, torSocksNoAuth}); err != nil {
		return fmt.Errorf("write greeting: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("read greeting reply: %w", err)
	}
	if resp[0] != torSocksVersion {
		return fmt.Errorf("unexpected greeting reply version 0x%02x (want 0x%02x)", resp[0], torSocksVersion)
	}
	switch resp[1] {
	case torSocksNoAuth:
		return nil
	case 0xFF:
		return fmt.Errorf("proxy rejected all offered auth methods (no acceptable methods)")
	default:
		return fmt.Errorf("proxy selected unsupported auth method 0x%02x (only no-auth 0x00 offered)", resp[1])
	}
}

// torSocksConnect sends a CONNECT request (CMD=1) with the domain-name
// address form (ATYP=3) and consumes the reply including BND.ADDR/PORT,
// mapping every non-zero REP code to a clear error.
func torSocksConnect(conn net.Conn, host string, port uint16) error {
	if len(host) == 0 || len(host) > 255 {
		return fmt.Errorf("socks5 domain name length %d out of range 1..255", len(host))
	}
	req := make([]byte, 0, 5+len(host)+2)
	req = append(req, torSocksVersion, torSocksCmdConnect, 0x00, torSocksAtypDomain, byte(len(host))) // #nosec G115 -- host length checked 1..255 above
	req = append(req, host...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], port)
	req = append(req, portBytes[:]...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("write connect request: %w", err)
	}

	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fmt.Errorf("read connect reply header: %w", err)
	}
	if head[0] != torSocksVersion {
		return fmt.Errorf("unexpected connect reply version 0x%02x (want 0x%02x)", head[0], torSocksVersion)
	}
	// Consume BND.ADDR + BND.PORT per ATYP even on failure replies, so
	// the error path never leaves the caller misaligned.
	switch head[3] {
	case torSocksAtypIPv4:
		if _, err := io.ReadFull(conn, make([]byte, 4+2)); err != nil {
			return fmt.Errorf("read connect reply bound address: %w", err)
		}
	case torSocksAtypIPv6:
		if _, err := io.ReadFull(conn, make([]byte, 16+2)); err != nil {
			return fmt.Errorf("read connect reply bound address: %w", err)
		}
	case torSocksAtypDomain:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return fmt.Errorf("read connect reply bound domain length: %w", err)
		}
		if _, err := io.ReadFull(conn, make([]byte, int(lb[0])+2)); err != nil {
			return fmt.Errorf("read connect reply bound address: %w", err)
		}
	default:
		return fmt.Errorf("connect reply has unknown address type 0x%02x (reply code %d: %s)",
			head[3], head[1], torSocksReplyText(head[1]))
	}
	if head[1] != 0x00 {
		return fmt.Errorf("connect failed: reply code %d: %s", head[1], torSocksReplyText(head[1]))
	}
	return nil
}

// torSocksReplyText maps RFC 1928 §6 REP codes to human-readable text.
func torSocksReplyText(code byte) string {
	switch code {
	case 0x00:
		return "succeeded"
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return fmt.Sprintf("unknown reply code 0x%02x", code)
	}
}

// torParseTarget parses "host:port" or "scheme://host[:port]".
// Without an explicit port, https/wss default to 443 and http/ws to 80.
// TLS is on when Metadata["tls"] is truthy; when the key is absent the
// https/wss scheme implies TLS.
func torParseTarget(target Endpoint) (host string, port uint16, useTLS bool, err error) {
	addr := strings.TrimSpace(target.Address)
	if addr == "" {
		return "", 0, false, fmt.Errorf("tor: endpoint address is empty (want host:port or https://host)")
	}

	schemeTLS := false
	hostPort := addr
	if strings.Contains(addr, "://") {
		u, perr := url.Parse(addr)
		if perr != nil {
			return "", 0, false, fmt.Errorf("tor: parse endpoint address %q: %w", addr, perr)
		}
		scheme := strings.ToLower(u.Scheme)
		hostPort = u.Host
		if u.Port() == "" {
			switch scheme {
			case "https", "wss":
				hostPort = net.JoinHostPort(u.Hostname(), "443")
				schemeTLS = true
			case "http", "ws":
				hostPort = net.JoinHostPort(u.Hostname(), "80")
			default:
				hostPort = net.JoinHostPort(u.Hostname(), "80")
			}
		} else if scheme == "https" || scheme == "wss" {
			schemeTLS = true
		}
	}

	h, p, serr := net.SplitHostPort(hostPort)
	if serr != nil {
		return "", 0, false, fmt.Errorf("tor: endpoint address %q must be host:port or https://host[:port]: %w", addr, serr)
	}
	if h == "" {
		return "", 0, false, fmt.Errorf("tor: endpoint address %q has empty host", addr)
	}
	if len(h) > 255 {
		return "", 0, false, fmt.Errorf("tor: host %q exceeds 255-byte SOCKS5 domain limit", h)
	}
	portNum, perr := strconv.Atoi(p)
	if perr != nil || portNum < 1 || portNum > 65535 {
		return "", 0, false, fmt.Errorf("tor: endpoint address %q has invalid port %q (want 1..65535)", addr, p)
	}

	if raw, ok := target.Metadata["tls"]; ok {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "1", "true", "yes":
			useTLS = true
		case "0", "false", "no", "":
			useTLS = false
		default:
			return "", 0, false, fmt.Errorf("tor: unrecognized tls metadata value %q (want \"1\" or \"0\")", raw)
		}
	} else {
		useTLS = schemeTLS
	}
	return h, uint16(portNum), useTLS, nil
}
