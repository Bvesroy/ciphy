package transport

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// SSHTransport tunnels to a remote server by spawning the system ssh binary in
// pure local port-forwarding mode (-N -L ...): it never executes a remote
// command (no shell, no remote command argument). Bytes for Send/Recv then
// flow over a TCP connection to the local end of the forward, framed as
// 4-byte big-endian length-prefixed messages.
//
// Endpoint.Metadata keys:
//
//	ssh_target  (required) e.g. "user@host" — passed to ssh as its destination
//	remote_host (default 127.0.0.1) host as seen from the ssh server side
//	remote_port (default 8787) port as seen from the ssh server side
//	local_port  (default 0 = auto) local forward port; 0 picks a free port
//
// The lifetime of each ssh process is tied to the context passed to Connect
// (via exec.CommandContext). Stop kills every ssh process started so far.
type SSHTransport struct {
	// SSHBinary is the ssh executable name/path; empty means "ssh".
	SSHBinary string

	mu    sync.Mutex
	procs map[*sshProcess]struct{}
	last  *sshProcess
}

var _ Transport = (*SSHTransport)(nil)
var _ Connection = (*tcpFrameConn)(nil)

const (
	sshDefaultRemoteHost = "127.0.0.1"
	sshDefaultRemotePort = 8787
	sshTunnelTimeout     = 10 * time.Second
	// sshMaxFrameSize bounds a single length-prefixed frame so a hostile or
	// broken peer cannot force an unbounded allocation with its length word.
	sshMaxFrameSize = 32 << 20
	sshStderrCap    = 64 << 10
)

// NewSSHTransport returns an SSH transport using the "ssh" binary from PATH.
func NewSSHTransport() *SSHTransport {
	return &SSHTransport{
		SSHBinary: "ssh",
		procs:     make(map[*sshProcess]struct{}),
	}
}

// Name returns "ssh".
func (t *SSHTransport) Name() string { return "ssh" }

// Start verifies the ssh binary is available.
func (t *SSHTransport) Start(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if _, err := exec.LookPath(t.sshBinaryName()); err != nil {
		return fmt.Errorf("ssh: binary %q not found in PATH (%w): %w",
			t.sshBinaryName(), err, core.ErrUnsupported)
	}
	return nil
}

// Stop kills every ssh process started by Connect and waits (bounded by ctx)
// for them to be reaped.
func (t *SSHTransport) Stop(ctx context.Context) error {
	if t == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	for _, p := range t.sshSnapshot() {
		sshKillProcess(p)
	}
	for _, p := range t.sshSnapshot() {
		select {
		case <-p.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// Send delivers data over an established Connection (see Connect).
func (t *SSHTransport) Send(ctx context.Context, conn Connection, data []byte) error {
	if conn == nil {
		return fmt.Errorf("ssh: nil connection: %w", core.ErrValidation)
	}
	return conn.Send(ctx, data)
}

// Health reports whether the ssh binary is present and, if a tunnel has been
// established, whether its local port is still dialable.
func (t *SSHTransport) Health(ctx context.Context) HealthStatus {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}
	bin := t.sshBinaryName()
	if _, err := exec.LookPath(bin); err != nil {
		return HealthStatus{
			Healthy:   false,
			Detail:    fmt.Sprintf("ssh binary %q not found in PATH: %v", bin, err),
			CheckedAt: time.Now(),
		}
	}

	t.mu.Lock()
	last := t.last
	t.mu.Unlock()

	if last == nil {
		return HealthStatus{
			Healthy:   true,
			Latency:   time.Since(start),
			Detail:    fmt.Sprintf("ssh binary %q present; no tunnel established yet", bin),
			CheckedAt: time.Now(),
		}
	}
	select {
	case <-last.done:
		return HealthStatus{
			Healthy: false,
			Latency: time.Since(start),
			Detail: fmt.Sprintf("ssh tunnel to %s exited: %v; stderr: %s",
				last.target, last.err, sshStderrTail(last.stderr)),
			CheckedAt: time.Now(),
		}
	default:
	}

	dialCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	dialer := net.Dialer{Timeout: time.Second}
	conn, err := dialer.DialContext(dialCtx, "tcp", last.localAddr)
	if err != nil {
		return HealthStatus{
			Healthy:   false,
			Latency:   time.Since(start),
			Detail:    fmt.Sprintf("ssh tunnel local port %s not dialable: %v", last.localAddr, err),
			CheckedAt: time.Now(),
		}
	}
	_ = conn.Close()
	return HealthStatus{
		Healthy:   true,
		Latency:   time.Since(start),
		Detail:    fmt.Sprintf("ssh binary %q present; tunnel to %s via %s dialable", bin, last.target, last.localAddr),
		CheckedAt: time.Now(),
	}
}

// Connect starts an ssh local port-forward and returns a framed TCP connection
// to its local end. See the type doc for Metadata keys.
func (t *SSHTransport) Connect(ctx context.Context, target Endpoint) (Connection, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	binPath, err := exec.LookPath(t.sshBinaryName())
	if err != nil {
		return nil, fmt.Errorf("ssh: binary %q not found in PATH (%w): %w",
			t.sshBinaryName(), err, core.ErrUnsupported)
	}

	sshTarget := strings.TrimSpace(target.Metadata["ssh_target"])
	if sshTarget == "" {
		return nil, fmt.Errorf("ssh: Metadata ssh_target is required (e.g. user@host): %w",
			core.ErrValidation)
	}
	if err := sshValidateTarget(sshTarget); err != nil {
		return nil, err
	}

	remoteHost := strings.TrimSpace(target.Metadata["remote_host"])
	if remoteHost == "" {
		remoteHost = sshDefaultRemoteHost
	}
	if !sshValidRemoteHost(remoteHost) {
		return nil, fmt.Errorf("ssh: invalid Metadata remote_host %q: %w",
			remoteHost, core.ErrValidation)
	}

	remotePort, err := sshMetadataPort(target.Metadata, "remote_port", sshDefaultRemotePort, false)
	if err != nil {
		return nil, err
	}
	localPort, err := sshMetadataPort(target.Metadata, "local_port", 0, true)
	if err != nil {
		return nil, err
	}
	if localPort == 0 {
		localPort, err = sshFreeLocalPort()
		if err != nil {
			return nil, fmt.Errorf("ssh: allocate local port: %w: %w", err, core.ErrValidation)
		}
	}

	localAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort))
	forward := fmt.Sprintf("%s:%s:%d", localAddr, remoteHost, remotePort)

	// Port-forward only: -N (no remote command), BatchMode (never prompt),
	// ExitOnForwardFailure (fail fast if the forward cannot be bound). The
	// binary is exec'ed directly — no shell is involved anywhere.
	cmd := exec.CommandContext(ctx, binPath, // #nosec G204 -- argv-only ssh port-forward: binary from LookPath, args built from validated endpoint metadata; never a shell, never remote commands
		"-N",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "BatchMode=yes",
		"-L", forward,
		sshTarget,
	)
	stderrBuf := &sshSyncBuffer{}
	cmd.Stderr = stderrBuf
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("ssh: start %q: %w: %w", binPath, err, core.ErrUnsupported)
	}

	p := &sshProcess{
		cmd:       cmd,
		done:      make(chan struct{}),
		localPort: localPort,
		localAddr: localAddr,
		target:    sshTarget,
		stderr:    stderrBuf,
	}
	t.sshRegister(p)
	go func() {
		p.err = cmd.Wait()
		close(p.done)
		t.sshUnregister(p)
	}()

	if err := sshWaitForTunnel(ctx, p); err != nil {
		sshKillProcess(p)
		return nil, err
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", localAddr)
	if err != nil {
		sshKillProcess(p)
		return nil, fmt.Errorf("ssh: dial local tunnel %s: %w", localAddr, err)
	}

	t.mu.Lock()
	t.last = p
	t.mu.Unlock()

	return &tcpFrameConn{
		conn:   rawConn,
		remote: sshCloneEndpoint(target),
	}, nil
}

// sshProcess tracks one running ssh port-forward child.
type sshProcess struct {
	cmd       *exec.Cmd
	done      chan struct{} // closed when the reaper's Wait returns
	err       error         // Wait result; safe to read after done is closed
	localPort int
	localAddr string
	target    string
	stderr    *sshSyncBuffer
}

func (t *SSHTransport) sshBinaryName() string {
	if t != nil && strings.TrimSpace(t.SSHBinary) != "" {
		return t.SSHBinary
	}
	return "ssh"
}

func (t *SSHTransport) sshRegister(p *sshProcess) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.procs == nil {
		t.procs = make(map[*sshProcess]struct{})
	}
	t.procs[p] = struct{}{}
}

func (t *SSHTransport) sshUnregister(p *sshProcess) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.procs, p)
}

func (t *SSHTransport) sshSnapshot() []*sshProcess {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]*sshProcess, 0, len(t.procs))
	for p := range t.procs {
		out = append(out, p)
	}
	return out
}

func sshKillProcess(p *sshProcess) {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return
	}
	select {
	case <-p.done:
		return
	default:
	}
	_ = p.cmd.Process.Kill()
}

// sshWaitForTunnel polls the local forward port until it accepts a dial, the
// ssh child exits, ctx is done, or sshTunnelTimeout elapses.
func sshWaitForTunnel(ctx context.Context, p *sshProcess) error {
	deadline := time.Now().Add(sshTunnelTimeout)
	for {
		select {
		case <-p.done:
			return fmt.Errorf("ssh: process exited before tunnel %s was ready: %w; stderr: %s",
				p.localAddr, p.err, sshStderrTail(p.stderr))
		case <-ctx.Done():
			return fmt.Errorf("ssh: %w", ctx.Err())
		default:
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("ssh: tunnel %s not accepting within %s; stderr: %s",
				p.localAddr, sshTunnelTimeout, sshStderrTail(p.stderr))
		}

		dialer := net.Dialer{Timeout: 250 * time.Millisecond}
		conn, err := dialer.DialContext(ctx, "tcp", p.localAddr)
		if err == nil {
			_ = conn.Close()
			return nil
		}

		select {
		case <-p.done:
			return fmt.Errorf("ssh: process exited before tunnel %s was ready: %w; stderr: %s",
				p.localAddr, p.err, sshStderrTail(p.stderr))
		case <-ctx.Done():
			return fmt.Errorf("ssh: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func sshCloneEndpoint(ep Endpoint) Endpoint {
	out := Endpoint{Address: ep.Address}
	if ep.Metadata != nil {
		out.Metadata = make(map[string]string, len(ep.Metadata))
		for k, v := range ep.Metadata {
			out.Metadata[k] = v
		}
	}
	return out
}

// sshValidateTarget rejects values that could be parsed by ssh as options
// (leading '-') or smuggle extra arguments. The child is exec'ed without a
// shell, so option injection at the destination position is the hazard here.
func sshValidateTarget(target string) error {
	if strings.HasPrefix(target, "-") {
		return fmt.Errorf("ssh: invalid ssh_target %q (must not start with '-'): %w",
			target, core.ErrValidation)
	}
	if strings.ContainsAny(target, " \t\r\n") ||
		strings.ContainsAny(target, "\x00") ||
		strings.Contains(target, "://") {
		return fmt.Errorf("ssh: invalid ssh_target %q: %w", target, core.ErrValidation)
	}
	return nil
}

// sshValidRemoteHost accepts an IPv4 literal or a plain DNS hostname. The
// value is interpolated into the -L forward spec, so ':' and whitespace (which
// would corrupt the spec) are rejected.
func sshValidRemoteHost(host string) bool {
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t\r\n:") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Is4() && !addr.Is4In6()
	}
	if strings.HasPrefix(host, "-") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 ||
			strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') &&
				(r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

// sshMetadataPort parses an optional port metadata value. Empty means def;
// when allowZero, 0 (auto) is preserved.
func sshMetadataPort(md map[string]string, key string, def int, allowZero bool) (int, error) {
	v := strings.TrimSpace(md[key])
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("ssh: invalid Metadata %s %q: %w: %w", key, v, err, core.ErrValidation)
	}
	if allowZero && n == 0 {
		return 0, nil
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("ssh: Metadata %s %d out of range 1-65535: %w",
			key, n, core.ErrValidation)
	}
	return n, nil
}

// sshFreeLocalPort returns a currently-free loopback TCP port. There is an
// inherent race before ssh binds it; ExitOnForwardFailure makes ssh (not some
// other process) fail loudly if the port is taken in that window.
func sshFreeLocalPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = ln.Close() }()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("ssh: unexpected listener address %T", ln.Addr())
	}
	return addr.Port, nil
}

// sshSyncBuffer is a concurrency-safe, size-capped sink for the ssh child's
// stderr (written by the exec copier goroutine, read on failure paths).
type sshSyncBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *sshSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > sshStderrCap {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-sshStderrCap:]...)
	}
	return len(p), nil
}

func (b *sshSyncBuffer) String() string {
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func sshStderrTail(b *sshSyncBuffer) string {
	s := strings.TrimSpace(b.String())
	if s == "" {
		return "(no stderr)"
	}
	return s
}

// ---- length-prefixed framing (shared by ssh connections) ----

// writeFrame writes data as a 4-byte big-endian length prefix + payload.
func writeFrame(w io.Writer, data []byte) error {
	if len(data) > sshMaxFrameSize {
		return fmt.Errorf("ssh: frame too large: %d bytes (max %d)", len(data), sshMaxFrameSize)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data))) // #nosec G115 -- len(data) checked against sshMaxFrameSize above
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("ssh: write frame header: %w", err)
	}
	if len(data) > 0 {
		if _, err := w.Write(data); err != nil {
			return fmt.Errorf("ssh: write frame payload: %w", err)
		}
	}
	return nil
}

// readFrame reads one 4-byte big-endian length-prefixed frame.
func readFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("ssh: read frame header: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > sshMaxFrameSize {
		return nil, fmt.Errorf("ssh: frame too large: %d bytes (max %d)", n, sshMaxFrameSize)
	}
	buf := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, fmt.Errorf("ssh: read frame payload: %w", err)
		}
	}
	return buf, nil
}

// tcpFrameConn is a Connection over a raw TCP socket (the local end of an ssh
// forward) using writeFrame/readFrame framing. Send and Recv are each safe to
// call concurrently; concurrent Recv calls are serialized.
type tcpFrameConn struct {
	conn   net.Conn
	remote Endpoint

	writeMu   sync.Mutex
	readMu    sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

// Send writes data as a single framed message.
func (c *tcpFrameConn) Send(ctx context.Context, data []byte) error {
	if c == nil || c.conn == nil {
		return fmt.Errorf("ssh: connection closed: %w", core.ErrValidation)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.conn.SetWriteDeadline(deadline)
		defer func() { _ = c.conn.SetWriteDeadline(time.Time{}) }()
	}
	return writeFrame(c.conn, data)
}

// Recv blocks until one complete frame arrives, the connection fails, or ctx
// is done. Cancellation without a deadline is honored by forcing the read
// deadline to expire when ctx fires.
func (c *tcpFrameConn) Recv(ctx context.Context) ([]byte, error) {
	if c == nil || c.conn == nil {
		return nil, fmt.Errorf("ssh: connection closed: %w", core.ErrValidation)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if deadline, ok := ctx.Deadline(); ok {
		_ = c.conn.SetReadDeadline(deadline)
	}
	stop := sshWatchContext(ctx, func() {
		_ = c.conn.SetReadDeadline(time.Now())
	})
	data, err := readFrame(c.conn)
	stop()
	_ = c.conn.SetReadDeadline(time.Time{})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	return data, nil
}

// Close closes the underlying TCP connection. It does not stop the ssh
// forward process; SSHTransport.Stop does that.
func (c *tcpFrameConn) Close() error {
	if c == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		if c.conn != nil {
			c.closeErr = c.conn.Close()
		}
	})
	return c.closeErr
}

// Remote returns the Endpoint this connection was opened for.
func (c *tcpFrameConn) Remote() Endpoint {
	if c == nil {
		return Endpoint{}
	}
	return c.remote
}

// sshWatchContext runs onDone when ctx is done, until the returned stop func
// is called (exactly once by the caller).
func sshWatchContext(ctx context.Context, onDone func()) func() {
	if ctx == nil || ctx.Done() == nil {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			onDone()
		case <-done:
		}
	}()
	return func() { close(done) }
}
