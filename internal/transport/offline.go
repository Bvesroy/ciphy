package transport

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// OfflineTransport is a persistent local-queue transport for use while
// no network transport is reachable. Send appends to outbox.jsonl and
// Recv pops from inbox.jsonl in Dir; both files are 0600 and Dir is 0700.
//
// Sync model (simulated, at-least-once): callers accumulate outbound
// frames in the outbox while offline. When connectivity returns, the
// client calls FlushOutboxToInbox to move every queued outbox line into
// the inbox (as if the server had delivered them / they had been
// uploaded and echoed back), then drains the inbox via Recv. Flush
// appends+fsyncs the inbox before clearing the outbox, so a crash
// mid-flush may duplicate lines on the next flush — duplicate handling
// stays with the idempotent message layer, as with any at-least-once
// transport.
type OfflineTransport struct {
	// Dir holds outbox.jsonl and inbox.jsonl. Empty means
	// $TMPDIR/ciphy-offline (see offlineDir).
	Dir string
}

// NewOfflineTransport returns an OfflineTransport queueing in dir.
func NewOfflineTransport(dir string) *OfflineTransport {
	return &OfflineTransport{Dir: dir}
}

const (
	offlineOutboxName = "outbox.jsonl"
	offlineInboxName  = "inbox.jsonl"
	offlinePollPeriod = 100 * time.Millisecond
)

// offlineQueueMu serializes queue file operations within this process.
// It lives at package level (not on the struct) so OfflineTransport
// stays a plain {Dir string} value that is safe to copy.
var offlineQueueMu sync.Mutex

var _ Transport = OfflineTransport{}
var _ Transport = (*OfflineTransport)(nil)

// offlineEntry is one queued frame on disk: {"ts":<RFC3339Nano>,"data_b64":<base64>}.
type offlineEntry struct {
	TS      time.Time `json:"ts"`
	DataB64 string    `json:"data_b64"`
}

// offlineEntryWire tolerates any JSON type for ts when reading lines
// written by other tools; only data_b64 is interpreted.
type offlineEntryWire struct {
	TS      json.RawMessage `json:"ts"`
	DataB64 string          `json:"data_b64"`
}

func (t OfflineTransport) offlineDir() string {
	if strings.TrimSpace(t.Dir) != "" {
		return t.Dir
	}
	return filepath.Join(os.TempDir(), "ciphy-offline")
}

func (t OfflineTransport) offlineOutboxPath() string {
	return filepath.Join(t.offlineDir(), offlineOutboxName)
}

func (t OfflineTransport) offlineInboxPath() string {
	return filepath.Join(t.offlineDir(), offlineInboxName)
}

// Name identifies this transport.
func (t OfflineTransport) Name() string { return "offline" }

// Start ensures Dir (0700) and both queue files (0600) exist.
func (t OfflineTransport) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	offlineQueueMu.Lock()
	defer offlineQueueMu.Unlock()
	return t.offlineEnsureLocked()
}

// Stop is a no-op: queued frames stay on disk for the next Start.
func (t OfflineTransport) Stop(_ context.Context) error { return nil }

// Connect ensures the queue exists and returns a loopback connection
// bound to this transport: its Send enqueues to the outbox and its
// Recv dequeues from the inbox. The target endpoint is preserved as
// Remote() for callers that track intent, but no network dial happens.
func (t OfflineTransport) Connect(ctx context.Context, target Endpoint) (Connection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	offlineQueueMu.Lock()
	defer offlineQueueMu.Unlock()
	if err := t.offlineEnsureLocked(); err != nil {
		return nil, err
	}
	return &offlineConn{transport: t, remote: target}, nil
}

// Send appends data as one {ts,data_b64} line to outbox.jsonl and
// fsyncs it. The conn argument is accepted for Transport conformance
// and ignored: offline delivery is a property of the queue, not a
// single connection, so Send works with the loopback connection from
// Connect or a nil/foreign conn.
func (t OfflineTransport) Send(ctx context.Context, _ Connection, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	line, err := offlineEncodeLine(data)
	if err != nil {
		return err
	}
	offlineQueueMu.Lock()
	defer offlineQueueMu.Unlock()
	if err := t.offlineEnsureLocked(); err != nil {
		return err
	}
	return t.offlineAppendLocked(t.offlineOutboxPath(), []string{line})
}

// Recv pops the first inbox line, polling every 100ms until one is
// available or ctx is done. Popping rewrites inbox.jsonl atomically
// (temp file + rename in the same directory) with the remaining lines.
// A malformed first line is consumed and reported as an error so one
// corrupt line cannot poison the queue forever.
func (t OfflineTransport) Recv(ctx context.Context) ([]byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		data, ready, err := t.offlinePopInbox()
		if err != nil {
			return nil, err
		}
		if ready {
			return data, nil
		}
		timer := time.NewTimer(offlinePollPeriod)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// FlushOutboxToInbox moves all outbox lines to the inbox (appended in
// order, fsynced before the outbox is cleared atomically). It simulates
// the sync that happens when connectivity returns — the client's
// outbox flush and tests call it explicitly; an empty outbox is a no-op.
func (t OfflineTransport) FlushOutboxToInbox() error {
	offlineQueueMu.Lock()
	defer offlineQueueMu.Unlock()
	if err := t.offlineEnsureLocked(); err != nil {
		return err
	}
	outbox := t.offlineOutboxPath()
	lines, err := offlineReadLines(outbox)
	if err != nil {
		return err
	}
	if len(lines) == 0 {
		return nil
	}
	if err := t.offlineAppendLocked(t.offlineInboxPath(), lines); err != nil {
		return fmt.Errorf("offline: flush append to inbox: %w", err)
	}
	if err := t.offlineRewriteLocked(outbox, nil); err != nil {
		return fmt.Errorf("offline: flush clear outbox: %w", err)
	}
	return nil
}

// Pending reports the number of queued lines in (outbox, inbox).
// Missing files count as zero; blank lines are ignored.
func (t OfflineTransport) Pending() (outbox int, inbox int) {
	offlineQueueMu.Lock()
	defer offlineQueueMu.Unlock()
	outLines, _ := offlineReadLines(t.offlineOutboxPath())
	inLines, _ := offlineReadLines(t.offlineInboxPath())
	return len(outLines), len(inLines)
}

// Health always reports the local queue as healthy: it needs no
// network, peer, or proxy. Detail is exactly "local queue".
func (t OfflineTransport) Health(_ context.Context) HealthStatus {
	return HealthStatus{
		Healthy:   true,
		Detail:    "local queue",
		CheckedAt: time.Now(),
	}
}

// offlinePopInbox removes and decodes the first inbox line.
// ready=false means the inbox was empty (caller should poll again).
func (t OfflineTransport) offlinePopInbox() (data []byte, ready bool, err error) {
	offlineQueueMu.Lock()
	defer offlineQueueMu.Unlock()
	if err := t.offlineEnsureLocked(); err != nil {
		return nil, false, err
	}
	inbox := t.offlineInboxPath()
	lines, err := offlineReadLines(inbox)
	if err != nil {
		return nil, false, err
	}
	if len(lines) == 0 {
		return nil, false, nil
	}
	first, remaining := lines[0], lines[1:]
	if err := t.offlineRewriteLocked(inbox, remaining); err != nil {
		return nil, false, fmt.Errorf("offline: pop inbox line: %w", err)
	}
	decoded, derr := offlineDecodeLine(first)
	if derr != nil {
		return nil, true, derr
	}
	return decoded, true, nil
}

// offlineEnsureLocked creates Dir (0700) and both queue files (0600).
// Caller must hold offlineQueueMu. An existing directory is tightened
// to 0700; existing queue files are tightened to 0600 best-effort.
func (t OfflineTransport) offlineEnsureLocked() error {
	dir := t.offlineDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("offline: create queue dir %s: %w", dir, err)
	}
	// Tighten an existing directory that predates us or was created
	// under a permissive umask.
	// #nosec G302 -- directory permission 0700 (gosec expects file permissions)
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("offline: chmod queue dir %s: %w", dir, err)
	}
	for _, path := range []string{t.offlineOutboxPath(), t.offlineInboxPath()} {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600) // #nosec G304 -- queue files under the operator-configured offline dir
		if err != nil {
			return fmt.Errorf("offline: create queue file %s: %w", path, err)
		}
		// OpenFile's perm applies only on creation; chmod covers files
		// that already existed with looser permissions.
		_ = f.Chmod(0600)
		if err := f.Close(); err != nil {
			return fmt.Errorf("offline: create queue file %s: %w", path, err)
		}
	}
	return nil
}

// offlineAppendLocked appends lines (each followed by \n) to path with
// O_APPEND, then fsyncs. Caller must hold offlineQueueMu.
func (t OfflineTransport) offlineAppendLocked(path string, lines []string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600) // #nosec G304 -- queue files under the operator-configured offline dir
	if err != nil {
		return fmt.Errorf("offline: open %s for append: %w", path, err)
	}
	_ = f.Chmod(0600)
	for _, line := range lines {
		if _, err := f.WriteString(line + "\n"); err != nil {
			_ = f.Close()
			return fmt.Errorf("offline: append to %s: %w", path, err)
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("offline: fsync %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("offline: close %s: %w", path, err)
	}
	return nil
}

// offlineRewriteLocked atomically replaces path with exactly lines
// (one per line) via a temp file in the same directory + rename, so a
// reader never observes a partially rewritten queue. Caller must hold
// offlineQueueMu.
func (t OfflineTransport) offlineRewriteLocked(path string, lines []string) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".offline-rewrite-*.tmp") // CreateTemp uses 0600
	if err != nil {
		return fmt.Errorf("offline: create temp rewrite file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	_ = tmp.Chmod(0600)
	for _, line := range lines {
		if _, err := tmp.WriteString(line + "\n"); err != nil {
			return cleanup(fmt.Errorf("offline: write rewrite temp %s: %w", tmpName, err))
		}
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(fmt.Errorf("offline: fsync rewrite temp %s: %w", tmpName, err))
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("offline: close rewrite temp %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("offline: rename rewrite temp over %s: %w", path, err)
	}
	offlineSyncDir(dir)
	return nil
}

func offlineSyncDir(dir string) {
	d, err := os.Open(dir) // #nosec G304 -- queue files under the operator-configured offline dir
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// offlineReadLines returns the non-blank lines of path. A missing file
// yields no lines and no error.
func offlineReadLines(path string) ([]string, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- queue files under the operator-configured offline dir
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("offline: read %s: %w", path, err)
	}
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines, nil
}

func offlineEncodeLine(data []byte) (string, error) {
	entry := offlineEntry{
		TS:      time.Now().UTC(),
		DataB64: base64.StdEncoding.EncodeToString(data),
	}
	b, err := json.Marshal(entry)
	if err != nil {
		return "", fmt.Errorf("offline: encode queued frame: %w", err)
	}
	return string(b), nil
}

func offlineDecodeLine(line string) ([]byte, error) {
	var wire offlineEntryWire
	if err := json.Unmarshal([]byte(line), &wire); err != nil {
		return nil, fmt.Errorf("offline: decode queued line %q: %w", line, err)
	}
	data, err := base64.StdEncoding.DecodeString(wire.DataB64)
	if err != nil {
		return nil, fmt.Errorf("offline: decode data_b64 in queued line %q: %w", line, err)
	}
	return data, nil
}

// offlineConn is the loopback Connection returned by Connect. It holds
// no socket: Send enqueues to the transport outbox and Recv dequeues
// from the transport inbox.
type offlineConn struct {
	transport OfflineTransport
	remote    Endpoint
	closed    atomic.Bool
}

var _ Connection = (*offlineConn)(nil)

func (c *offlineConn) Send(ctx context.Context, data []byte) error {
	if c.closed.Load() {
		return fmt.Errorf("offline: connection is closed")
	}
	return c.transport.Send(ctx, c, data)
}

func (c *offlineConn) Recv(ctx context.Context) ([]byte, error) {
	if c.closed.Load() {
		return nil, fmt.Errorf("offline: connection is closed")
	}
	return c.transport.Recv(ctx)
}

func (c *offlineConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *offlineConn) Remote() Endpoint { return c.remote }
