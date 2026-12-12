package transport_test

// Shared conformance suite for transport.Transport (see transport.go:3-4:
// "Every implementation must pass the shared conformance suite").
//
// Wire format pinned here for the https transport's frame relay (the
// in-test server below implements exactly this, tolerantly):
//
//	POST {endpoint}/api/v1/transport/frame
//	  Authorization: Bearer <token>
//	  JSON {"data": "<base64 frame>", "to_user_id": ..., "conversation_id": ...}
//	  (a raw frame body is also accepted by the test server)
//	GET  {endpoint}/api/v1/transport/poll?timeout=<s>&timeout_ms=<ms>
//	  -> 200 {"frames": ["<base64>", ...], "data": "<first frame base64>"}
//
// The offline transport is driven through the same suite; its delivery
// step (moving the outbox into the inbox) is FlushOutboxToInbox, invoked
// via reflection so the suite does not hard-code that method's signature.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/transport"
	"github.com/gorilla/websocket"
)

// ---------------------------------------------------------------------------
// shared suite
// ---------------------------------------------------------------------------

// runConformance checks the Transport contract shared by every production
// transport: idempotent Start/Stop, Health returning a status, a
// Send->Recv round-trip with payload equality, and Recv respecting
// context cancellation.
func runConformance(t *testing.T, makeTransport func() transport.Transport, endpoint transport.Endpoint) {
	t.Helper()

	t.Run("StartStopIdempotent", func(t *testing.T) {
		tr := makeTransport()
		ctx := context.Background()
		if err := tr.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if err := tr.Start(ctx); err != nil {
			t.Fatalf("second Start (idempotent): %v", err)
		}
		if err := tr.Stop(ctx); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if err := tr.Stop(ctx); err != nil {
			t.Fatalf("second Stop (idempotent): %v", err)
		}
	})

	t.Run("Health", func(t *testing.T) {
		tr := makeTransport()
		ctx := context.Background()
		if err := tr.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = tr.Stop(ctx) }()
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		h := tr.Health(ctx)
		// Any HealthStatus is acceptable here (healthy or not, detail is
		// transport-specific); the contract is that Health returns
		// promptly without panicking. Record it for debugging.
		t.Logf("health: %+v", h)
	})

	t.Run("SendRecvRoundtrip", func(t *testing.T) {
		tr := makeTransport()
		ctx := context.Background()
		if err := tr.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = tr.Stop(ctx) }()

		connCtx, connCancel := context.WithTimeout(ctx, 5*time.Second)
		defer connCancel()
		conn, err := tr.Connect(connCtx, endpoint)
		if err != nil {
			t.Fatalf("Connect(%+v): %v", endpoint, err)
		}
		defer func() { _ = conn.Close() }()

		// Binary-safe payload: transports carry opaque bytes.
		payload := append([]byte("conformance-roundtrip-"), 0x00, 0xff, 0x10, 0x7f)

		// Offline-style transports deliver only when flushed; if this
		// transport exposes FlushOutboxToInbox, drive it concurrently.
		if hasFlush(tr) {
			stop := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				tick := time.NewTicker(10 * time.Millisecond)
				defer tick.Stop()
				for {
					select {
					case <-stop:
						return
					case <-tick.C:
						flushOutboxToInbox(tr)
					}
				}
			}()
			defer func() { close(stop); wg.Wait() }()
		}

		sendCtx, sendCancel := context.WithTimeout(ctx, 5*time.Second)
		defer sendCancel()
		if err := tr.Send(sendCtx, conn, payload); err != nil {
			t.Fatalf("Send: %v", err)
		}

		recvCtx, recvCancel := context.WithTimeout(ctx, 5*time.Second)
		defer recvCancel()
		type recvResult struct {
			data []byte
			err  error
		}
		done := make(chan recvResult, 1)
		go func() {
			data, err := conn.Recv(recvCtx)
			done <- recvResult{data, err}
		}()
		select {
		case r := <-done:
			if r.err != nil {
				t.Fatalf("Recv: %v", r.err)
			}
			if !bytes.Equal(r.data, payload) {
				t.Fatalf("roundtrip payload mismatch:\n got %q\nwant %q", r.data, payload)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("Recv did not return within 6s (roundtrip)")
		}
	})

	t.Run("RecvRespectsContextCancel", func(t *testing.T) {
		tr := makeTransport()
		ctx := context.Background()
		if err := tr.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() { _ = tr.Stop(ctx) }()

		connCtx, connCancel := context.WithTimeout(ctx, 5*time.Second)
		defer connCancel()
		conn, err := tr.Connect(connCtx, endpoint)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		defer func() { _ = conn.Close() }()

		// Nothing was sent on this connection: Recv must unblock when
		// its context expires instead of hanging.
		recvCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		defer cancel()
		start := time.Now()
		type recvResult struct {
			data []byte
			err  error
		}
		done := make(chan recvResult, 1)
		go func() {
			data, err := conn.Recv(recvCtx)
			done <- recvResult{data, err}
		}()
		select {
		case r := <-done:
			if r.err == nil {
				t.Fatalf("Recv on empty connection with expiring ctx returned data %q and nil error", r.data)
			}
			if elapsed := time.Since(start); elapsed > 3*time.Second {
				t.Fatalf("Recv respected ctx too slowly: %v elapsed, err=%v", elapsed, r.err)
			}
			t.Logf("Recv unblocked after %v with err=%v", time.Since(start), r.err)
		case <-time.After(3 * time.Second):
			t.Fatal("Recv ignored context cancellation (still blocked after 3s)")
		}
	})
}

// hasFlush reports whether tr exposes a FlushOutboxToInbox method (the
// offline transport's delivery step). Called via reflection so the suite
// compiles against any reasonable signature for it.
func hasFlush(tr transport.Transport) bool {
	if tr == nil {
		return false
	}
	return reflect.ValueOf(tr).MethodByName("FlushOutboxToInbox").IsValid()
}

func flushOutboxToInbox(tr transport.Transport) {
	m := reflect.ValueOf(tr).MethodByName("FlushOutboxToInbox")
	if !m.IsValid() {
		return
	}
	mt := m.Type()
	args := make([]reflect.Value, mt.NumIn())
	ctxType := reflect.TypeOf((*context.Context)(nil)).Elem()
	for i := 0; i < mt.NumIn(); i++ {
		switch {
		case mt.In(i) == ctxType:
			args[i] = reflect.ValueOf(context.Background())
		case mt.In(i).Kind() == reflect.String:
			args[i] = reflect.ValueOf("")
		default:
			args[i] = reflect.Zero(mt.In(i))
		}
	}
	// Best-effort: a failed flush surfaces as a Recv timeout in the caller.
	defer func() { _ = recover() }()
	m.Call(args)
}

// ---------------------------------------------------------------------------
// websocket: gorilla echo server
// ---------------------------------------------------------------------------

func TestWebSocketConformance(t *testing.T) {
	upgrader := websocket.Upgrader{
		CheckOrigin: func(_ *http.Request) bool { return true },
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if err := c.WriteMessage(mt, msg); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	endpoint := transport.Endpoint{
		Address: "ws" + strings.TrimPrefix(srv.URL, "http"),
	}
	runConformance(t, func() transport.Transport {
		return transport.NewWebSocketTransport()
	}, endpoint)
}

// ---------------------------------------------------------------------------
// offline: local queue, flushed outbox -> inbox by the suite's flush loop
// ---------------------------------------------------------------------------

func TestOfflineConformance(t *testing.T) {
	dir := t.TempDir()
	endpoint := transport.Endpoint{Address: dir}
	runConformance(t, func() transport.Transport {
		return transport.NewOfflineTransport(dir)
	}, endpoint)
}

// ---------------------------------------------------------------------------
// https: in-test frame/poll relay server
// ---------------------------------------------------------------------------

type frameRelay struct {
	mu     sync.Mutex
	frames [][]byte
	notify chan struct{} // closed (and replaced) on each enqueue
}

func newFrameRelay() *frameRelay {
	return &frameRelay{notify: make(chan struct{})}
}

func (q *frameRelay) enqueue(frame []byte) {
	q.mu.Lock()
	defer q.mu.Unlock()
	cp := append([]byte(nil), frame...)
	q.frames = append(q.frames, cp)
	close(q.notify)
	q.notify = make(chan struct{})
}

// drain waits up to timeout for at least one frame, then returns all queued.
func (q *frameRelay) drain(timeout time.Duration) [][]byte {
	deadline := time.Now().Add(timeout)
	for {
		q.mu.Lock()
		if len(q.frames) > 0 {
			out := q.frames
			q.frames = nil
			q.mu.Unlock()
			return out
		}
		ch := q.notify
		q.mu.Unlock()

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil
		}
		timer := time.NewTimer(remaining)
		select {
		case <-ch:
			timer.Stop()
		case <-timer.C:
			return nil
		}
	}
}

func (q *frameRelay) handler(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/transport/frame") && r.Method == http.MethodPost:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		frame := frameFromBody(body)
		if len(frame) == 0 && len(bytes.TrimSpace(body)) > 0 {
			frame = body // non-empty raw body whose JSON parse yielded nothing
		}
		q.enqueue(frame)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))

	case strings.HasSuffix(r.URL.Path, "/transport/poll") && r.Method == http.MethodGet:
		timeout := pollTimeout(r)
		frames := q.drain(timeout)
		encoded := make([]string, 0, len(frames))
		for _, f := range frames {
			encoded = append(encoded, base64.StdEncoding.EncodeToString(f))
		}
		first := ""
		if len(encoded) > 0 {
			first = encoded[0]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"frames": encoded,
			"data":   first,
		})

	case strings.HasSuffix(r.URL.Path, "/healthz"):
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","version":"conformance-test"}`))

	default:
		http.NotFound(w, r)
	}
}

// frameFromBody extracts the frame bytes from a POST /transport/frame body:
// JSON shapes {"data"|"payload"|"body"|"frame": "<base64>"} (or a plain
// string value) are decoded; anything else is treated as the raw frame.
func frameFromBody(body []byte) []byte {
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) == nil {
		for _, key := range []string{"data", "payload", "body", "frame"} {
			if raw, ok := obj[key]; ok {
				var s string
				if json.Unmarshal(raw, &s) == nil {
					if decoded, err := base64.StdEncoding.DecodeString(s); err == nil {
						return decoded
					}
					if decoded, err := base64.RawStdEncoding.DecodeString(s); err == nil {
						return decoded
					}
					return []byte(s)
				}
			}
		}
		if raw, ok := obj["frames"]; ok {
			var arr []string
			if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
				if decoded, err := base64.StdEncoding.DecodeString(arr[0]); err == nil {
					return decoded
				}
				return []byte(arr[0])
			}
		}
	}
	return body
}

func pollTimeout(r *http.Request) time.Duration {
	q := r.URL.Query()
	if ms := q.Get("timeout_ms"); ms != "" {
		if v, err := strconv.ParseInt(ms, 10, 64); err == nil && v > 0 {
			return capTimeout(time.Duration(v) * time.Millisecond)
		}
	}
	if s := q.Get("timeout"); s != "" {
		if secs, err := strconv.ParseFloat(s, 64); err == nil && secs > 0 {
			return capTimeout(time.Duration(secs * float64(time.Second)))
		}
	}
	return time.Second
}

func capTimeout(d time.Duration) time.Duration {
	if d > 2*time.Second {
		return 2 * time.Second // long-poll cap: keep the suite fast
	}
	if d <= 0 {
		return 100 * time.Millisecond
	}
	return d
}

func TestHTTPSConformance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(newFrameRelay().handler))
	defer srv.Close()

	endpoint := transport.Endpoint{Address: srv.URL}
	runConformance(t, func() transport.Transport {
		return transport.NewHTTPSTransport("conformance-test-token")
	}, endpoint)
}

// ---------------------------------------------------------------------------
// experimental / unsupported transports: Connect must wrap ErrUnsupported
// ---------------------------------------------------------------------------

func TestUnsupportedTransports(t *testing.T) {
	cases := []struct {
		name string
		make func() transport.Transport
	}{
		{name: "quic", make: func() transport.Transport { return transport.NewQUICTransport() }},
		{name: "bluetooth", make: func() transport.Transport { return transport.NewBluetoothTransport() }},
		{name: "vpn", make: func() transport.Transport { return transport.NewVPNTransport() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := tc.make()
			ctx := context.Background()
			// Start may itself report unsupported; Connect is the
			// contract point asserted here.
			_ = tr.Start(ctx)
			defer func() { _ = tr.Stop(ctx) }()

			connCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			conn, err := tr.Connect(connCtx, transport.Endpoint{Address: "unsupported-test-peer"})
			if err == nil {
				if conn != nil {
					_ = conn.Close()
				}
				t.Fatalf("%s: Connect succeeded, want error wrapping core.ErrUnsupported", tc.name)
			}
			if !errors.Is(err, core.ErrUnsupported) {
				t.Fatalf("%s: Connect error = %v, want errors.Is(err, core.ErrUnsupported)", tc.name, err)
			}
		})
	}
}
