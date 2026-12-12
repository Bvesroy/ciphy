package client

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	"github.com/Bvesroy/ciphy/internal/androiddns"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/gorilla/websocket"
)

const (
	// backoffBase is the first reconnect delay; backoffMax caps the
	// exponential growth. Jitter (up to +50% of the nominal delay) is
	// added on top so many clients do not reconnect in lockstep.
	backoffBase = 250 * time.Millisecond
	backoffMax  = 30 * time.Second
	// maxEventSize bounds a single inbound frame. Events carry single
	// messages (file bytes travel over the files API, not events), so
	// this is generous headroom, not a tight fit.
	maxEventSize = 16 << 20
)

// Syncer keeps a websocket connection to the server open, delivering
// every inbound core.Event to OnEvent in read order, and reconnecting
// automatically with exponential backoff when the connection drops.
//
// Client is the required dependency: Run derives the dial URL from
// Client.WSURL() and the bearer token from Client.Token() (both owned
// by the client implementation in this package; this file only consumes
// them). The token is sent as the ?token= query parameter on dial —
// the server's /ws endpoint accepts Bearer or ?token= auth — and read
// again on every reconnect so a refreshed token is picked up. It is
// never logged: dial errors are redacted before being reported.
//
// OnEvent may be nil (events are dropped) and OnDisconnect may be nil
// (disconnections are silent). Callbacks run on Run's goroutine:
// OnEvent must not block for long, or it stalls reads (which is the
// intended backpressure). A Syncer must not be Run concurrently from
// two goroutines. Run returns only on configuration errors or ctx
// cancellation; ordinary disconnects are reported via OnDisconnect and
// retried until ctx is done.
type Syncer struct {
	Client       *Client
	OnEvent      func(core.Event)
	OnDisconnect func(error)
}

// Run connects and then loops forever: read events until the connection
// fails, report via OnDisconnect, back off (250ms doubling to a 30s
// cap, plus jitter), and reconnect. Backoff resets on each successful
// dial. It returns ctx.Err() when ctx is cancelled — during a dial, a
// backoff sleep, or an active read (the connection is closed to
// interrupt the read) — and a plain error immediately for a nil Client
// or empty WSURL, which retrying cannot fix. OnDisconnect is not
// called for ctx cancellation: that is a deliberate shutdown, not a
// disconnect.
func (s *Syncer) Run(ctx context.Context) error {
	if s == nil || s.Client == nil {
		return errors.New("client: Syncer.Client is nil")
	}
	if s.Client.WSURL() == "" {
		return errors.New("client: empty websocket URL")
	}

	attempt := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		conn, err := s.dial(ctx)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			s.notifyDisconnect(err)
			if err := sleepBackoff(ctx, &attempt); err != nil {
				return err
			}
			continue
		}
		attempt = 0 // connected: next outage starts from the base delay

		err = s.readLoop(ctx, conn)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		s.notifyDisconnect(err)
		if err := sleepBackoff(ctx, &attempt); err != nil {
			return err
		}
	}
}

// dial opens one websocket connection using a fresh token.
func (s *Syncer) dial(ctx context.Context) (*websocket.Conn, error) {
	token := s.Client.Token()
	rawURL, err := wsURLWithToken(s.Client.WSURL(), token)
	if err != nil {
		return nil, redactToken(err, token)
	}
	dialer := *websocket.DefaultDialer
	dialer.NetDialContext = androiddns.DialContext
	conn, resp, err := dialer.DialContext(ctx, rawURL, nil)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
			_ = resp.Body.Close()
		}
		if status != 0 {
			return nil, redactToken(fmt.Errorf("client: websocket dial: handshake status %d: %w", status, err), token)
		}
		return nil, redactToken(fmt.Errorf("client: websocket dial: %w", err), token)
	}
	conn.SetReadLimit(maxEventSize)
	return conn, nil
}

// readLoop delivers events until the connection fails, then returns
// the read error (never nil: the loop only exits on error). A watcher
// goroutine closes the connection when ctx is done so a blocked
// ReadMessage unblocks promptly. Malformed frames are skipped rather
// than killing an otherwise healthy connection — one bad frame from a
// misbehaving peer or proxy must not tear down the sync stream.
// Server pings need no handling here: gorilla's default ping handler
// answers pong from this (the only) reader goroutine.
func (s *Syncer) readLoop(ctx context.Context, conn *websocket.Conn) error {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	defer func() { _ = conn.Close() }()

	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		var event core.Event
		if err := json.Unmarshal(msg, &event); err != nil {
			continue
		}
		if s.OnEvent != nil {
			s.OnEvent(event)
		}
	}
}

// notifyDisconnect reports a lost connection attempt or connection.
func (s *Syncer) notifyDisconnect(err error) {
	if s.OnDisconnect != nil && err != nil {
		s.OnDisconnect(err)
	}
}

// sleepBackoff waits the current backoff delay and advances the
// attempt counter. Delay: min(backoffMax, backoffBase * 2^attempt)
// plus jitter up to +50%, so the first retry waits at least 250ms
// (never a hot spin) but clients still decorrelate. Returns ctx.Err()
// if ctx is cancelled during the wait.
func sleepBackoff(ctx context.Context, attempt *int) error {
	delay := backoffBase
	for i := 0; i < *attempt && delay < backoffMax; i++ {
		delay *= 2
	}
	if delay > backoffMax {
		delay = backoffMax
	}
	delay += time.Duration(cryptoFloat64Sync() * float64(delay) / 2)

	*attempt++
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// wsURLWithToken returns base with ?token=<token> set (overwriting any
// existing token parameter; other query parameters are preserved). An
// empty token leaves the URL unchanged. http/https bases are mapped to
// ws/wss defensively, in case a caller hands over the REST base URL.
func wsURLWithToken(base, token string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("client: parse websocket URL: %w", err)
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
		// already a websocket URL
	default:
		return "", fmt.Errorf("client: unsupported websocket URL scheme %q", u.Scheme)
	}
	if token != "" {
		q := u.Query()
		q.Set("token", token)
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

// redactToken scrubs the bearer token out of an error string. Dial
// errors can embed the full URL (query included), and that URL carries
// the token — errors from here are handed to OnDisconnect callbacks
// and typically logged by callers.
func redactToken(err error, token string) error {
	if err == nil || token == "" {
		return err
	}
	if strings.Contains(err.Error(), token) {
		return errors.New(strings.ReplaceAll(err.Error(), token, "***"))
	}
	return err
}

func cryptoFloat64Sync() float64 {
	n, err := rand.Int(rand.Reader, big.NewInt(1<<53))
	if err != nil {
		return 0.5
	}
	return float64(n.Int64()) / float64(1<<53)
}
