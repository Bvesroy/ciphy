// Package server hosts Ciphy's realtime server primitives.
//
// Hub (this file) owns every live WebSocket connection: a single writer
// goroutine per connection, a bounded outbound queue, and ping/pong
// liveness. It is the concurrency boundary between HTTP handlers (which
// may run on many goroutines) and gorilla/websocket connections (which
// allow exactly one concurrent writer and one concurrent reader).
//
// Ownership after Register: the Hub owns all writes to the connection.
// The caller (the HTTP handler that upgraded the connection) owns reads:
// it must loop on conn.ReadMessage and call Unregister when read fails.
// The Hub installs the pong/ping/close handlers, so a client that answers
// pings stays alive while the handler reads; Register does not start a
// reader goroutine, so it can never steal inbound messages (typing,
// presence) from the handler. A watchdog still tears down connections
// whose peers never pong, even if nobody is reading.
//
// This file also implements the HTTPS-transport endpoints
// (POST /api/v1/transport/frame and GET /api/v1/transport/poll): a frame
// posted over plain HTTPS is fanned out to online members over the Hub
// and queued for long-polling members. Poll queues are in-memory and
// ephemeral (see TransportPollHandler); durable delivery remains
// GET /conversations/{id}/messages.
package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/gorilla/websocket"
)

const (
	// writeWait bounds a single WriteMessage (data, ping or pong).
	writeWait = 10 * time.Second
	// pongWait is the maximum time to wait for a pong (or any read
	// activity driven through the pong handler) before the connection
	// is considered dead.
	pongWait = 30 * time.Second
	// pingPeriod is how often the writer sends a websocket ping.
	// It must be comfortably below pongWait so a healthy peer's pong
	// is processed before the read deadline fires.
	pingPeriod = pongWait * 9 / 10
	// watchdogInterval is the liveness check cadence for connections
	// nobody is reading from.
	watchdogInterval = 5 * time.Second
	// sendBufferSize bounds each connection's outbound queue.
	// A consumer that lets this fill is dropped and closed rather
	// than allowed to stall senders.
	sendBufferSize = 64
	// ctrlBufferSize bounds queued pong replies to client pings.
	ctrlBufferSize = 16
)

// Hub is a concurrent registry of live websocket connections grouped by
// user. All methods are safe for concurrent use.
//
// Lock discipline: Hub.mu guards the maps and the closed flag only. No
// channel send, connection write or connection close happens while it is
// held: SendToUsers snapshots the target clients under a read lock,
// releases it, and only then touches per-connection queues.
type Hub struct {
	mu     sync.RWMutex
	byUser map[core.UserID]map[*websocket.Conn]*client
	byConn map[*websocket.Conn]*client
	closed bool
	wg     sync.WaitGroup // writer+watchdog goroutines; Add happens under mu when !closed

	// Poll queues (transport endpoints). Separate mutex so long-poll
	// waiters never contend with connection registration.
	pollMu     sync.Mutex
	pollQueues map[core.UserID]*pollQueue
}

// client is one registered connection. send/ctrl are never closed:
// shutdown is signalled by closing done (exactly once), which both
// stops the writer and makes any concurrent enqueue a no-op drop
// instead of a send-on-closed-channel panic.
type client struct {
	hub      *Hub
	userID   core.UserID
	conn     *websocket.Conn
	send     chan []byte   // data frames (buffered, sendBufferSize)
	ctrl     chan []byte   // pong payloads answering client pings
	done     chan struct{} // closed exactly once by close()
	once     sync.Once     // guards close(done)
	lastSeen atomic.Int64  // unix-nanos of last pong / read activity
}

func (c *client) close() {
	c.once.Do(func() {
		close(c.done)
		// websocket.Conn.Close is safe to call concurrently with
		// reads and writes; it also interrupts a blocked write.
		_ = c.conn.Close()
	})
}

// NewHub returns an empty, ready-to-use Hub.
func NewHub() *Hub {
	return &Hub{
		byUser:     make(map[core.UserID]map[*websocket.Conn]*client),
		byConn:     make(map[*websocket.Conn]*client),
		pollQueues: make(map[core.UserID]*pollQueue),
	}
}

// Register takes ownership of conn's writes for userID and starts its
// writer and watchdog goroutines. Registering the same conn twice is a
// no-op (the first registration keeps ownership), which prevents two
// writers from ever sharing one connection. A nil conn is ignored; an
// empty userID or a closed Hub closes the connection rather than
// leaking it.
//
// The caller owns reads: after Register it should loop on ReadMessage
// and call Unregister(userID, conn) when the read loop exits.
func (h *Hub) Register(userID core.UserID, conn *websocket.Conn) {
	if conn == nil {
		return
	}
	if userID == "" {
		_ = conn.Close()
		return
	}

	h.mu.Lock()
	if h.byUser == nil { // tolerate a zero-value Hub
		h.byUser = make(map[core.UserID]map[*websocket.Conn]*client)
		h.byConn = make(map[*websocket.Conn]*client)
	}
	if h.closed {
		h.mu.Unlock()
		_ = conn.Close()
		return
	}
	if _, dup := h.byConn[conn]; dup {
		h.mu.Unlock()
		return
	}
	c := &client{
		hub:    h,
		userID: userID,
		conn:   conn,
		send:   make(chan []byte, sendBufferSize),
		ctrl:   make(chan []byte, ctrlBufferSize),
		done:   make(chan struct{}),
	}
	c.lastSeen.Store(time.Now().UnixNano())
	users := h.byUser[userID]
	if users == nil {
		users = make(map[*websocket.Conn]*client)
		h.byUser[userID] = users
	}
	users[conn] = c
	h.byConn[conn] = c
	h.wg.Add(2) // writePump + watchdog; under mu, so CloseAll's Wait can never race an Add
	h.mu.Unlock()

	// Handlers must be installed before the writer goroutine starts
	// pinging and before the caller begins reading. Ping replies go
	// through the ctrl queue: the default gorilla ping handler writes
	// directly, which would race the single writer goroutine.
	if err := conn.SetReadDeadline(time.Now().Add(pongWait)); err != nil {
		h.mu.Lock()
		delete(h.byUser[userID], conn)
		delete(h.byConn, conn)
		h.mu.Unlock()
		h.wg.Done()
		h.wg.Done()
		_ = conn.Close()
		return
	}
	conn.SetPongHandler(func(string) error {
		c.lastSeen.Store(time.Now().UnixNano())
		return conn.SetReadDeadline(time.Now().Add(pongWait))
	})
	conn.SetPingHandler(func(appData string) error {
		c.lastSeen.Store(time.Now().UnixNano())
		select {
		case c.ctrl <- []byte(appData):
			return nil
		case <-c.done:
			return nil
		default:
			c.close() // a peer pinging faster than we can pong: drop it
			return nil
		}
	})
	conn.SetCloseHandler(func(_ int, _ string) error {
		c.lastSeen.Store(time.Now().UnixNano())
		c.close() // never write a close frame directly; close the socket
		return nil
	})

	go c.writePump()
	go c.watchdog()
}

// Unregister removes exactly this connection for userID and closes it.
// The identity check matters on reconnect: a stale handler exiting late
// (its deferred Unregister) must not evict the user's newer connection.
// It is a no-op if the connection is not registered under userID.
func (h *Hub) Unregister(userID core.UserID, conn *websocket.Conn) {
	if conn == nil {
		return
	}
	h.mu.Lock()
	c, ok := h.byConn[conn]
	matches := ok && c.userID == userID
	h.mu.Unlock()
	if !matches {
		return
	}
	h.removeClient(c)
	c.close()
}

// removeClient deletes c from both indexes (idempotent). It does not
// close the connection; callers that remove a live client close it
// separately (a closing client also removes itself via writePump).
func (h *Hub) removeClient(c *client) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.byConn[c.conn] == c {
		delete(h.byConn, c.conn)
	}
	if users, ok := h.byUser[c.userID]; ok {
		delete(users, c.conn)
		if len(users) == 0 {
			delete(h.byUser, c.userID)
		}
	}
}

// SendToUsers delivers data as one text frame to every live connection
// of the given users (all their devices). It never blocks: each
// connection has a 64-deep queue drained by its writer goroutine. A
// connection whose queue is full is a slow consumer — it is dropped
// and closed so one stuck client cannot stall senders or other
// recipients. Duplicate user IDs are delivered once. data is copied
// once and the copy is treated as read-only by every writer, so the
// caller may reuse its buffer immediately after SendToUsers returns.
func (h *Hub) SendToUsers(userIDs []core.UserID, data []byte) {
	if len(userIDs) == 0 || len(data) == 0 {
		return
	}
	payload := append([]byte(nil), data...)

	h.mu.RLock()
	targets := make([]*client, 0, len(userIDs))
	seen := make(map[core.UserID]struct{}, len(userIDs))
	for _, uid := range userIDs {
		if _, dup := seen[uid]; dup {
			continue
		}
		seen[uid] = struct{}{}
		for _, c := range h.byUser[uid] {
			targets = append(targets, c)
		}
	}
	h.mu.RUnlock()

	for _, c := range targets {
		select {
		case c.send <- payload:
		case <-c.done:
			// Already shutting down; the message is moot for this
			// connection. Durable delivery is via message history.
		default:
			// Queue full: slow consumer. Drop only this connection.
			h.removeClient(c)
			c.close()
		}
	}
}

// CloseAll permanently shuts the Hub down: later Register calls close
// their connection, and every live connection is closed and its
// goroutines awaited. It is idempotent and safe to call concurrently.
// Writes blocked on a slow peer are interrupted by the socket close, so
// CloseAll does not wait out the 10s write deadline in practice.
// In-memory poll queues are intentionally left alone: their waiters
// expire on their own timeouts with 204 (see TransportPollHandler).
func (h *Hub) CloseAll() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		h.wg.Wait()
		return
	}
	h.closed = true
	targets := make([]*client, 0, len(h.byConn))
	for _, c := range h.byConn {
		targets = append(targets, c)
	}
	h.byUser = make(map[core.UserID]map[*websocket.Conn]*client)
	h.byConn = make(map[*websocket.Conn]*client)
	h.mu.Unlock()

	for _, c := range targets {
		c.close()
	}
	h.wg.Wait()
}

// writePump is the sole writer of the connection: data frames, pong
// replies and keep-alive pings all funnel through this goroutine, each
// under a fresh 10s write deadline. Any write error ends the client.
func (c *client) writePump() {
	defer c.hub.wg.Done()
	defer func() {
		c.hub.removeClient(c)
		c.close()
	}()
	ticker := time.NewTicker(pingPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case data := <-c.send:
			if err := c.conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, data); err != nil {
				return
			}
		case payload := <-c.ctrl:
			if err := c.conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
				return
			}
			if err := c.conn.WriteMessage(websocket.PongMessage, payload); err != nil {
				return
			}
		case <-ticker.C:
			if err := c.conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
				return
			}
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// watchdog closes connections that show no pong activity within
// pongWait. It covers the case where the owning handler is not reading
// (so pong handlers never run); when a handler is reading, pongs keep
// lastSeen fresh and this never fires.
func (c *client) watchdog() {
	defer c.hub.wg.Done()
	ticker := time.NewTicker(watchdogInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case now := <-ticker.C:
			if now.UnixNano()-c.lastSeen.Load() > int64(pongWait) {
				c.hub.removeClient(c)
				c.close()
				return
			}
		}
	}
}

// ---------------------------------------------------------------------------
// HTTPS transport endpoints: POST /api/v1/transport/frame,
// GET /api/v1/transport/poll
// ---------------------------------------------------------------------------
//
// These exist for deployments where websockets are unavailable (e.g.
// behind a restrictive proxy): the https transport posts core.Event
// frames over HTTPS and long-polls for inbound frames. Delivery is
// best-effort and ephemeral — poll queues live only in this process's
// memory, are bounded, and a lost frame is recovered by the recipient
// through durable message history (GET /conversations/{id}/messages),
// never by the poll queue. Do not present poll delivery as durable.

const (
	// pollQueueLimit bounds each user's in-memory poll queue. On
	// overflow the oldest frame is dropped (and debug-logged): a
	// client that falls this far behind must resync from history.
	pollQueueLimit = 1000
	// transportMaxFrameBytes bounds a posted frame body.
	transportMaxFrameBytes = 8 << 20
	// pollDefaultTimeout / pollMaxTimeout bound the long-poll wait.
	pollDefaultTimeout = 25 * time.Second
	pollMaxTimeout     = 60 * time.Second
)

// pollQueue is one user's ephemeral frame queue. notify (buffered 1)
// carries a single wakeup token: enqueues signal without blocking and a
// token posted before a poller starts waiting is not lost.
type pollQueue struct {
	frames [][]byte
	notify chan struct{}
}

// TransportStore is the slice of persistence the transport frame
// endpoint needs. store.Store satisfies it structurally; the narrow
// interface keeps this file decoupled from store implementations.
type TransportStore interface {
	GetConversation(ctx context.Context, id core.ConversationID) (*core.Conversation, error)
	CreateMessage(ctx context.Context, m *core.Message) error // assigns ID/Seq/CreatedAt, dedups on (sender, client_msg_id)
}

// TransportAuthFunc resolves the authenticated user for a request
// (e.g. from the server's auth middleware/context). Returning an error
// or an empty user ID yields 401. The endpoints fail closed (500) if
// it is nil, so a wiring mistake never silently opens them.
type TransportAuthFunc func(r *http.Request) (core.UserID, error)

// RegisterTransportRoutes mounts both transport endpoints on mux. The
// server's route table (owned by the backend agent) calls this once:
//
//	hub.RegisterTransportRoutes(mux, store, authUserID)
//
// Handlers are also exposed individually (TransportFrameHandler,
// TransportPollHandler) for muxes that prefer explicit wiring.
func (h *Hub) RegisterTransportRoutes(mux *http.ServeMux, store TransportStore, auth TransportAuthFunc) {
	mux.Handle("POST /api/v1/transport/frame", h.TransportFrameHandler(store, auth))
	mux.Handle("GET /api/v1/transport/poll", h.TransportPollHandler(auth))
}

// TransportFrameHandler handles POST /api/v1/transport/frame.
//
// The body is a raw core.Event JSON frame. The sender (from auth, never
// from the body) must be a non-banned member of event.ConversationID.
// If event.Message is present it is persisted first via
// store.CreateMessage after forcing SenderID/ConversationID from the
// authenticated user and the envelope, so the store assigns Seq and
// dedups retries on (sender, client_msg_id); the frame then forwarded
// is the re-marshalled event carrying the assigned Seq/ID. Without a
// message the raw posted bytes are forwarded unchanged. The frame goes
// to every OTHER non-banned member: onto their poll queue and via
// SendToUsers to their live websocket connections. Delivery is
// at-least-once (a retried post re-forwards); receivers dedup on
// message ID / (sender, client_msg_id). The sender's own other devices
// are not fanned out here — they resync from message history.
//
// Responses: 202 {"status":"accepted"} on success; 400 malformed
// body/frame or conversation mismatch; 401 unauthenticated; 403
// non-member or banned; 404 conversation not found; 405 wrong method;
// 500 unconfigured dependencies or store failure (nothing forwarded).
func (h *Hub) TransportFrameHandler(store TransportStore, auth TransportAuthFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeTransportError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		userID, ok := transportUser(w, r, auth)
		if !ok {
			return
		}
		if store == nil {
			writeTransportError(w, http.StatusInternalServerError, "transport endpoint not configured")
			return
		}

		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, transportMaxFrameBytes))
		if err != nil {
			writeTransportError(w, http.StatusBadRequest, "unreadable frame body")
			return
		}
		var event core.Event
		if err := json.Unmarshal(raw, &event); err != nil {
			writeTransportError(w, http.StatusBadRequest, "invalid event JSON")
			return
		}
		if event.ConversationID == "" {
			writeTransportError(w, http.StatusBadRequest, "missing conversation_id")
			return
		}

		conv, err := store.GetConversation(r.Context(), event.ConversationID)
		if err != nil {
			writeTransportError(w, core.HTTPStatus(err), "conversation lookup failed")
			return
		}
		if conv == nil || !conv.IsMember(userID) {
			writeTransportError(w, http.StatusForbidden, "not a member of this conversation")
			return
		}

		frame := raw
		if event.Message != nil {
			m := event.Message
			if m.ConversationID != "" && m.ConversationID != event.ConversationID {
				writeTransportError(w, http.StatusBadRequest, "message conversation_id does not match event")
				return
			}
			// Server-authoritative fields: never trust the client's
			// claimed sender, conversation, or seq.
			m.ConversationID = event.ConversationID
			m.SenderID = userID
			m.Seq = 0
			if m.Kind == "" {
				m.Kind = "text"
			}
			if err := store.CreateMessage(r.Context(), m); err != nil {
				// Persist-before-forward: a frame we could not store
				// is not fanned out, so poll/WS recipients never see
				// a message history cannot back.
				writeTransportError(w, core.HTTPStatus(err), "message persist failed")
				return
			}
			if event.Timestamp.IsZero() {
				event.Timestamp = time.Now().UTC()
			}
			if remarshalled, err := json.Marshal(event); err == nil {
				frame = remarshalled
			}
		}

		recipients := make([]core.UserID, 0, len(conv.Members))
		seen := make(map[core.UserID]struct{}, len(conv.Members))
		for _, member := range conv.Members {
			if member.UserID == userID || member.Banned {
				continue
			}
			if _, dup := seen[member.UserID]; dup {
				continue
			}
			seen[member.UserID] = struct{}{}
			recipients = append(recipients, member.UserID)
		}
		for _, uid := range recipients {
			h.enqueuePoll(uid, frame)
		}
		h.SendToUsers(recipients, frame)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}
}

// TransportPollHandler handles GET /api/v1/transport/poll?timeout=<s>.
//
// Long-polls for the oldest queued frame for the authenticated user:
// 200 with the raw frame JSON as soon as one is available, or 204 if
// the timeout expires first (default 25s, clamped to 60s; timeout=0 is
// an immediate check). Invalid or negative timeouts are 400. If the
// client disconnects, the handler returns without writing.
//
// LIMITATION (documented, do not overclaim): poll queues are in-memory,
// per-process and ephemeral — frames queued before a server restart, or
// dropped on queue overflow (1000/user, oldest first), are gone.
// Concurrent pollers for the same user compete: each frame is delivered
// to exactly one poller. Durable delivery is via
// GET /conversations/{id}/messages; poll is a latency optimization,
// not the reliability mechanism.
func (h *Hub) TransportPollHandler(auth TransportAuthFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeTransportError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		userID, ok := transportUser(w, r, auth)
		if !ok {
			return
		}
		timeout := pollDefaultTimeout
		if raw := r.URL.Query().Get("timeout"); raw != "" {
			secs, err := strconv.ParseFloat(raw, 64)
			if err != nil || secs < 0 {
				writeTransportError(w, http.StatusBadRequest, "invalid timeout")
				return
			}
			timeout = time.Duration(secs * float64(time.Second))
			if timeout > pollMaxTimeout {
				timeout = pollMaxTimeout
			}
		}

		timer := time.NewTimer(timeout)
		defer timer.Stop()
		for {
			if frame, found := h.pollPop(userID); found {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(frame)
				return
			}
			notify := h.pollNotifyChan(userID)
			select {
			case <-notify:
				continue // spurious or real wakeup: re-check the queue
			case <-timer.C:
				w.WriteHeader(http.StatusNoContent)
				return
			case <-r.Context().Done():
				return // client gone; nothing to write to
			}
		}
	}
}

// transportUser resolves and validates the authenticated user, writing
// the error response itself. Fail-closed on missing auth wiring.
func transportUser(w http.ResponseWriter, r *http.Request, auth TransportAuthFunc) (core.UserID, bool) {
	if auth == nil {
		writeTransportError(w, http.StatusInternalServerError, "transport endpoint not configured")
		return "", false
	}
	userID, err := auth(r)
	if err != nil || userID == "" {
		writeTransportError(w, http.StatusUnauthorized, "unauthorized")
		return "", false
	}
	return userID, true
}

func writeTransportError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":` + strconv.Quote(msg) + `}`))
}

// enqueuePoll appends frame to a user's poll queue, dropping (and
// debug-logging) the oldest frame when the bound is reached, then
// signals one waiting poller without blocking.
func (h *Hub) enqueuePoll(userID core.UserID, frame []byte) {
	h.pollMu.Lock()
	defer h.pollMu.Unlock()
	if h.pollQueues == nil {
		h.pollQueues = make(map[core.UserID]*pollQueue)
	}
	q := h.pollQueues[userID]
	if q == nil {
		q = &pollQueue{notify: make(chan struct{}, 1)}
		h.pollQueues[userID] = q
	}
	if len(q.frames) >= pollQueueLimit {
		// Shift left in place (bounded at 1000) so the backing array
		// is reused instead of growing without bound.
		copy(q.frames, q.frames[1:])
		q.frames[len(q.frames)-1] = nil
		q.frames = q.frames[:len(q.frames)-1]
		slog.Debug("ciphy: transport poll queue full, dropping oldest frame",
			"user_id", string(userID), "limit", pollQueueLimit)
	}
	q.frames = append(q.frames, frame)
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// pollPop removes and returns the oldest queued frame for userID.
func (h *Hub) pollPop(userID core.UserID) ([]byte, bool) {
	h.pollMu.Lock()
	defer h.pollMu.Unlock()
	q := h.pollQueues[userID]
	if q == nil || len(q.frames) == 0 {
		return nil, false
	}
	frame := q.frames[0]
	q.frames[0] = nil
	if len(q.frames) == 1 {
		q.frames = nil // release the backing array once drained
	} else {
		q.frames = q.frames[1:]
	}
	return frame, true
}

// pollNotifyChan returns (creating if needed) the wakeup channel a
// poller should wait on. Creating the queue under the same lock that
// enqueuePoll signals under is what makes wakeups lossless: a frame
// enqueued after the poller's empty check leaves its token in the
// buffered channel for the poller to consume.
func (h *Hub) pollNotifyChan(userID core.UserID) chan struct{} {
	h.pollMu.Lock()
	defer h.pollMu.Unlock()
	if h.pollQueues == nil {
		h.pollQueues = make(map[core.UserID]*pollQueue)
	}
	q := h.pollQueues[userID]
	if q == nil {
		q = &pollQueue{notify: make(chan struct{}, 1)}
		h.pollQueues[userID] = q
	}
	return q.notify
}
