// Package server is Ciphy's HTTP/WebSocket API server. It implements every
// route in docs/architecture/interface-contract.md on top of the locked
// core types and the store.Store persistence boundary.
//
// Integration notes (written against sibling-agent contracts, verify at
// integration time):
//
//   - WS hub: hub.go (async-concurrency-specialist) provides
//     NewHub() *Hub with Register(UserID, *websocket.Conn),
//     Unregister(UserID, *websocket.Conn) and
//     SendToUsers([]UserID, []byte). This package only constructs the hub
//     via NewHub() and calls those methods; Register must NOT start its own
//     read pump — the /ws handler in handlers.go owns the per-connection
//     read loop (typing/presence/ping), and all writes go through
//     SendToUsers so the hub stays the single writer per conn.
//   - Passwords: internal/cryptoeng provides
//     HashPassword(string) (string, error) and
//     VerifyPassword(hash, password string) bool (Argon2id). See auth.go.
//   - Hook tokens: a per-user inbound-webhook token whose SHA-256 hash is
//     kept in a server-side map persisted to <FileDir>/../hooks.json
//     (0600). The raw token is returned exactly once by POST /hooks/token.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/observability"
	"github.com/Bvesroy/ciphy/internal/store"
)

// Defaults applied by New when Config fields are zero.
const (
	DefaultTokenTTL     = 30 * 24 * time.Hour
	DefaultMaxFileSize  = 512 << 20 // 512 MiB
	DefaultChunkSize    = 1 << 20   // 1 MiB
	DefaultFileDir      = "data/files"
	DefaultVersion      = "0.1.0-dev"
	defaultAuthBurst    = 20.0 // per-IP auth attempts burst
	defaultAuthRefill   = 20.0 / 60.0
	defaultMsgBurst     = 120.0 // per-user messages burst
	defaultMsgRefill    = 2.0   // messages per second sustained
	schedulerIntervalMS = 1000
)

// Config configures a Server. Store is required; every other field has
// a documented default.
type Config struct {
	Store            store.Store
	Version          string
	AdminUsers       []string // usernames (normalized) granted role "admin" at register time
	FederationSecret string   // CIPHY_FEDERATION_SECRET; empty disables federation ingest
	FileDir          string   // chunk storage root; hook tokens live in <Dir(FileDir)>/hooks.json
	MaxFileSize      int64    // bytes; default 512 MiB
	ChunkSize        int64    // bytes per file chunk; default 1 MiB
	TokenTTL         time.Duration
	HookTokenTTL     time.Duration // 0 = hook tokens never expire (revoke by re-issuing); reserved, see webhooks.go
	Logger           *slog.Logger
}

// Server is the Ciphy API server. Build with New, serve with Handler or
// ListenAndServe.
type Server struct {
	cfg      Config
	store    store.Store
	hub      *Hub
	mux      *http.ServeMux
	logger   *slog.Logger
	adminSet map[string]bool

	authLimiter *rateLimiter
	msgLimiter  *rateLimiter
	hooks       *hookTokenStore

	srv            *http.Server
	stopScheduler  chan struct{}
	schedulerDone  chan struct{}
	closeOnce      sync.Once
	deliveredMu    sync.Mutex
	deliveredSched map[core.MessageID]bool

	transportMu     sync.Mutex
	transportQueues map[core.UserID][][]byte
	metrics         *observability.Metrics
}

// New validates cfg, applies defaults, loads persisted hook tokens and
// starts the scheduled-message delivery loop.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("server: Config.Store is required: %w", core.ErrValidation)
	}
	if cfg.Version == "" {
		cfg.Version = DefaultVersion
	}
	if cfg.TokenTTL <= 0 {
		cfg.TokenTTL = DefaultTokenTTL
	}
	if cfg.MaxFileSize <= 0 {
		cfg.MaxFileSize = DefaultMaxFileSize
	}
	if cfg.ChunkSize <= 0 {
		cfg.ChunkSize = DefaultChunkSize
	}
	if cfg.FileDir == "" {
		cfg.FileDir = DefaultFileDir
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if err := os.MkdirAll(cfg.FileDir, 0o750); err != nil {
		return nil, fmt.Errorf("server: create file dir: %w", err)
	}
	hooks, err := loadHookTokenStore(filepath.Join(filepath.Dir(cfg.FileDir), "hooks.json"))
	if err != nil {
		return nil, fmt.Errorf("server: load hook tokens: %w", err)
	}
	adminSet := make(map[string]bool, len(cfg.AdminUsers))
	for _, u := range cfg.AdminUsers {
		if n := core.NormalizeUsername(u); n != "" {
			adminSet[n] = true
		}
	}
	s := &Server{
		cfg:            cfg,
		store:          cfg.Store,
		hub:            NewHub(), // hub.go (async agent) — see package doc
		logger:         logger,
		adminSet:       adminSet,
		authLimiter:    newRateLimiter(defaultAuthBurst, defaultAuthRefill),
		msgLimiter:     newRateLimiter(defaultMsgBurst, defaultMsgRefill),
		hooks:          hooks,
		stopScheduler:  make(chan struct{}),
		schedulerDone:  make(chan struct{}),
		deliveredSched: make(map[core.MessageID]bool),
		metrics:        observability.NewMetrics(),
	}
	s.mux = http.NewServeMux()
	s.registerRoutes(s.mux)
	go s.schedulerLoop()
	return s, nil
}

// Handler returns the root HTTP handler (routing + panic recovery).
func (s *Server) Handler() http.Handler {
	return s.recoverMiddleware(s.mux)
}

// ListenAndServe serves the API on addr (e.g. ":8787"). It returns nil on
// graceful Shutdown, http.ErrServerClosed is translated to nil.
func (s *Server) ListenAndServe(addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// No ReadTimeout/WriteTimeout globally: file download/upload
		// streams are legitimately long-lived; bodies are bounded
		// per-endpoint instead.
	}
	s.srv = srv
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops the HTTP server and the scheduler loop.
func (s *Server) Shutdown(ctx context.Context) error {
	s.stopSchedulerOnce()
	if s.srv != nil {
		return s.srv.Shutdown(ctx)
	}
	return nil
}

// Close stops the scheduler loop (HTTP shutdown is Shutdown's job).
func (s *Server) Close() error {
	s.stopSchedulerOnce()
	return nil
}

func (s *Server) stopSchedulerOnce() {
	s.closeOnce.Do(func() { close(s.stopScheduler) })
}

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.logger.Error("server: panic recovered", "panic", rec, "path", r.URL.Path)
				writeStatusError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// --- routing -------------------------------------------------------------

func (s *Server) registerRoutes(mux *http.ServeMux) {
	// Public endpoints (no bearer auth).
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /metrics", s.metrics.Handler().ServeHTTP) // Prometheus exposition (unauthenticated; put behind your proxy auth)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.HandleFunc("GET /.well-known/ciphy", s.handleWellKnown)
	mux.HandleFunc("GET /federation/v1/health", s.handleFederationHealth)
	mux.HandleFunc("POST /federation/v1/messages", s.handleFederationMessage)
	mux.HandleFunc("POST /hooks/{token}", s.handleInboundHook)
	mux.HandleFunc("POST /api/v1/hooks/{token}", s.handleInboundHook)

	// WebSocket: bearer header or ?token= query (see handleWS). Registered
	// with the query-aware middleware instead of requireAuth.
	wsHandler := s.requireAuthQuery(http.HandlerFunc(s.handleWS))
	mux.HandleFunc("GET /ws", wsHandler.ServeHTTP)
	mux.HandleFunc("GET /api/v1/ws", wsHandler.ServeHTTP)

	// API routes are registered both under /api/v1 (the contracted base)
	// and at the root, so clients/tests using either form work. ServeMux
	// gives literal segments precedence over wildcards (e.g.
	// /conversations/dm over /conversations/{id}/..., /hooks/token over
	// /hooks/{token}).
	route := func(method, pattern string, h http.HandlerFunc) {
		wrapped := s.requireAuth(h)
		mux.HandleFunc(method+" /api/v1"+pattern, wrapped.ServeHTTP)
		mux.HandleFunc(method+" "+pattern, wrapped.ServeHTTP)
	}
	public := func(method, pattern string, h http.HandlerFunc) {
		mux.HandleFunc(method+" /api/v1"+pattern, h)
		mux.HandleFunc(method+" "+pattern, h)
	}

	// Auth (public).
	public("POST", "/auth/register", s.handleRegister)
	public("POST", "/auth/login", s.handleLogin)
	public("POST", "/auth/guest", s.handleGuest)

	// Identity & devices.
	route("POST", "/auth/logout", s.handleLogout)
	route("GET", "/me", s.handleMe)
	route("GET", "/users/search", s.handleSearchUsers)
	route("GET", "/users/{id}", s.handleGetUser)
	route("GET", "/users/by-username/{username}/connect-info", s.handleUserConnectInfo)
	route("GET", "/devices", s.handleListDevices)
	route("POST", "/devices", s.handleCreateDevice)
	route("DELETE", "/devices/{id}", s.handleRevokeDevice)

	// Conversations & invites.
	route("POST", "/conversations", s.handleCreateConversation)
	route("GET", "/conversations", s.handleListConversations)
	route("POST", "/conversations/dm", s.handleFindOrCreateDM)
	route("GET", "/conversations/{id}", s.handleGetConversation)
	route("PATCH", "/conversations/{id}", s.handleUpdateConversation)
	route("POST", "/conversations/{id}/members", s.handleAddMember)
	route("DELETE", "/conversations/{id}/members/{uid}", s.handleRemoveMember)
	route("POST", "/conversations/{id}/ban", s.handleBanMember)
	route("POST", "/conversations/{id}/invites", s.handleCreateInvite)
	route("POST", "/invites/{code}/join", s.handleJoinInvite)
	route("GET", "/conversations/{id}/code-info", s.handleCodeInfo)
	route("POST", "/conversations/{id}/join-code", s.handleJoinCode)

	// Messages.
	route("POST", "/conversations/{id}/messages", s.handleSendMessage)
	route("GET", "/conversations/{id}/messages", s.handleListMessages)
	route("GET", "/conversations/{id}/messages/search", s.handleSearchMessagesInConversation)
	route("GET", "/messages/search", s.handleSearchMessagesGlobal)
	route("GET", "/messages/scheduled", s.handleListScheduled)
	route("GET", "/messages/{id}", s.handleGetMessage)
	route("PATCH", "/messages/{id}", s.handleEditMessage)
	route("DELETE", "/messages/{id}", s.handleDeleteMessage)
	route("POST", "/messages/{id}/pin", s.handlePinMessage)
	route("DELETE", "/messages/{id}/schedule", s.handleCancelScheduled)
	route("POST", "/messages/{id}/reactions", s.handleAddReaction)
	route("DELETE", "/messages/{id}/reactions", s.handleRemoveReaction)
	route("POST", "/messages/{id}/read", s.handleReadMessageShortcut)
	route("POST", "/conversations/{id}/read", s.handleMarkRead)
	route("GET", "/conversations/{id}/read", s.handleGetReadSeq)
	route("POST", "/messages/{id}/save", s.handleSaveMessage)
	route("DELETE", "/messages/{id}/save", s.handleUnsaveMessage)
	route("GET", "/saved", s.handleListSaved)
	route("POST", "/messages/{id}/bookmark", s.handleBookmarkMessage)
	route("DELETE", "/messages/{id}/bookmark", s.handleUnbookmarkMessage)
	route("GET", "/bookmarks", s.handleListBookmarks)

	// Social graph & moderation.
	route("POST", "/blocks", s.handleBlockUser)
	route("DELETE", "/blocks/{user_id}", s.handleUnblockUser)
	route("GET", "/blocks", s.handleListBlocks)
	route("POST", "/reports", s.handleCreateReport)

	// Files.
	route("POST", "/files/init", s.handleInitFile)
	route("PUT", "/files/{id}/chunks/{n}", s.handlePutChunk)
	route("POST", "/files/{id}/complete", s.handleCompleteFile)
	route("GET", "/files/{id}/chunks/{n}", s.handleGetChunk)
	route("GET", "/files", s.handleListFiles)
	route("GET", "/files/{id}/download", s.handleDownloadFile)
	route("GET", "/files/{id}/preview", s.handlePreviewFile)
	route("GET", "/files/{id}", s.handleGetFile)
	route("DELETE", "/files/{id}", s.handleDeleteFile)

	// HTTPS transport relay (ephemeral poll queues; durable via messages).
	route("POST", "/transport/frame", s.handleTransportFrame)
	route("GET", "/transport/poll", s.handleTransportPoll)

	// Presence.
	route("GET", "/presence", s.handleListPresence)
	route("PUT", "/presence", s.handleSetPresence)
	route("GET", "/presence/{user_id}", s.handleGetPresence)

	// Webhooks (outbound CRUD; inbound handled above + token creation).
	route("POST", "/webhooks", s.handleCreateWebhook)
	route("GET", "/webhooks", s.handleListWebhooks)
	route("DELETE", "/webhooks/{id}", s.handleDeleteWebhook)
	route("POST", "/webhooks/{id}/test", s.handleWebhookTest)
	route("POST", "/hooks/token", s.handleCreateHookToken)

	// Admin (platform role "admin"; enforced inside each handler).
	route("GET", "/admin/audit", s.handleAdminListAudit)
	route("GET", "/admin/reports", s.handleAdminListReports)
	route("POST", "/admin/reports/{id}/resolve", s.handleAdminResolveReport)
	route("POST", "/admin/users/{id}/disable", s.handleAdminDisableUser)
}

// --- health --------------------------------------------------------------

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": s.cfg.Version,
	})
}

func (s *Server) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	// store.Store has no Ping method; readiness = store configured.
	if s.store == nil {
		writeStatusError(w, http.StatusServiceUnavailable, "store not configured")
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"status":  "ready",
		"version": s.cfg.Version,
	})
}

// --- scheduled delivery --------------------------------------------------

func (s *Server) schedulerLoop() {
	defer close(s.schedulerDone)
	var ticks int
	ticker := time.NewTicker(schedulerIntervalMS * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopScheduler:
			return
		case <-ticker.C:
			s.deliverDueScheduled()
			ticks++
			if ticks >= 3600 { // hourly guest purge
				ticks = 0
				s.purgeExpiredGuests()
			}
		}
	}
}

func (s *Server) deliverDueScheduled() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	msgs, err := s.store.DueScheduled(ctx, time.Now(), 100)
	if err != nil {
		s.logger.Debug("server: DueScheduled failed", "error", err)
		return
	}
	for i := range msgs {
		m := msgs[i]
		s.deliveredMu.Lock()
		if s.deliveredSched[m.ID] {
			s.deliveredMu.Unlock()
			continue
		}
		s.deliveredSched[m.ID] = true
		s.deliveredMu.Unlock()

		updated := m
		updated.ScheduledFor = nil
		if err := s.store.UpdateMessage(ctx, &updated); err != nil {
			s.logger.Warn("server: clear scheduled_for failed", "message_id", m.ID, "error", err)
			continue
		}
		conv, err := s.store.GetConversation(ctx, m.ConversationID)
		if err != nil {
			continue
		}
		audience := conversationAudience(conv)
		s.broadcastEvent(core.Event{
			Type:           "message.created",
			ConversationID: m.ConversationID,
			Message:        &updated,
			Timestamp:      time.Now(),
		}, audience)
		s.dispatchWebhooks(ctx, "message.created", &updated, audience)
	}
}

// --- shared helpers ------------------------------------------------------

func writeJSONResponse(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// statusForError maps an error via core.HTTPStatus, with a string fallback
// for store errors that do not wrap the core sentinels (e.g. a bare
// "not found" from a store implementation) so clients still see the
// documented status instead of 500.
func statusForError(err error) int {
	if err == nil {
		return http.StatusOK
	}
	if st := core.HTTPStatus(err); st != http.StatusInternalServerError {
		return st
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "not found"), strings.Contains(msg, "no rows in result set"):
		return http.StatusNotFound
	case strings.Contains(msg, "unauthorized"), strings.Contains(msg, "invalid token"), strings.Contains(msg, "invalid credentials"):
		return http.StatusUnauthorized
	case strings.Contains(msg, "forbidden"), strings.Contains(msg, "blocked"), strings.Contains(msg, "banned"):
		return http.StatusForbidden
	case strings.Contains(msg, "already exists"), strings.Contains(msg, "duplicate"), strings.Contains(msg, "conflict"):
		return http.StatusConflict
	case strings.Contains(msg, "expired"), strings.Contains(msg, "exhausted"):
		return http.StatusGone
	case strings.Contains(msg, "validation"), strings.Contains(msg, "invalid"), strings.Contains(msg, "required"), strings.Contains(msg, "must be"):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func writeErrorResponse(w http.ResponseWriter, err error) {
	status := statusForError(err)
	msg := err.Error()
	// Unwrap a sentinel prefix we added ("...: not found") into a clean message.
	if idx := strings.LastIndex(msg, ": "); idx >= 0 {
		head := msg[:idx]
		if errors.Is(err, core.ErrNotFound) || errors.Is(err, core.ErrUnauthorized) ||
			errors.Is(err, core.ErrForbidden) || errors.Is(err, core.ErrValidation) ||
			errors.Is(err, core.ErrConflict) || errors.Is(err, core.ErrBlocked) {
			_ = head
			// Keep full context: clients/tests assert the {error} key and
			// status, and the wrapped detail is more useful than bare sentinel.
		}
	}
	writeJSONResponse(w, status, map[string]string{"error": msg})
}

func writeStatusError(w http.ResponseWriter, status int, msg string) {
	writeJSONResponse(w, status, map[string]string{"error": msg})
}

// decodeJSONBody decodes a bounded JSON request body. Returns false (and
// has already written the error) on malformed/oversized input.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) bool {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		writeErrorResponse(w, fmt.Errorf("%w: malformed JSON body", core.ErrValidation))
		return false
	}
	return true
}

func parseLimitQuery(r *http.Request, def, max int) int {
	limit := def
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > max {
		limit = max
	}
	if limit <= 0 {
		limit = def
	}
	return limit
}

func parseInt64Query(r *http.Request, name string) int64 {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

func (s *Server) audit(ctx context.Context, actor core.UserID, action, target, details string) {
	// Audit is best-effort: never fail the user-visible operation for it.
	_ = s.store.AddAudit(ctx, &core.AuditEvent{
		ID:        core.NewID(),
		ActorID:   actor,
		Action:    action,
		Target:    target,
		Details:   details,
		CreatedAt: time.Now(),
	})
}

func (s *Server) broadcastEvent(ev core.Event, recipients []core.UserID) {
	if s.hub == nil || len(recipients) == 0 {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now()
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	s.hub.SendToUsers(recipients, data)
}

// conversationAudience returns non-banned member IDs of conv.
func conversationAudience(conv *core.Conversation) []core.UserID {
	if conv == nil {
		return nil
	}
	var out []core.UserID
	for _, m := range conv.Members {
		if !m.Banned {
			out = append(out, m.UserID)
		}
	}
	return out
}

// audienceForUserEverywhere returns the union of members of every
// conversation userID belongs to (used for presence fan-out).
func (s *Server) audienceForUserEverywhere(ctx context.Context, userID core.UserID) []core.UserID {
	convs, err := s.store.ListConversationsByUser(ctx, userID)
	if err != nil {
		return nil
	}
	seen := map[core.UserID]bool{userID: true}
	var out []core.UserID
	for i := range convs {
		conv := &convs[i]
		// List implementations may omit members; hydrate when empty.
		if len(conv.Members) == 0 {
			if full, ferr := s.store.GetConversation(ctx, conv.ID); ferr == nil {
				conv = full
			}
		}
		for _, uid := range conversationAudience(conv) {
			if !seen[uid] {
				seen[uid] = true
				out = append(out, uid)
			}
		}
	}
	return out
}

// requireMember returns errForbidden unless u is a non-banned member, and a
// banned-specific forbidden error when banned (member==sender checks are
// enforced at every message/conversation/file endpoint via this helper).
func requireMemberRole(conv *core.Conversation, u core.UserID) (*core.Member, error) {
	if conv == nil {
		return nil, fmt.Errorf("%w: conversation not found", core.ErrNotFound)
	}
	m := conv.MemberByID(u)
	if m == nil {
		return nil, fmt.Errorf("%w: not a member of this conversation", core.ErrForbidden)
	}
	if m.Banned {
		return nil, fmt.Errorf("%w: banned from this conversation", core.ErrForbidden)
	}
	return m, nil
}

func requireMinRole(m *core.Member, minRank int, what string) error {
	if m == nil || core.RoleRank(m.Role) < minRank {
		return fmt.Errorf("%w: %s requires a higher role", core.ErrForbidden, what)
	}
	return nil
}

func isPlatformAdmin(u *core.User) bool {
	return u != nil && strings.EqualFold(u.Role, "admin")
}

var mentionRE = regexp.MustCompile(`@([A-Za-z0-9_.\-]{3,32})`)

// extractMentions pulls @username mentions out of plaintext. Encrypted
// bodies are never scanned by callers.
func extractMentions(body string) []string {
	matches := mentionRE.FindAllStringSubmatch(body, -1)
	seen := map[string]bool{}
	var out []string
	for _, mm := range matches {
		name := core.NormalizeUsername(mm[1])
		// Trim trailing punctuation captured by the char class.
		name = strings.Trim(name, ".-_")
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

func mergeMentions(groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range groups {
		for _, m := range g {
			n := core.NormalizeUsername(m)
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) hydrateConversationMembers(ctx context.Context, conv *core.Conversation) *core.Conversation {
	if conv == nil || len(conv.Members) > 0 {
		return conv
	}
	if full, err := s.store.GetConversation(ctx, conv.ID); err == nil && full != nil {
		return full
	}
	return conv
}

func clientIP(r *http.Request) string {
	// RemoteAddr is authoritative; X-Forwarded-For is only honored when
	// present on a single hop and is used solely as a rate-limit key.
	host := r.RemoteAddr
	if idx := strings.LastIndex(host, ":"); idx > 0 && !strings.Contains(host, "%") {
		// Strip :port for IPv4/hostnames; keep bracketed IPv6 intact-ish.
		if !strings.HasPrefix(host, "[") {
			host = host[:idx]
		}
	}
	host = strings.Trim(host, "[]")
	if host != "" {
		return host
	}
	return "unknown"
}
