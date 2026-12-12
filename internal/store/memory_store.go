package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// Compile-time proof MemoryStore satisfies the full Store contract.
var _ Store = (*MemoryStore)(nil)

// Semantics shared with the SQLite implementation (store_test.go is the
// conformance suite for BOTH; where behavior was a free choice, this file is
// the reference definition):
//
//   - Every value crossing the boundary is deep-copied in and out; callers
//     can never mutate stored state (or vice versa) through a returned slice,
//     map, or *time.Time.
//   - Missing rows return an error wrapping core.ErrNotFound. Duplicate
//     usernames/codes return core.ErrConflict. Expired/exhausted invites and
//     tokens return core.ErrExpired.
//   - limit <= 0 means "use the method's default page size" (50 for message
//     history/search, 100 elsewhere), never "unlimited" and never zero rows.
//   - ListMessages returns newest first (Seq DESC) — history paging walks
//     backwards via beforeSeq. Results within a page are NOT re-sorted ASC;
//     callers that render forward reverse client-side.
//   - CreateMessage dedups on (conversation_id, sender_id, client_msg_id)
//     when client_msg_id != "": a retry copies the ORIGINAL stored message
//     (same ID/Seq/CreatedAt) into *m and consumes no new Seq. Seq is
//     per-conversation, starts at 1, and only ever increases.
//   - MarkRead is monotonic: it never lowers a read position.
//   - RevokeDevice keeps the row (RevokedAt set, GetDevice still finds it)
//     but ListDevicesByUser hides revoked devices.
//   - GetInvite returns expired/exhausted invites; only ConsumeInvite
//     enforces expiry/uses (and increments Uses atomically with the check).
//   - Removals that are naturally idempotent (Unblock, UnsaveEntry,
//     RemoveReaction on an existing message, RevokeToken, DeleteWebhook,
//     RemoveMember of a non-member) succeed silently; removals of a missing
//     parent row (conversation, message, file) return ErrNotFound.
//   - UpdateConversation/UpdateMessage/UpdateFile replace the mutable
//     fields only; identity and ordering keys (Seq, CreatedAt) are
//     store-managed and immune to Update*. UpdateConversation replaces the
//     member list only when a non-nil Members slice is supplied; a nil
//     slice leaves membership untouched (use Add/Remove/Set*Member*).

const (
	defaultPageLimit    = 100
	defaultMessageLimit = 50
)

func normLimit(limit, def int) int {
	if limit <= 0 {
		return def
	}
	return limit
}

func nowUTC() time.Time { return time.Now().UTC() }

func notFound(what string, id any) error {
	return fmt.Errorf("%s %v: %w", what, id, core.ErrNotFound)
}

// --- clone helpers (deep-copy boundary) ------------------------------------

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

func cloneUser(u *core.User) core.User {
	c := *u
	c.DisabledAt = cloneTimePtr(u.DisabledAt)
	c.GuestExpiresAt = cloneTimePtr(u.GuestExpiresAt)
	return c
}

func cloneDevice(d *core.Device) core.Device {
	c := *d
	c.RevokedAt = cloneTimePtr(d.RevokedAt)
	return c
}

func cloneConversation(c *core.Conversation) core.Conversation {
	out := *c
	if c.Members != nil {
		out.Members = make([]core.Member, len(c.Members))
		copy(out.Members, c.Members)
	}
	return out
}

func cloneMessage(m *core.Message) core.Message {
	out := *m
	if m.WrappedKeys != nil {
		out.WrappedKeys = make(map[string]string, len(m.WrappedKeys))
		for k, v := range m.WrappedKeys {
			out.WrappedKeys[k] = v
		}
	}
	if m.FileIDs != nil {
		out.FileIDs = append([]core.FileID(nil), m.FileIDs...)
	}
	if m.Mentions != nil {
		out.Mentions = append([]string(nil), m.Mentions...)
	}
	if m.Reactions != nil {
		out.Reactions = make(map[string][]core.UserID, len(m.Reactions))
		for k, v := range m.Reactions {
			out.Reactions[k] = append([]core.UserID(nil), v...)
		}
	}
	out.ScheduledFor = cloneTimePtr(m.ScheduledFor)
	out.EditedAt = cloneTimePtr(m.EditedAt)
	out.DeletedAt = cloneTimePtr(m.DeletedAt)
	return out
}

func cloneFile(f *core.FileMeta) core.FileMeta {
	out := *f
	if f.ReceivedChunks != nil {
		out.ReceivedChunks = append([]int(nil), f.ReceivedChunks...)
	}
	out.ExpiresAt = cloneTimePtr(f.ExpiresAt)
	return out
}

func cloneInvite(inv *core.Invite) core.Invite {
	out := *inv
	out.ExpiresAt = cloneTimePtr(inv.ExpiresAt)
	return out
}

func cloneWebhook(w *core.Webhook) core.Webhook {
	out := *w
	if w.Events != nil {
		out.Events = append([]string(nil), w.Events...)
	}
	return out
}

// --- MemoryStore ------------------------------------------------------------

type tokenRec struct {
	userID    core.UserID
	deviceID  core.DeviceID
	expiresAt time.Time
	createdAt time.Time
}

type saveKey struct {
	userID core.UserID
	msgID  core.MessageID
	kind   string
}

type readKey struct {
	userID core.UserID
	convID core.ConversationID
}

type dedupKey struct {
	convID      core.ConversationID
	senderID    core.UserID
	clientMsgID string
}

// MemoryStore is a map+mutex Store for tests/dev. Safe for concurrent use.
type MemoryStore struct {
	mu sync.RWMutex

	usersByID     map[core.UserID]core.User
	userIDByName  map[string]core.UserID // normalized username -> id
	devices       map[core.DeviceID]core.Device
	tokens        map[string]tokenRec // tokenHash -> rec
	conversations map[core.ConversationID]core.Conversation
	messages      map[core.MessageID]core.Message
	dedup         map[dedupKey]core.MessageID
	seqCounter    map[core.ConversationID]int64
	readSeqs      map[readKey]int64
	saves         map[saveKey]time.Time // key -> saved-at (ordering)
	files         map[core.FileID]core.FileMeta
	invites       map[core.InviteCode]core.Invite
	blocks        map[core.UserID]map[core.UserID]bool // blocker -> set
	reports       map[string]core.Report
	audit         []core.AuditEvent // insertion order
	auditSeq      int64             // tie-breaker when CreatedAt equal
	auditSeqByID  map[string]int64
	presence      map[core.UserID]core.Presence
	webhooks      map[string]core.Webhook
}

// NewMemory returns an empty in-memory Store.
func NewMemory() *MemoryStore {
	return &MemoryStore{
		usersByID:     make(map[core.UserID]core.User),
		userIDByName:  make(map[string]core.UserID),
		devices:       make(map[core.DeviceID]core.Device),
		tokens:        make(map[string]tokenRec),
		conversations: make(map[core.ConversationID]core.Conversation),
		messages:      make(map[core.MessageID]core.Message),
		dedup:         make(map[dedupKey]core.MessageID),
		seqCounter:    make(map[core.ConversationID]int64),
		readSeqs:      make(map[readKey]int64),
		saves:         make(map[saveKey]time.Time),
		files:         make(map[core.FileID]core.FileMeta),
		invites:       make(map[core.InviteCode]core.Invite),
		blocks:        make(map[core.UserID]map[core.UserID]bool),
		reports:       make(map[string]core.Report),
		auditSeqByID:  make(map[string]int64),
		presence:      make(map[core.UserID]core.Presence),
		webhooks:      make(map[string]core.Webhook),
	}
}

// Close is a no-op for the in-memory store (kept for interface parity).
func (s *MemoryStore) Close() error { return nil }

// --- Users ------------------------------------------------------------------

func (s *MemoryStore) CreateUser(_ context.Context, u *core.User) error {
	if u == nil {
		return fmt.Errorf("create user: nil user: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	name := core.NormalizeUsername(u.Username)
	if name == "" {
		return fmt.Errorf("create user: empty username: %w", core.ErrValidation)
	}
	if _, exists := s.userIDByName[name]; exists {
		return fmt.Errorf("create user %q: %w", name, core.ErrConflict)
	}
	rec := cloneUser(u)
	if rec.ID == "" {
		rec.ID = core.UserID(core.NewID())
	}
	if _, exists := s.usersByID[rec.ID]; exists {
		return fmt.Errorf("create user %q: %w", rec.ID, core.ErrConflict)
	}
	rec.Username = name
	if rec.Role == "" {
		rec.Role = "user"
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = nowUTC()
	}
	s.usersByID[rec.ID] = rec
	s.userIDByName[name] = rec.ID
	// Reflect assigned identity back into the caller's struct.
	*u = cloneUser(&rec)
	return nil
}

func (s *MemoryStore) GetUserByUsername(_ context.Context, username string) (*core.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.userIDByName[core.NormalizeUsername(username)]
	if !ok {
		return nil, notFound("user", username)
	}
	rec0 := s.usersByID[id]
	rec := cloneUser(&rec0)
	return &rec, nil
}

func (s *MemoryStore) GetUserByID(_ context.Context, id core.UserID) (*core.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.usersByID[id]
	if !ok {
		return nil, notFound("user", id)
	}
	c := cloneUser(&rec)
	return &c, nil
}

func (s *MemoryStore) SearchUsers(_ context.Context, query string, limit int) ([]core.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]core.User, 0)
	for _, u := range s.usersByID {
		if q == "" || strings.Contains(strings.ToLower(u.Username), q) ||
			strings.Contains(strings.ToLower(u.DisplayName), q) {
			out = append(out, cloneUser(&u))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	if lim := normLimit(limit, defaultPageLimit); len(out) > lim {
		out = out[:lim]
	}
	return out, nil
}

func (s *MemoryStore) SetUserDisabled(_ context.Context, id core.UserID, disabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.usersByID[id]
	if !ok {
		return notFound("user", id)
	}
	if disabled {
		now := nowUTC()
		rec.DisabledAt = &now
	} else {
		rec.DisabledAt = nil
	}
	s.usersByID[id] = rec
	return nil
}

func (s *MemoryStore) SetUserRole(_ context.Context, id core.UserID, role string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.usersByID[id]
	if !ok {
		return notFound("user", id)
	}
	rec.Role = role
	s.usersByID[id] = rec
	return nil
}

// ListExpiredGuests returns non-disabled guests expired before now, oldest
// expiry first (mirrors the SQLite query's ORDER BY guest_expires_at, id).
func (s *MemoryStore) ListExpiredGuests(_ context.Context, now time.Time) ([]core.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.User, 0)
	for _, u := range s.usersByID {
		if u.Guest && u.GuestExpiresAt != nil && u.GuestExpiresAt.Before(now) && u.DisabledAt == nil {
			rec := u
			out = append(out, cloneUser(&rec))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].GuestExpiresAt.Equal(*out[j].GuestExpiresAt) {
			return out[i].GuestExpiresAt.Before(*out[j].GuestExpiresAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// TombstoneUser mirrors SQLiteStore.TombstoneUser: disable (preserving an
// existing DisabledAt), revoke tokens/devices, delete presence, remove all
// memberships; messages are kept. Missing user is ErrNotFound.
func (s *MemoryStore) TombstoneUser(_ context.Context, userID core.UserID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.usersByID[userID]
	if !ok {
		return notFound("user", userID)
	}
	now := nowUTC()
	if rec.DisabledAt == nil {
		rec.DisabledAt = &now
	}
	s.usersByID[userID] = rec
	for h, t := range s.tokens {
		if t.userID == userID {
			delete(s.tokens, h)
		}
	}
	for id, d := range s.devices {
		if d.UserID == userID && d.RevokedAt == nil {
			d.RevokedAt = &now
			s.devices[id] = d
		}
	}
	delete(s.presence, userID)
	for convID, conv := range s.conversations {
		kept := make([]core.Member, 0, len(conv.Members))
		for _, m := range conv.Members {
			if m.UserID != userID {
				kept = append(kept, m)
			}
		}
		conv.Members = kept
		s.conversations[convID] = conv
	}
	return nil
}

// --- Devices ----------------------------------------------------------------

func (s *MemoryStore) CreateDevice(_ context.Context, d *core.Device) error {
	if d == nil {
		return fmt.Errorf("create device: nil device: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := cloneDevice(d)
	if rec.ID == "" {
		rec.ID = core.DeviceID(core.NewID())
	}
	if _, exists := s.devices[rec.ID]; exists {
		return fmt.Errorf("create device %q: %w", rec.ID, core.ErrConflict)
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = nowUTC()
	}
	s.devices[rec.ID] = rec
	*d = cloneDevice(&rec)
	return nil
}

func (s *MemoryStore) GetDevice(_ context.Context, id core.DeviceID) (*core.Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.devices[id]
	if !ok {
		return nil, notFound("device", id)
	}
	c := cloneDevice(&rec)
	return &c, nil
}

func (s *MemoryStore) ListDevicesByUser(_ context.Context, userID core.UserID) ([]core.Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.Device, 0)
	for _, d := range s.devices {
		if d.UserID == userID && d.RevokedAt == nil {
			out = append(out, cloneDevice(&d))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *MemoryStore) RevokeDevice(_ context.Context, id core.DeviceID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.devices[id]
	if !ok {
		return notFound("device", id)
	}
	if rec.RevokedAt == nil {
		now := nowUTC()
		rec.RevokedAt = &now
	}
	s.devices[id] = rec
	return nil
}

// --- Tokens -----------------------------------------------------------------

func (s *MemoryStore) CreateToken(_ context.Context, userID core.UserID, deviceID core.DeviceID, tokenHash string, expiresAt time.Time) error {
	if tokenHash == "" {
		return fmt.Errorf("create token: empty hash: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[tokenHash] = tokenRec{userID: userID, deviceID: deviceID, expiresAt: expiresAt, createdAt: nowUTC()}
	return nil
}

func (s *MemoryStore) GetToken(_ context.Context, tokenHash string) (core.UserID, core.DeviceID, time.Time, error) {
	s.mu.RLock()
	rec, ok := s.tokens[tokenHash]
	s.mu.RUnlock()
	if !ok {
		return "", "", time.Time{}, notFound("token", tokenHash)
	}
	if !rec.expiresAt.IsZero() && !rec.expiresAt.After(nowUTC()) {
		return "", "", time.Time{}, fmt.Errorf("token expired: %w", core.ErrExpired)
	}
	return rec.userID, rec.deviceID, rec.expiresAt, nil
}

func (s *MemoryStore) RevokeToken(_ context.Context, tokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, tokenHash)
	return nil
}

func (s *MemoryStore) RevokeUserTokens(_ context.Context, userID core.UserID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, rec := range s.tokens {
		if rec.userID == userID {
			delete(s.tokens, h)
		}
	}
	return nil
}

func (s *MemoryStore) RevokeDeviceTokens(_ context.Context, deviceID core.DeviceID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, rec := range s.tokens {
		if rec.deviceID == deviceID {
			delete(s.tokens, h)
		}
	}
	return nil
}

// --- Conversations & members --------------------------------------------------

func (s *MemoryStore) CreateConversation(_ context.Context, c *core.Conversation) error {
	if c == nil {
		return fmt.Errorf("create conversation: nil conversation: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := cloneConversation(c)
	if rec.ID == "" {
		rec.ID = core.ConversationID(core.NewID())
	}
	if _, exists := s.conversations[rec.ID]; exists {
		return fmt.Errorf("create conversation %q: %w", rec.ID, core.ErrConflict)
	}
	// Dedupe members by user, preserving first occurrence.
	seen := make(map[core.UserID]bool, len(rec.Members))
	members := rec.Members[:0]
	for _, m := range rec.Members {
		if seen[m.UserID] {
			continue
		}
		seen[m.UserID] = true
		if m.JoinedAt.IsZero() {
			m.JoinedAt = nowUTC()
		}
		members = append(members, m)
	}
	rec.Members = members
	// A named owner who is not listed is still a member.
	if rec.OwnerID != "" && !seen[rec.OwnerID] {
		rec.Members = append([]core.Member{{
			UserID: rec.OwnerID, Role: core.RoleOwner, JoinedAt: nowUTC(),
		}}, rec.Members...)
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = nowUTC()
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = rec.CreatedAt
	}
	s.conversations[rec.ID] = rec
	*c = cloneConversation(&rec)
	return nil
}

func (s *MemoryStore) GetConversation(_ context.Context, id core.ConversationID) (*core.Conversation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.conversations[id]
	if !ok {
		return nil, notFound("conversation", id)
	}
	c := cloneConversation(&rec)
	return &c, nil
}

func (s *MemoryStore) ListConversationsByUser(_ context.Context, userID core.UserID) ([]core.Conversation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.Conversation, 0)
	for _, c := range s.conversations {
		for _, m := range c.Members {
			if m.UserID == userID {
				out = append(out, cloneConversation(&c))
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt) // recent activity first
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *MemoryStore) ListPublicConversations(_ context.Context, limit int) ([]core.Conversation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.Conversation, 0)
	for _, c := range s.conversations {
		if c.Public {
			out = append(out, cloneConversation(&c))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	if lim := normLimit(limit, defaultPageLimit); len(out) > lim {
		out = out[:lim]
	}
	return out, nil
}

func (s *MemoryStore) UpdateConversation(_ context.Context, c *core.Conversation) error {
	if c == nil {
		return fmt.Errorf("update conversation: nil conversation: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.conversations[c.ID]
	if !ok {
		return notFound("conversation", c.ID)
	}
	// Scalar fields only; Members are managed by Add/Remove/Set*Member*.
	rec.Kind = c.Kind
	rec.Name = c.Name
	rec.OwnerID = c.OwnerID
	rec.Public = c.Public
	rec.E2EE = c.E2EE
	if c.Members != nil {
		// An explicit member list replaces membership wholesale (dedupe by user).
		seen := make(map[core.UserID]bool, len(c.Members))
		members := make([]core.Member, 0, len(c.Members))
		for _, m := range c.Members {
			if seen[m.UserID] {
				continue
			}
			seen[m.UserID] = true
			members = append(members, m)
		}
		rec.Members = members
	}
	rec.UpdatedAt = c.UpdatedAt
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = nowUTC()
	}
	s.conversations[rec.ID] = rec
	*c = cloneConversation(&rec)
	return nil
}

func (s *MemoryStore) AddMember(_ context.Context, convID core.ConversationID, m core.Member) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.conversations[convID]
	if !ok {
		return notFound("conversation", convID)
	}
	for i := range rec.Members {
		if rec.Members[i].UserID == m.UserID {
			joined := rec.Members[i].JoinedAt
			rec.Members[i] = m // upsert
			if rec.Members[i].JoinedAt.IsZero() {
				rec.Members[i].JoinedAt = joined
			}
			s.conversations[convID] = rec
			return nil
		}
	}
	if m.JoinedAt.IsZero() {
		m.JoinedAt = nowUTC()
	}
	rec.Members = append(rec.Members, m)
	s.conversations[convID] = rec
	return nil
}

func (s *MemoryStore) RemoveMember(_ context.Context, convID core.ConversationID, userID core.UserID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.conversations[convID]
	if !ok {
		return notFound("conversation", convID)
	}
	out := rec.Members[:0]
	for _, m := range rec.Members {
		if m.UserID != userID {
			out = append(out, m)
		}
	}
	rec.Members = out
	s.conversations[convID] = rec
	return nil
}

func (s *MemoryStore) mutateMember(convID core.ConversationID, userID core.UserID, fn func(*core.Member)) error {
	rec, ok := s.conversations[convID]
	if !ok {
		return notFound("conversation", convID)
	}
	for i := range rec.Members {
		if rec.Members[i].UserID == userID {
			fn(&rec.Members[i])
			s.conversations[convID] = rec
			return nil
		}
	}
	return notFound("member", userID)
}

func (s *MemoryStore) SetMemberRole(_ context.Context, convID core.ConversationID, userID core.UserID, role string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mutateMember(convID, userID, func(m *core.Member) { m.Role = role })
}

func (s *MemoryStore) SetMemberBanned(_ context.Context, convID core.ConversationID, userID core.UserID, banned bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mutateMember(convID, userID, func(m *core.Member) { m.Banned = banned })
}

func (s *MemoryStore) FindDM(_ context.Context, a, b core.UserID) (*core.Conversation, error) {
	if a == b {
		return nil, fmt.Errorf("find dm: same user both sides: %w", core.ErrValidation)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.conversations {
		if c.Kind != core.KindDM {
			continue
		}
		if len(c.Members) != 2 {
			continue
		}
		ids := map[core.UserID]bool{c.Members[0].UserID: true, c.Members[1].UserID: true}
		if ids[a] && ids[b] {
			rec := cloneConversation(&c)
			return &rec, nil
		}
	}
	return nil, notFound("dm conversation", fmt.Sprintf("%s/%s", a, b))
}

// --- Messages ---------------------------------------------------------------

func (s *MemoryStore) CreateMessage(_ context.Context, m *core.Message) error {
	if m == nil {
		return fmt.Errorf("create message: nil message: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// Dedup first: a retry returns the original, consuming no Seq.
	if m.ClientMsgID != "" {
		key := dedupKey{convID: m.ConversationID, senderID: m.SenderID, clientMsgID: m.ClientMsgID}
		if id, exists := s.dedup[key]; exists {
			orig0 := s.messages[id]
			orig := cloneMessage(&orig0)
			*m = orig
			return nil
		}
	}

	rec := cloneMessage(m)
	if rec.ID == "" {
		rec.ID = core.MessageID(core.NewID())
	}
	if _, exists := s.messages[rec.ID]; exists {
		// Same explicit ID: treat as conflict unless it is the dedup path above.
		return fmt.Errorf("create message %q: %w", rec.ID, core.ErrConflict)
	}
	s.seqCounter[rec.ConversationID]++
	rec.Seq = s.seqCounter[rec.ConversationID]
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = nowUTC()
	}
	s.messages[rec.ID] = rec
	if rec.ClientMsgID != "" {
		s.dedup[dedupKey{convID: rec.ConversationID, senderID: rec.SenderID, clientMsgID: rec.ClientMsgID}] = rec.ID
	}
	*m = cloneMessage(&rec)
	return nil
}

func (s *MemoryStore) GetMessage(_ context.Context, id core.MessageID) (*core.Message, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.messages[id]
	if !ok {
		return nil, notFound("message", id)
	}
	c := cloneMessage(&rec)
	return &c, nil
}

func (s *MemoryStore) ListMessages(_ context.Context, convID core.ConversationID, beforeSeq int64, limit int) ([]core.Message, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.Message, 0)
	for _, m := range s.messages {
		if m.ConversationID != convID {
			continue
		}
		if beforeSeq > 0 && m.Seq >= beforeSeq {
			continue
		}
		out = append(out, cloneMessage(&m))
	}
	// Newest first (Seq DESC): history paging walks backwards.
	sort.Slice(out, func(i, j int) bool { return out[i].Seq > out[j].Seq })
	if lim := normLimit(limit, defaultMessageLimit); len(out) > lim {
		out = out[:lim]
	}
	return out, nil
}

func (s *MemoryStore) UpdateMessage(_ context.Context, m *core.Message) error {
	if m == nil {
		return fmt.Errorf("update message: nil message: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.messages[m.ID]
	if !ok {
		return notFound("message", m.ID)
	}
	// Replace editable fields; ID/Conversation/Sender/Seq/CreatedAt/Reactions
	// are store-managed and survive edits.
	rec.Kind = m.Kind
	rec.Body = m.Body
	rec.Encrypted = m.Encrypted
	if m.WrappedKeys != nil {
		rec.WrappedKeys = make(map[string]string, len(m.WrappedKeys))
		for k, v := range m.WrappedKeys {
			rec.WrappedKeys[k] = v
		}
	}
	rec.ReplyTo = m.ReplyTo
	rec.ForwardedFrom = m.ForwardedFrom
	rec.FileIDs = append([]core.FileID(nil), m.FileIDs...)
	rec.Mentions = append([]string(nil), m.Mentions...)
	rec.Pinned = m.Pinned
	rec.ScheduledFor = cloneTimePtr(m.ScheduledFor)
	rec.EditedAt = cloneTimePtr(m.EditedAt)
	rec.DeletedAt = cloneTimePtr(m.DeletedAt)
	s.messages[rec.ID] = rec
	*m = cloneMessage(&rec)
	return nil
}

func (s *MemoryStore) AddReaction(_ context.Context, msgID core.MessageID, userID core.UserID, emoji string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.messages[msgID]
	if !ok {
		return notFound("message", msgID)
	}
	if rec.Reactions == nil {
		rec.Reactions = make(map[string][]core.UserID)
	}
	for _, u := range rec.Reactions[emoji] {
		if u == userID {
			return nil // idempotent
		}
	}
	rec.Reactions[emoji] = append(rec.Reactions[emoji], userID)
	s.messages[msgID] = rec
	return nil
}

func (s *MemoryStore) RemoveReaction(_ context.Context, msgID core.MessageID, userID core.UserID, emoji string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.messages[msgID]
	if !ok {
		return notFound("message", msgID)
	}
	if users, exists := rec.Reactions[emoji]; exists {
		out := users[:0]
		for _, u := range users {
			if u != userID {
				out = append(out, u)
			}
		}
		if len(out) == 0 {
			delete(rec.Reactions, emoji)
		} else {
			rec.Reactions[emoji] = out
		}
		s.messages[msgID] = rec
	}
	return nil
}

func (s *MemoryStore) SearchMessages(_ context.Context, userID core.UserID, query string, limit int) ([]core.Message, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	s.mu.RLock()
	defer s.mu.RUnlock()
	// Visibility: only conversations where the user is a non-banned member.
	visible := make(map[core.ConversationID]bool)
	for id, c := range s.conversations {
		if c.IsMember(userID) {
			visible[id] = true
		}
	}
	out := make([]core.Message, 0)
	for _, m := range s.messages {
		if !visible[m.ConversationID] || m.DeletedAt != nil {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(m.Body), q) {
			continue
		}
		out = append(out, cloneMessage(&m))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].Seq > out[j].Seq
	})
	if lim := normLimit(limit, defaultMessageLimit); len(out) > lim {
		out = out[:lim]
	}
	return out, nil
}

func (s *MemoryStore) DueScheduled(_ context.Context, now time.Time, limit int) ([]core.Message, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.Message, 0)
	for _, m := range s.messages {
		if m.ScheduledFor == nil || m.DeletedAt != nil {
			continue
		}
		if m.ScheduledFor.After(now) {
			continue
		}
		out = append(out, cloneMessage(&m))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ScheduledFor.Before(*out[j].ScheduledFor)
	})
	if lim := normLimit(limit, defaultPageLimit); len(out) > lim {
		out = out[:lim]
	}
	return out, nil
}

func (s *MemoryStore) ListScheduledByUser(_ context.Context, userID core.UserID, limit int) ([]core.Message, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := nowUTC()
	out := make([]core.Message, 0)
	for _, m := range s.messages {
		if m.SenderID != userID || m.ScheduledFor == nil || m.DeletedAt != nil {
			continue
		}
		if !m.ScheduledFor.After(now) {
			continue
		}
		out = append(out, cloneMessage(&m))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ScheduledFor.Before(*out[j].ScheduledFor)
	})
	if lim := normLimit(limit, defaultPageLimit); len(out) > lim {
		out = out[:lim]
	}
	return out, nil
}

func (s *MemoryStore) MarkRead(_ context.Context, userID core.UserID, convID core.ConversationID, seq int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := readKey{userID: userID, convID: convID}
	if seq > s.readSeqs[key] {
		s.readSeqs[key] = seq
	}
	return nil
}

func (s *MemoryStore) ReadSeq(_ context.Context, userID core.UserID, convID core.ConversationID) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.readSeqs[readKey{userID: userID, convID: convID}], nil
}

// --- Saved / bookmarks --------------------------------------------------------

func (s *MemoryStore) SaveEntry(_ context.Context, userID core.UserID, msgID core.MessageID, kind string) error {
	if kind != "saved" && kind != "bookmark" {
		return fmt.Errorf("save entry: invalid kind %q: %w", kind, core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := saveKey{userID: userID, msgID: msgID, kind: kind}
	if _, exists := s.saves[key]; !exists {
		s.saves[key] = nowUTC()
	}
	return nil
}

func (s *MemoryStore) UnsaveEntry(_ context.Context, userID core.UserID, msgID core.MessageID, kind string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.saves, saveKey{userID: userID, msgID: msgID, kind: kind})
	return nil
}

func (s *MemoryStore) ListEntries(_ context.Context, userID core.UserID, kind string, limit int) ([]core.Message, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	type entry struct {
		msg     core.Message
		savedAt time.Time
	}
	entries := make([]entry, 0)
	for key, at := range s.saves {
		if key.userID != userID || key.kind != kind {
			continue
		}
		rec, ok := s.messages[key.msgID]
		if !ok || rec.DeletedAt != nil {
			continue
		}
		entries = append(entries, entry{msg: cloneMessage(&rec), savedAt: at})
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].savedAt.Equal(entries[j].savedAt) {
			return entries[i].savedAt.After(entries[j].savedAt) // most recently saved first
		}
		if !entries[i].msg.CreatedAt.Equal(entries[j].msg.CreatedAt) {
			return entries[i].msg.CreatedAt.After(entries[j].msg.CreatedAt)
		}
		return entries[i].msg.ID > entries[j].msg.ID
	})
	lim := normLimit(limit, defaultPageLimit)
	out := make([]core.Message, 0, min(len(entries), lim))
	for _, e := range entries {
		if len(out) >= lim {
			break
		}
		out = append(out, e.msg)
	}
	return out, nil
}

// --- Files --------------------------------------------------------------------

func (s *MemoryStore) CreateFile(_ context.Context, f *core.FileMeta) error {
	if f == nil {
		return fmt.Errorf("create file: nil file: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := cloneFile(f)
	if rec.ID == "" {
		rec.ID = core.FileID(core.NewID())
	}
	if _, exists := s.files[rec.ID]; exists {
		return fmt.Errorf("create file %q: %w", rec.ID, core.ErrConflict)
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = nowUTC()
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = rec.CreatedAt
	}
	s.files[rec.ID] = rec
	*f = cloneFile(&rec)
	return nil
}

func (s *MemoryStore) GetFile(_ context.Context, id core.FileID) (*core.FileMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.files[id]
	if !ok {
		return nil, notFound("file", id)
	}
	c := cloneFile(&rec)
	return &c, nil
}

// ListFilesByUser returns the union of files owned by the user and files
// in conversations where the user is a non-banned member. Files are keyed
// by ID in s.files, so the union is deduplicated by construction. Files
// with an empty ConversationID match only via ownership. Expired files are
// returned (handlers filter expiry separately), as before.
func (s *MemoryStore) ListFilesByUser(_ context.Context, userID core.UserID, limit int) ([]core.FileMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	visible := make(map[core.ConversationID]bool)
	for id, c := range s.conversations {
		if c.IsMember(userID) {
			visible[id] = true
		}
	}
	out := make([]core.FileMeta, 0)
	for _, f := range s.files {
		if f.OwnerID == userID || (f.ConversationID != "" && visible[f.ConversationID]) {
			out = append(out, cloneFile(&f))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	if lim := normLimit(limit, defaultPageLimit); len(out) > lim {
		out = out[:lim]
	}
	return out, nil
}

func (s *MemoryStore) UpdateFile(_ context.Context, f *core.FileMeta) error {
	if f == nil {
		return fmt.Errorf("update file: nil file: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.files[f.ID]
	if !ok {
		return notFound("file", f.ID)
	}
	upd := cloneFile(f)
	upd.CreatedAt = rec.CreatedAt // creation time is immutable
	if upd.UpdatedAt.IsZero() {
		upd.UpdatedAt = nowUTC()
	}
	s.files[rec.ID] = upd
	*f = cloneFile(&upd)
	return nil
}

func (s *MemoryStore) DeleteFile(_ context.Context, id core.FileID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.files[id]; !ok {
		return notFound("file", id)
	}
	delete(s.files, id)
	return nil
}

// --- Invites ------------------------------------------------------------------

func (s *MemoryStore) CreateInvite(_ context.Context, inv *core.Invite) error {
	if inv == nil {
		return fmt.Errorf("create invite: nil invite: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := cloneInvite(inv)
	if rec.Code == "" {
		rec.Code = core.InviteCode(core.NewID())
	}
	if _, exists := s.invites[rec.Code]; exists {
		return fmt.Errorf("create invite %q: %w", rec.Code, core.ErrConflict)
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = nowUTC()
	}
	s.invites[rec.Code] = rec
	*inv = cloneInvite(&rec)
	return nil
}

func (s *MemoryStore) GetInvite(_ context.Context, code core.InviteCode) (*core.Invite, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.invites[code]
	if !ok {
		return nil, notFound("invite", code)
	}
	c := cloneInvite(&rec)
	return &c, nil
}

func (s *MemoryStore) ConsumeInvite(_ context.Context, code core.InviteCode) (*core.Invite, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.invites[code]
	if !ok {
		return nil, notFound("invite", code)
	}
	if rec.ExpiresAt != nil && !rec.ExpiresAt.After(nowUTC()) {
		return nil, fmt.Errorf("invite %q expired: %w", code, core.ErrExpired)
	}
	if rec.MaxUses > 0 && rec.Uses >= rec.MaxUses {
		return nil, fmt.Errorf("invite %q exhausted: %w", code, core.ErrExpired)
	}
	rec.Uses++
	s.invites[code] = rec
	c := cloneInvite(&rec)
	return &c, nil
}

// --- Social graph & moderation --------------------------------------------------

func (s *MemoryStore) Block(_ context.Context, a, b core.UserID) error {
	if a == b {
		return fmt.Errorf("block: cannot block self: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blocks[a] == nil {
		s.blocks[a] = make(map[core.UserID]bool)
	}
	s.blocks[a][b] = true
	return nil
}

func (s *MemoryStore) Unblock(_ context.Context, a, b core.UserID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.blocks[a], b)
	return nil
}

func (s *MemoryStore) IsBlocked(_ context.Context, a, b core.UserID) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.blocks[a][b], nil
}

func (s *MemoryStore) ListBlocked(_ context.Context, a core.UserID) ([]core.UserID, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.UserID, 0, len(s.blocks[a]))
	for b := range s.blocks[a] {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func (s *MemoryStore) CreateReport(_ context.Context, r *core.Report) error {
	if r == nil {
		return fmt.Errorf("create report: nil report: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := *r
	if rec.ID == "" {
		rec.ID = core.NewID()
	}
	if _, exists := s.reports[rec.ID]; exists {
		return fmt.Errorf("create report %q: %w", rec.ID, core.ErrConflict)
	}
	if rec.Status == "" {
		rec.Status = "open"
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = nowUTC()
	}
	s.reports[rec.ID] = rec
	*r = rec
	return nil
}

func (s *MemoryStore) ListReports(_ context.Context, status string, limit int) ([]core.Report, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.Report, 0)
	for _, r := range s.reports {
		if status == "" || r.Status == status {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	if lim := normLimit(limit, defaultPageLimit); len(out) > lim {
		out = out[:lim]
	}
	return out, nil
}

func (s *MemoryStore) SetReportStatus(_ context.Context, id, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.reports[id]
	if !ok {
		return notFound("report", id)
	}
	rec.Status = status
	s.reports[id] = rec
	return nil
}

// --- Audit & presence -------------------------------------------------------------

func (s *MemoryStore) AddAudit(_ context.Context, e *core.AuditEvent) error {
	if e == nil {
		return fmt.Errorf("add audit: nil event: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := *e
	if rec.ID == "" {
		rec.ID = core.NewID()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = nowUTC()
	}
	s.auditSeq++
	s.audit = append(s.audit, rec)
	s.auditSeqByID[rec.ID] = s.auditSeq
	*e = rec
	return nil
}

func (s *MemoryStore) ListAudit(_ context.Context, limit int) ([]core.AuditEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := append([]core.AuditEvent(nil), s.audit...)
	// Most recent first; insertion order breaks CreatedAt ties.
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return s.auditSeqByID[out[i].ID] > s.auditSeqByID[out[j].ID]
	})
	if lim := normLimit(limit, defaultPageLimit); len(out) > lim {
		out = out[:lim]
	}
	return out, nil
}

func (s *MemoryStore) SetPresence(_ context.Context, userID core.UserID, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.presence[userID] = core.Presence{UserID: userID, Status: status, LastSeen: nowUTC()}
	return nil
}

func (s *MemoryStore) GetPresence(_ context.Context, userID core.UserID) (*core.Presence, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.presence[userID]
	if !ok {
		return nil, notFound("presence", userID)
	}
	c := rec
	return &c, nil
}

func (s *MemoryStore) ListPresence(_ context.Context) ([]core.Presence, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.Presence, 0, len(s.presence))
	for _, rec := range s.presence {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out, nil
}

// --- Webhooks -------------------------------------------------------------------

func (s *MemoryStore) CreateWebhook(_ context.Context, w *core.Webhook) error {
	if w == nil {
		return fmt.Errorf("create webhook: nil webhook: %w", core.ErrValidation)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := cloneWebhook(w)
	if rec.ID == "" {
		rec.ID = core.NewID()
	}
	if _, exists := s.webhooks[rec.ID]; exists {
		return fmt.Errorf("create webhook %q: %w", rec.ID, core.ErrConflict)
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = nowUTC()
	}
	s.webhooks[rec.ID] = rec
	*w = cloneWebhook(&rec)
	return nil
}

func (s *MemoryStore) ListWebhooks(_ context.Context, ownerID core.UserID) ([]core.Webhook, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.Webhook, 0)
	for _, w := range s.webhooks {
		if w.OwnerID == ownerID {
			out = append(out, cloneWebhook(&w))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *MemoryStore) DeleteWebhook(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.webhooks, id)
	return nil
}

func (s *MemoryStore) ListActiveWebhooks(_ context.Context) ([]core.Webhook, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]core.Webhook, 0)
	for _, w := range s.webhooks {
		if w.Active {
			out = append(out, cloneWebhook(&w))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}
