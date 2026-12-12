// Non-message resource handlers: users, conversations (incl. DM
// find-or-create, members, ban, invites), presence, blocks, reports,
// admin, and the WebSocket endpoint. Message handlers live in
// handlers_messages.go; files in files.go; federation in federation.go;
// webhooks in webhooks.go.
//
// Authorization discipline: every conversation-scoped handler resolves the
// conversation, then requires membership (non-banned) before reading or
// mutating anything; role-gated actions additionally require a minimum
// member role rank (moderator+ = rank >= 2). Platform admins
// (User.Role == "admin") may moderate via the admin endpoints.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/gorilla/websocket"
)

// --- users ---------------------------------------------------------------

type userDetailResponse struct {
	ID          core.UserID   `json:"id"`
	Username    string        `json:"username"`
	DisplayName string        `json:"display_name"`
	Role        string        `json:"role"`
	CreatedAt   time.Time     `json:"created_at"`
	Devices     []core.Device `json:"devices"`
	User        *core.User    `json:"user"`
}

func (s *Server) buildUserDetail(r *http.Request, u *core.User) userDetailResponse {
	devices, _ := s.store.ListDevicesByUser(r.Context(), u.ID)
	return userDetailResponse{
		ID:          u.ID,
		Username:    u.Username,
		DisplayName: u.DisplayName,
		Role:        u.Role,
		CreatedAt:   u.CreatedAt,
		Devices:     nonRevokedDevices(devices),
		User:        u,
	}
}

type userSearchEntry struct {
	ID          core.UserID   `json:"id"`
	Username    string        `json:"username"`
	DisplayName string        `json:"display_name"`
	Role        string        `json:"role"`
	Guest       bool          `json:"guest,omitempty"`
	NoPassword  bool          `json:"no_password,omitempty"`
	Devices     []core.Device `json:"devices"`
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	targetID := core.UserID(r.PathValue("id"))
	target, err := s.store.GetUserByID(r.Context(), targetID)
	if err != nil || target == nil {
		writeErrorResponse(w, fmt.Errorf("%w: user not found", core.ErrNotFound))
		return
	}
	writeJSONResponse(w, http.StatusOK, s.buildUserDetail(r, target))
}

func (s *Server) handleSearchUsers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	limit := parseLimitQuery(r, 20, 50)
	users, err := s.store.SearchUsers(r.Context(), q, limit)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	supplied := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("connect_verifier")))
	out := make([]userSearchEntry, 0, len(users))
	for i := range users {
		u := &users[i]
		if u.DisabledAt != nil {
			continue
		}
		if u.ConnectVerifier != "" {
			if supplied == "" || len(supplied) != len(u.ConnectVerifier) ||
				subtle.ConstantTimeCompare([]byte(supplied), []byte(strings.ToLower(u.ConnectVerifier))) != 1 {
				continue // connect-protected: hidden without the correct code proof
			}
		}
		devices, _ := s.store.ListDevicesByUser(r.Context(), u.ID)
		out = append(out, userSearchEntry{
			ID:          u.ID,
			Username:    u.Username,
			DisplayName: u.DisplayName,
			Role:        u.Role,
			Guest:       u.Guest,
			NoPassword:  u.NoPassword,
			Devices:     nonRevokedDevices(devices),
		})
	}
	writeJSONResponse(w, http.StatusOK, out)
}

// --- conversations -------------------------------------------------------

var validConversationKinds = map[string]bool{
	core.KindDM: true, core.KindGroup: true, core.KindCommunity: true,
	core.KindChannel: true, core.KindRoomPublic: true, core.KindRoomPrivate: true,
	core.KindCodeRoom: true,
}

var validMemberRoles = map[string]bool{
	core.RoleOwner: true, core.RoleAdmin: true, core.RoleModerator: true, core.RoleMember: true,
}

type createConversationRequest struct {
	Kind          string        `json:"kind"`
	Name          string        `json:"name"`
	MemberUserIDs []core.UserID `json:"member_user_ids"`
	E2EE          bool          `json:"e2ee"`
	Public        bool          `json:"public"`
	// Code-room fields (kind=code_room only; ignored for other kinds).
	// CodeSalt is public (32 lowercase hex chars = 16 bytes); CodeVerifier
	// is the server-only join proof (64 hex) and is never serialized back.
	CodeSalt     string `json:"code_salt"`
	CodeVerifier string `json:"code_verifier"`
}

func (s *Server) handleCreateConversation(w http.ResponseWriter, r *http.Request) {
	var req createConversationRequest
	if !decodeJSONBody(w, r, &req, 256<<10) {
		return
	}
	ctx := r.Context()
	me := currentUserID(r)
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = core.KindGroup
	}
	if !validConversationKinds[kind] {
		writeErrorResponse(w, fmt.Errorf("%w: unknown conversation kind %q", core.ErrValidation, req.Kind))
		return
	}
	// Code rooms require a public salt and a join verifier; they are
	// code-protected regardless of the e2ee flag. For non-code kinds the
	// code fields are ignored (never stored).
	var codeSalt, codeVerifier string
	codeProtected := false
	if kind == core.KindCodeRoom {
		codeSalt = strings.TrimSpace(req.CodeSalt)
		codeVerifier = strings.TrimSpace(req.CodeVerifier)
		if !isLowerHexOfLen(codeSalt, 32) {
			writeErrorResponse(w, fmt.Errorf("%w: code_salt must be 32 lowercase hex chars", core.ErrValidation))
			return
		}
		if !isHexOfLen(codeVerifier, 64) {
			writeErrorResponse(w, fmt.Errorf("%w: code_verifier must be 64 hex chars", core.ErrValidation))
			return
		}
		codeVerifier = strings.ToLower(codeVerifier)
		codeProtected = true
	}
	seen := map[core.UserID]bool{me: true}
	members := []core.Member{{UserID: me, Role: core.RoleOwner, JoinedAt: time.Now()}}
	for _, uid := range req.MemberUserIDs {
		if uid == "" || seen[uid] {
			continue
		}
		seen[uid] = true
		target, err := s.store.GetUserByID(ctx, uid)
		if err != nil || target == nil {
			writeErrorResponse(w, fmt.Errorf("%w: member user %s not found", core.ErrValidation, uid))
			return
		}
		members = append(members, core.Member{UserID: uid, Role: core.RoleMember, JoinedAt: time.Now()})
	}
	conv := &core.Conversation{
		ID:            core.ConversationID(core.NewID()),
		Kind:          kind,
		Name:          strings.TrimSpace(req.Name),
		OwnerID:       me,
		Members:       members,
		Public:        req.Public,
		E2EE:          req.E2EE,
		CodeProtected: codeProtected,
		CodeSalt:      codeSalt,
		CodeVerifier:  codeVerifier,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}
	if err := s.store.CreateConversation(ctx, conv); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(ctx, me, "conversation.create", string(conv.ID), "kind="+kind)
	writeJSONResponse(w, http.StatusCreated, conv)
}

func (s *Server) handleListConversations(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	me := currentUserID(r)
	convs, err := s.store.ListConversationsByUser(ctx, me)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	if r.URL.Query().Get("public") == "true" {
		if pubs, err := s.store.ListPublicConversations(ctx, parseLimitQuery(r, 50, 100)); err == nil {
			seen := map[core.ConversationID]bool{}
			for _, c := range convs {
				seen[c.ID] = true
			}
			for _, c := range pubs {
				if !seen[c.ID] {
					convs = append(convs, c)
				}
			}
		}
	}
	out := make([]core.Conversation, 0, len(convs))
	for i := range convs {
		out = append(out, *s.hydrateConversationMembers(ctx, &convs[i]))
	}
	writeJSONResponse(w, http.StatusOK, out)
}

func (s *Server) loadConversationForMember(w http.ResponseWriter, r *http.Request, convID core.ConversationID) (*core.Conversation, *core.Member, bool) {
	conv, err := s.store.GetConversation(r.Context(), convID)
	if err != nil || conv == nil {
		writeErrorResponse(w, fmt.Errorf("%w: conversation not found", core.ErrNotFound))
		return nil, nil, false
	}
	conv = s.hydrateConversationMembers(r.Context(), conv)
	m, merr := requireMemberRole(conv, currentUserID(r))
	if merr != nil {
		writeErrorResponse(w, merr)
		return nil, nil, false
	}
	return conv, m, true
}

// canReadConversation allows members, plus any authenticated user for
// public conversations (metadata + history are public there).
func (s *Server) loadConversationForRead(w http.ResponseWriter, r *http.Request, convID core.ConversationID) (*core.Conversation, bool) {
	conv, err := s.store.GetConversation(r.Context(), convID)
	if err != nil || conv == nil {
		writeErrorResponse(w, fmt.Errorf("%w: conversation not found", core.ErrNotFound))
		return nil, false
	}
	conv = s.hydrateConversationMembers(r.Context(), conv)
	m := conv.MemberByID(currentUserID(r))
	if m != nil && m.Banned {
		writeErrorResponse(w, fmt.Errorf("%w: banned from this conversation", core.ErrForbidden))
		return nil, false
	}
	if m == nil && !conv.Public {
		writeErrorResponse(w, fmt.Errorf("%w: not a member of this conversation", core.ErrForbidden))
		return nil, false
	}
	return conv, true
}

func (s *Server) handleGetConversation(w http.ResponseWriter, r *http.Request) {
	convID := core.ConversationID(r.PathValue("id"))
	conv, ok := s.loadConversationForRead(w, r, convID)
	if !ok {
		return
	}
	writeJSONResponse(w, http.StatusOK, conv)
}

type updateConversationRequest struct {
	Name string `json:"name"`
}

func (s *Server) handleUpdateConversation(w http.ResponseWriter, r *http.Request) {
	var req updateConversationRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	conv, member, ok := s.loadConversationForMember(w, r, core.ConversationID(r.PathValue("id")))
	if !ok {
		return
	}
	if err := requireMinRole(member, core.RoleRank(core.RoleModerator), "renaming a conversation"); err != nil {
		writeErrorResponse(w, err)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErrorResponse(w, fmt.Errorf("%w: name is required", core.ErrValidation))
		return
	}
	conv.Name = name
	conv.UpdatedAt = time.Now()
	if err := s.store.UpdateConversation(r.Context(), conv); err != nil {
		writeErrorResponse(w, err)
		return
	}
	writeJSONResponse(w, http.StatusOK, conv)
}

type addMemberRequest struct {
	UserID core.UserID `json:"user_id"`
	Role   string      `json:"role"`
}

func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request) {
	var req addMemberRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	ctx := r.Context()
	conv, actor, ok := s.loadConversationForMember(w, r, core.ConversationID(r.PathValue("id")))
	if !ok {
		return
	}
	if err := requireMinRole(actor, core.RoleRank(core.RoleModerator), "adding members"); err != nil {
		writeErrorResponse(w, err)
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = core.RoleMember
	}
	if !validMemberRoles[role] {
		writeErrorResponse(w, fmt.Errorf("%w: unknown role %q", core.ErrValidation, req.Role))
		return
	}
	// You cannot grant a role at or above your own unless you are the
	// owner granting "owner", or the granted role is plain "member".
	if role != core.RoleMember && (actor.Role != core.RoleOwner || role != core.RoleOwner) {
		if core.RoleRank(role) >= core.RoleRank(actor.Role) {
			writeErrorResponse(w, fmt.Errorf("%w: cannot grant role %s", core.ErrForbidden, role))
			return
		}
	}
	target, err := s.store.GetUserByID(ctx, req.UserID)
	if err != nil || target == nil {
		writeErrorResponse(w, fmt.Errorf("%w: user not found", core.ErrValidation))
		return
	}
	existing := conv.MemberByID(req.UserID)
	if existing != nil {
		// Re-adding an existing member updates role (and unbans).
		if existing.Banned {
			_ = s.store.SetMemberBanned(ctx, conv.ID, req.UserID, false)
		}
		_ = s.store.SetMemberRole(ctx, conv.ID, req.UserID, role)
		s.audit(ctx, currentUserID(r), "conversation.member.role", string(conv.ID), "user="+string(req.UserID)+" role="+role)
		writeJSONResponse(w, http.StatusOK, core.Member{UserID: req.UserID, Role: role, JoinedAt: existing.JoinedAt})
		return
	}
	member := core.Member{UserID: req.UserID, Role: role, JoinedAt: time.Now()}
	if err := s.store.AddMember(ctx, conv.ID, member); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(ctx, currentUserID(r), "conversation.member.add", string(conv.ID), "user="+string(req.UserID)+" role="+role)
	writeJSONResponse(w, http.StatusCreated, member)
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	convID := core.ConversationID(r.PathValue("id"))
	targetID := core.UserID(r.PathValue("uid"))
	conv, actor, ok := s.loadConversationForMember(w, r, convID)
	if !ok {
		return
	}
	isSelf := targetID == currentUserID(r)
	if !isSelf {
		if err := requireMinRole(actor, core.RoleRank(core.RoleModerator), "removing members"); err != nil {
			writeErrorResponse(w, err)
			return
		}
	}
	target := conv.MemberByID(targetID)
	if target == nil {
		writeErrorResponse(w, fmt.Errorf("%w: user is not a member", core.ErrNotFound))
		return
	}
	if targetID == conv.OwnerID {
		writeErrorResponse(w, fmt.Errorf("%w: the conversation owner cannot be removed", core.ErrForbidden))
		return
	}
	if !isSelf && actor.Role != core.RoleOwner && core.RoleRank(target.Role) >= core.RoleRank(actor.Role) {
		writeErrorResponse(w, fmt.Errorf("%w: cannot remove a member with an equal or higher role", core.ErrForbidden))
		return
	}
	if err := s.store.RemoveMember(ctx, convID, targetID); err != nil {
		writeErrorResponse(w, err)
		return
	}
	action := "conversation.member.remove"
	if isSelf {
		action = "conversation.member.leave"
	}
	s.audit(ctx, currentUserID(r), action, string(convID), "user="+string(targetID))
	writeJSONResponse(w, http.StatusOK, map[string]any{"status": "ok"})
}

type banMemberRequest struct {
	UserID core.UserID `json:"user_id"`
	Banned *bool       `json:"banned"`
}

func (s *Server) handleBanMember(w http.ResponseWriter, r *http.Request) {
	var req banMemberRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	ctx := r.Context()
	conv, actor, ok := s.loadConversationForMember(w, r, core.ConversationID(r.PathValue("id")))
	if !ok {
		return
	}
	if err := requireMinRole(actor, core.RoleRank(core.RoleModerator), "banning members"); err != nil {
		writeErrorResponse(w, err)
		return
	}
	banned := true
	if req.Banned != nil {
		banned = *req.Banned
	}
	target := conv.MemberByID(req.UserID)
	if target == nil {
		writeErrorResponse(w, fmt.Errorf("%w: user is not a member", core.ErrNotFound))
		return
	}
	if req.UserID == conv.OwnerID {
		writeErrorResponse(w, fmt.Errorf("%w: the conversation owner cannot be banned", core.ErrForbidden))
		return
	}
	if actor.Role != core.RoleOwner && core.RoleRank(target.Role) >= core.RoleRank(actor.Role) && banned {
		writeErrorResponse(w, fmt.Errorf("%w: cannot ban a member with an equal or higher role", core.ErrForbidden))
		return
	}
	if err := s.store.SetMemberBanned(ctx, conv.ID, req.UserID, banned); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(ctx, currentUserID(r), "conversation.member.ban", string(conv.ID), "user="+string(req.UserID)+fmt.Sprintf(" banned=%v", banned))
	writeJSONResponse(w, http.StatusOK, core.Member{UserID: req.UserID, Role: target.Role, JoinedAt: target.JoinedAt, Banned: banned})
}

type createDMRequest struct {
	UserID       core.UserID `json:"user_id"`
	CodeVerifier string      `json:"code_verifier,omitempty"`
}

func (s *Server) handleFindOrCreateDM(w http.ResponseWriter, r *http.Request) {
	var req createDMRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	ctx := r.Context()
	me := currentUserID(r)
	other := req.UserID
	if other == "" || other == me {
		writeErrorResponse(w, fmt.Errorf("%w: user_id must be another user", core.ErrValidation))
		return
	}
	peer, err := s.store.GetUserByID(ctx, other)
	if err != nil || peer == nil {
		writeErrorResponse(w, fmt.Errorf("%w: user not found", core.ErrValidation))
		return
	}
	if peer.ConnectVerifier != "" {
		if ok, _ := s.authLimiter.allow("dmconnect:" + string(me) + ":" + string(other)); !ok {
			writeErrorResponse(w, fmt.Errorf("%w: too many connect attempts", core.ErrRateLimited))
			return
		}
		supplied := strings.ToLower(strings.TrimSpace(req.CodeVerifier))
		if supplied == "" || len(supplied) != len(peer.ConnectVerifier) ||
			subtle.ConstantTimeCompare([]byte(supplied), []byte(strings.ToLower(peer.ConnectVerifier))) != 1 {
			writeErrorResponse(w, fmt.Errorf("%w: connect password required", core.ErrForbidden))
			return
		}
	}
	if found, ferr := s.store.FindDM(ctx, me, other); ferr == nil && found != nil {
		writeJSONResponse(w, http.StatusOK, s.hydrateConversationMembers(ctx, found))
		return
	}
	now := time.Now()
	conv := &core.Conversation{
		ID:      core.ConversationID(core.NewID()),
		Kind:    core.KindDM,
		Name:    peer.Username,
		OwnerID: me,
		Members: []core.Member{
			{UserID: me, Role: core.RoleMember, JoinedAt: now},
			{UserID: other, Role: core.RoleMember, JoinedAt: now},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.store.CreateConversation(ctx, conv); err != nil {
		// Lost a create race: return the winner if it now exists.
		if found, ferr := s.store.FindDM(ctx, me, other); ferr == nil && found != nil {
			writeJSONResponse(w, http.StatusOK, s.hydrateConversationMembers(ctx, found))
			return
		}
		writeErrorResponse(w, err)
		return
	}
	writeJSONResponse(w, http.StatusCreated, conv)
}

// --- invites -------------------------------------------------------------

type createInviteRequest struct {
	MaxUses        *int     `json:"max_uses"`
	ExpiresInHours *float64 `json:"expires_in_hours"`
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	var req createInviteRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	ctx := r.Context()
	convID := core.ConversationID(r.PathValue("id"))
	_, _, ok := s.loadConversationForMember(w, r, convID)
	if !ok {
		return
	}
	maxUses := 1 // absent = single-use; explicit 0 = unlimited (core.Invite)
	if req.MaxUses != nil {
		maxUses = *req.MaxUses
	}
	if maxUses < 0 {
		writeErrorResponse(w, fmt.Errorf("%w: max_uses must be >= 0", core.ErrValidation))
		return
	}
	inv := &core.Invite{
		Code:           core.InviteCode(core.NewID()),
		ConversationID: convID,
		CreatedBy:      currentUserID(r),
		MaxUses:        maxUses,
		CreatedAt:      time.Now(),
	}
	if req.ExpiresInHours != nil && *req.ExpiresInHours > 0 {
		exp := time.Now().Add(time.Duration(*req.ExpiresInHours * float64(time.Hour)))
		inv.ExpiresAt = &exp
	}
	if err := s.store.CreateInvite(ctx, inv); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(ctx, currentUserID(r), "conversation.invite.create", string(convID), "code="+string(inv.Code))
	writeJSONResponse(w, http.StatusCreated, inv)
}

func (s *Server) handleJoinInvite(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	code := core.InviteCode(r.PathValue("code"))
	me := currentUserID(r)
	inv, err := s.store.GetInvite(ctx, code)
	if err != nil || inv == nil {
		writeErrorResponse(w, fmt.Errorf("%w: invite not found", core.ErrNotFound))
		return
	}
	conv, err := s.store.GetConversation(ctx, inv.ConversationID)
	if err != nil || conv == nil {
		writeErrorResponse(w, fmt.Errorf("%w: conversation not found", core.ErrNotFound))
		return
	}
	if m := conv.MemberByID(me); m != nil {
		if m.Banned {
			writeErrorResponse(w, fmt.Errorf("%w: banned from this conversation", core.ErrForbidden))
			return
		}
		// Already a member: joining is idempotent, do not consume a use.
		writeJSONResponse(w, http.StatusOK, conv)
		return
	}
	consumed, err := s.store.ConsumeInvite(ctx, code)
	if err != nil || consumed == nil {
		writeErrorResponse(w, fmt.Errorf("%w: invite expired or exhausted", core.ErrExpired))
		return
	}
	member := core.Member{UserID: me, Role: core.RoleMember, JoinedAt: time.Now()}
	if err := s.store.AddMember(ctx, conv.ID, member); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(ctx, me, "conversation.invite.join", string(conv.ID), "code="+string(code))
	conv.Members = append(conv.Members, member)
	writeJSONResponse(w, http.StatusOK, conv)
}

// --- presence ------------------------------------------------------------

var validPresenceStatuses = map[string]bool{
	"online": true, "away": true, "dnd": true, "offline": true,
}

type setPresenceRequest struct {
	Status string `json:"status"`
}

func (s *Server) handleSetPresence(w http.ResponseWriter, r *http.Request) {
	var req setPresenceRequest
	if !decodeJSONBody(w, r, &req, 16<<10) {
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	if !validPresenceStatuses[status] {
		writeErrorResponse(w, fmt.Errorf("%w: status must be one of online|away|dnd|offline", core.ErrValidation))
		return
	}
	ctx := r.Context()
	if err := s.store.SetPresence(ctx, currentUserID(r), status); err != nil {
		writeErrorResponse(w, err)
		return
	}
	presence, _ := s.store.GetPresence(ctx, currentUserID(r))
	if presence == nil {
		presence = &core.Presence{UserID: currentUserID(r), Status: status, LastSeen: time.Now()}
	}
	audience := s.audienceForUserEverywhere(ctx, currentUserID(r))
	s.broadcastEvent(core.Event{
		Type:      "presence",
		UserID:    currentUserID(r),
		Data:      map[string]any{"status": status},
		Timestamp: time.Now(),
	}, audience)
	writeJSONResponse(w, http.StatusOK, presence)
}

func (s *Server) handleGetPresence(w http.ResponseWriter, r *http.Request) {
	targetID := core.UserID(r.PathValue("user_id"))
	presence, err := s.store.GetPresence(r.Context(), targetID)
	if err != nil || presence == nil {
		// Never-set presence reads as offline rather than an error, so
		// clients can render a default avatar state without a 404 branch.
		writeJSONResponse(w, http.StatusOK, core.Presence{
			UserID:   targetID,
			Status:   "offline",
			LastSeen: time.Now(),
		})
		return
	}
	writeJSONResponse(w, http.StatusOK, presence)
}

// --- blocks & reports ----------------------------------------------------

type blockRequest struct {
	UserID core.UserID `json:"user_id"`
}

func (s *Server) handleBlockUser(w http.ResponseWriter, r *http.Request) {
	var req blockRequest
	if !decodeJSONBody(w, r, &req, 16<<10) {
		return
	}
	ctx := r.Context()
	me := currentUserID(r)
	if req.UserID == "" || req.UserID == me {
		writeErrorResponse(w, fmt.Errorf("%w: cannot block yourself", core.ErrValidation))
		return
	}
	target, err := s.store.GetUserByID(ctx, req.UserID)
	if err != nil || target == nil {
		writeErrorResponse(w, fmt.Errorf("%w: user not found", core.ErrValidation))
		return
	}
	if err := s.store.Block(ctx, me, req.UserID); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(ctx, me, "user.block", string(req.UserID), "")
	writeJSONResponse(w, http.StatusCreated, map[string]any{"status": "ok", "user_id": string(req.UserID)})
}

func (s *Server) handleUnblockUser(w http.ResponseWriter, r *http.Request) {
	targetID := core.UserID(r.PathValue("user_id"))
	if err := s.store.Unblock(r.Context(), currentUserID(r), targetID); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(r.Context(), currentUserID(r), "user.unblock", string(targetID), "")
	writeJSONResponse(w, http.StatusOK, map[string]any{"status": "ok", "user_id": string(targetID)})
}

func (s *Server) handleListBlocks(w http.ResponseWriter, r *http.Request) {
	blocked, err := s.store.ListBlocked(r.Context(), currentUserID(r))
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	if blocked == nil {
		blocked = []core.UserID{}
	}
	writeJSONResponse(w, http.StatusOK, blocked)
}

type createReportRequest struct {
	TargetType string `json:"target_type"`
	TargetID   string `json:"target_id"`
	Reason     string `json:"reason"`
}

func (s *Server) handleCreateReport(w http.ResponseWriter, r *http.Request) {
	var req createReportRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	targetType := strings.ToLower(strings.TrimSpace(req.TargetType))
	if targetType != "user" && targetType != "message" && targetType != "conversation" {
		writeErrorResponse(w, fmt.Errorf("%w: target_type must be user|message|conversation", core.ErrValidation))
		return
	}
	if strings.TrimSpace(req.TargetID) == "" {
		writeErrorResponse(w, fmt.Errorf("%w: target_id is required", core.ErrValidation))
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		writeErrorResponse(w, fmt.Errorf("%w: reason is required", core.ErrValidation))
		return
	}
	report := &core.Report{
		ID:         core.NewID(),
		ReporterID: currentUserID(r),
		TargetType: targetType,
		TargetID:   req.TargetID,
		Reason:     reason,
		Status:     "open",
		CreatedAt:  time.Now(),
	}
	if err := s.store.CreateReport(r.Context(), report); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(r.Context(), currentUserID(r), "report.create", report.TargetID, "target_type="+targetType)
	writeJSONResponse(w, http.StatusCreated, report)
}

// --- admin ---------------------------------------------------------------

func (s *Server) requirePlatformAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !isPlatformAdmin(currentUser(r)) {
		writeErrorResponse(w, fmt.Errorf("%w: admin role required", core.ErrForbidden))
		return false
	}
	return true
}

func (s *Server) handleAdminListAudit(w http.ResponseWriter, r *http.Request) {
	if !s.requirePlatformAdmin(w, r) {
		return
	}
	events, err := s.store.ListAudit(r.Context(), parseLimitQuery(r, 100, 500))
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	if events == nil {
		events = []core.AuditEvent{}
	}
	writeJSONResponse(w, http.StatusOK, events)
}

func (s *Server) handleAdminListReports(w http.ResponseWriter, r *http.Request) {
	if !s.requirePlatformAdmin(w, r) {
		return
	}
	reports, err := s.store.ListReports(r.Context(), r.URL.Query().Get("status"), parseLimitQuery(r, 100, 500))
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	if reports == nil {
		reports = []core.Report{}
	}
	writeJSONResponse(w, http.StatusOK, reports)
}

type resolveReportRequest struct {
	Status string `json:"status"`
}

func (s *Server) handleAdminResolveReport(w http.ResponseWriter, r *http.Request) {
	if !s.requirePlatformAdmin(w, r) {
		return
	}
	var req resolveReportRequest
	if !decodeJSONBody(w, r, &req, 16<<10) {
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	if status != "resolved" && status != "dismissed" && status != "open" {
		writeErrorResponse(w, fmt.Errorf("%w: status must be resolved|dismissed|open", core.ErrValidation))
		return
	}
	id := r.PathValue("id")
	if err := s.store.SetReportStatus(r.Context(), id, status); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(r.Context(), currentUserID(r), "admin.report.resolve", id, "status="+status)
	writeJSONResponse(w, http.StatusOK, map[string]any{"id": id, "status": status})
}

type disableUserRequest struct {
	Disabled *bool `json:"disabled"`
}

func (s *Server) handleAdminDisableUser(w http.ResponseWriter, r *http.Request) {
	if !s.requirePlatformAdmin(w, r) {
		return
	}
	var req disableUserRequest
	if !decodeJSONBody(w, r, &req, 16<<10) {
		return
	}
	disabled := true // absent field = disable (admin intent)
	if req.Disabled != nil {
		disabled = *req.Disabled
	}
	ctx := r.Context()
	targetID := core.UserID(r.PathValue("id"))
	target, err := s.store.GetUserByID(ctx, targetID)
	if err != nil || target == nil {
		writeErrorResponse(w, fmt.Errorf("%w: user not found", core.ErrNotFound))
		return
	}
	if targetID == currentUserID(r) && disabled {
		writeErrorResponse(w, fmt.Errorf("%w: an admin cannot disable themselves", core.ErrValidation))
		return
	}
	if err := s.store.SetUserDisabled(ctx, targetID, disabled); err != nil {
		writeErrorResponse(w, err)
		return
	}
	if disabled {
		// Kill live sessions immediately; middleware's disabled check is
		// the second line of defence.
		_ = s.store.RevokeUserTokens(ctx, targetID)
	}
	s.audit(ctx, currentUserID(r), "admin.user.disable", string(targetID), fmt.Sprintf("disabled=%v", disabled))
	writeJSONResponse(w, http.StatusOK, target.ToPublic())
}

// --- WebSocket -----------------------------------------------------------

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	// Self-hosted server: native (non-browser) clients send no Origin and
	// browsers are same-origin deployments; bearer/query auth is the gate.
	CheckOrigin: func(_ *http.Request) bool { return true },
}

type wsClientEvent struct {
	Type           string              `json:"type"`
	ConversationID core.ConversationID `json:"conversation_id"`
	Data           map[string]any      `json:"data"`
}

// handleWS upgrades the connection, registers it with the hub, and owns
// the read loop for client->server events: ping->pong, typing (relayed to
// other conversation members) and presence (persisted + relayed). All
// outbound frames go through hub.SendToUsers so the hub remains the only
// writer per connection.
func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		writeErrorResponse(w, fmt.Errorf("%w: missing bearer token", core.ErrUnauthorized))
		return
	}
	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		s.logger.Debug("server: ws upgrade failed", "error", err)
		return
	}
	if s.hub != nil {
		s.hub.Register(user.ID, conn)
	}
	defer func() {
		if s.hub != nil {
			s.hub.Unregister(user.ID, conn)
		}
		_ = conn.Close()
		// Best-effort last-seen: a disconnecting user reads as offline.
		_ = s.store.SetPresence(r.Context(), user.ID, "offline")
		audience := s.audienceForUserEverywhere(r.Context(), user.ID)
		s.broadcastEvent(core.Event{
			Type:      "presence",
			UserID:    user.ID,
			Data:      map[string]any{"status": "offline"},
			Timestamp: time.Now(),
		}, audience)
	}()
	_ = s.store.SetPresence(r.Context(), user.ID, "online")
	conn.SetReadLimit(64 << 10)
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var ev wsClientEvent
		if json.Unmarshal(data, &ev) != nil {
			continue
		}
		switch ev.Type {
		case "ping":
			s.broadcastEvent(core.Event{Type: "pong", Timestamp: time.Now()}, []core.UserID{user.ID})
		case "typing":
			s.handleWSTyping(r, user.ID, ev.ConversationID)
		case "presence":
			s.handleDSPresence(r, user.ID, ev.Data)
		}
	}
}

func (s *Server) handleWSTyping(r *http.Request, userID core.UserID, convID core.ConversationID) {
	if convID == "" {
		return
	}
	conv, err := s.store.GetConversation(r.Context(), convID)
	if err != nil || conv == nil {
		return
	}
	if _, err := requireMemberRole(conv, userID); err != nil {
		return
	}
	var others []core.UserID
	for _, uid := range conversationAudience(conv) {
		if uid != userID {
			others = append(others, uid)
		}
	}
	s.broadcastEvent(core.Event{
		Type:           "typing",
		ConversationID: convID,
		UserID:         userID,
		Timestamp:      time.Now(),
	}, others)
}

func (s *Server) handleDSPresence(r *http.Request, userID core.UserID, data map[string]any) {
	raw, _ := data["status"].(string)
	status := strings.ToLower(strings.TrimSpace(raw))
	if !validPresenceStatuses[status] {
		return
	}
	_ = s.store.SetPresence(r.Context(), userID, status)
	audience := s.audienceForUserEverywhere(r.Context(), userID)
	s.broadcastEvent(core.Event{
		Type:      "presence",
		UserID:    userID,
		Data:      map[string]any{"status": status},
		Timestamp: time.Now(),
	}, audience)
}
