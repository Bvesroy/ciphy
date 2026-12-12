// Code-room handlers: public salt lookup (code-info) and verifier-gated
// join (join-code) for kind=code_room conversations. See
// docs/architecture/interface-contract.md "Code rooms". The verifier
// (hex(SHA256(salt||code))) is a server-only join proof: it is accepted
// here, compared in constant time, and never returned to clients
// (core.Conversation.CodeVerifier is json:"-").
package server

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// isHexOfLen reports whether s is exactly n hex chars (either case).
func isHexOfLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// isLowerHexOfLen reports whether s is exactly n lowercase hex chars.
func isLowerHexOfLen(s string, n int) bool {
	return isHexOfLen(s, n) && s == strings.ToLower(s)
}

type codeInfoResponse struct {
	ConversationID core.ConversationID `json:"conversation_id"`
	Name           string              `json:"name"`
	CodeProtected  bool                `json:"code_protected"`
	CodeSalt       string              `json:"code_salt"`
}

// handleCodeInfo serves GET /conversations/{id}/code-info. Any
// authenticated user may fetch the (public) salt of a code room so they
// can derive the room key before joining; a missing conversation or a
// non-code-protected conversation is a 404 (no existence leak beyond
// what the unguessable 128-bit ID already implies).
func (s *Server) handleCodeInfo(w http.ResponseWriter, r *http.Request) {
	convID := core.ConversationID(r.PathValue("id"))
	conv, err := s.store.GetConversation(r.Context(), convID)
	if err != nil || conv == nil || !conv.CodeProtected {
		writeErrorResponse(w, fmt.Errorf("%w: conversation not found", core.ErrNotFound))
		return
	}
	writeJSONResponse(w, http.StatusOK, codeInfoResponse{
		ConversationID: conv.ID,
		Name:           conv.Name,
		CodeProtected:  true,
		CodeSalt:       conv.CodeSalt,
	})
}

type joinCodeRequest struct {
	CodeVerifier string `json:"code_verifier"`
}

// handleJoinCode serves POST /conversations/{id}/join-code. The verifier
// is rate-limited per user+conversation (a leaked verifier permits
// offline brute-force of weak codes, so online guessing must be slow),
// compared in constant time, and only then is membership granted. An
// already-member (non-banned) caller gets the conversation back
// idempotently; a banned member gets 403.
func (s *Server) handleJoinCode(w http.ResponseWriter, r *http.Request) {
	var req joinCodeRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	ctx := r.Context()
	me := currentUserID(r)
	convID := core.ConversationID(r.PathValue("id"))

	if ok, retry := s.authLimiter.allow("joincode:" + string(me) + ":" + string(convID)); !ok {
		if retry > 0 {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retry.Seconds())+1))
		}
		writeErrorResponse(w, fmt.Errorf("%w: too many join attempts", core.ErrRateLimited))
		return
	}

	conv, err := s.store.GetConversation(ctx, convID)
	if err != nil || conv == nil || !conv.CodeProtected {
		writeErrorResponse(w, fmt.Errorf("%w: conversation not found", core.ErrNotFound))
		return
	}
	conv = s.hydrateConversationMembers(ctx, conv)

	supplied := strings.ToLower(strings.TrimSpace(req.CodeVerifier))
	stored := strings.ToLower(conv.CodeVerifier)
	if subtle.ConstantTimeCompare([]byte(supplied), []byte(stored)) != 1 {
		writeErrorResponse(w, fmt.Errorf("%w: invalid room code", core.ErrUnauthorized))
		return
	}

	if m := conv.MemberByID(me); m != nil {
		if m.Banned {
			writeErrorResponse(w, fmt.Errorf("%w: banned from this conversation", core.ErrForbidden))
			return
		}
		writeJSONResponse(w, http.StatusOK, conv)
		return
	}

	member := core.Member{UserID: me, Role: core.RoleMember, JoinedAt: time.Now()}
	if err := s.store.AddMember(ctx, conv.ID, member); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(ctx, me, "room.join_code", string(conv.ID), "")
	if fresh, ferr := s.store.GetConversation(ctx, conv.ID); ferr == nil && fresh != nil {
		writeJSONResponse(w, http.StatusOK, s.hydrateConversationMembers(ctx, fresh))
		return
	}
	conv.Members = append(conv.Members, member)
	writeJSONResponse(w, http.StatusOK, conv)
}

// handleUserConnectInfo serves GET /users/by-username/{username}/connect-info.
// Any authenticated user may fetch it; it reveals only existence + the public
// salt (never the verifier), letting a connector compute the proof locally.
func (s *Server) handleUserConnectInfo(w http.ResponseWriter, r *http.Request) {
	username := core.NormalizeUsername(r.PathValue("username"))
	u, err := s.store.GetUserByUsername(r.Context(), username)
	if err != nil || u == nil || u.DisabledAt != nil {
		writeErrorResponse(w, fmt.Errorf("%w: user not found", core.ErrNotFound))
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"user_id":      u.ID,
		"username":     u.Username,
		"connect_salt": u.ConnectSalt,
		"protected":    u.ConnectVerifier != "",
	})
}

// purgeExpiredGuests tombstones expired guest accounts (hourly from the
// scheduler loop). Tombstoned guests are disabled, token/device-revoked and
// removed from conversations; their messages remain as history.
func (s *Server) purgeExpiredGuests() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	guests, err := s.store.ListExpiredGuests(ctx, time.Now())
	if err != nil {
		s.logger.Debug("server: ListExpiredGuests failed", "error", err)
		return
	}
	for i := range guests {
		g := guests[i]
		if terr := s.store.TombstoneUser(ctx, g.ID); terr != nil {
			s.logger.Warn("server: tombstone guest failed", "user", g.Username, "error", terr)
			continue
		}
		s.audit(ctx, "", "guest.purged", string(g.ID), "username="+g.Username)
	}
}
