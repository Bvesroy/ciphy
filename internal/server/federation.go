// Federation v1 (ADR-0002): signed server-to-server message ingest plus
// discovery. Deliberately minimal — see docs/architecture/federation-design.md.
package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

func (s *Server) handleWellKnown(w http.ResponseWriter, _ *http.Request) {
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"server":     "ciphy",
		"version":    s.cfg.Version,
		"federation": s.cfg.FederationSecret != "",
		"api":        "/api/v1",
	})
}

func (s *Server) handleFederationHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"status": "ok", "version": s.cfg.Version,
	})
}

// federationEnvelope is the accepted ingest shape:
//
//	{"conversation_id":"...","message":{...core.Message...}}
//
// A flat core.Message with conversation_id set is also accepted.
type federationEnvelope struct {
	ConversationID core.ConversationID `json:"conversation_id"`
	Message        *core.Message       `json:"message"`
	FromServer     string              `json:"from_server"`
}

func (s *Server) handleFederationMessage(w http.ResponseWriter, r *http.Request) {
	if s.cfg.FederationSecret == "" {
		writeErrorResponse(w, fmt.Errorf("%w: federation is disabled on this server (set CIPHY_FEDERATION_SECRET)", core.ErrUnsupported))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		writeErrorResponse(w, fmt.Errorf("%w: reading body: %w", core.ErrValidation, err))
		return
	}
	sig := strings.TrimSpace(r.Header.Get("X-Ciphy-Signature"))
	mac := hmac.New(sha256.New, []byte(s.cfg.FederationSecret))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	if sig == "" || !hmac.Equal([]byte(strings.ToLower(sig)), []byte(expected)) {
		writeErrorResponse(w, fmt.Errorf("%w: invalid federation signature", core.ErrUnauthorized))
		return
	}
	var env federationEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		writeErrorResponse(w, fmt.Errorf("%w: malformed federation envelope", core.ErrValidation))
		return
	}
	msg := env.Message
	convID := env.ConversationID
	if msg == nil {
		var flat core.Message
		if err := json.Unmarshal(body, &flat); err != nil {
			writeErrorResponse(w, fmt.Errorf("%w: malformed federation message", core.ErrValidation))
			return
		}
		msg = &flat
		convID = flat.ConversationID
	}
	if convID == "" {
		convID = msg.ConversationID
	}
	if convID == "" || msg == nil {
		writeErrorResponse(w, fmt.Errorf("%w: conversation_id and message are required", core.ErrValidation))
		return
	}
	conv, err := s.store.GetConversation(r.Context(), convID)
	if err != nil || conv == nil {
		writeErrorResponse(w, fmt.Errorf("%w: conversation not found", core.ErrNotFound))
		return
	}
	conv = s.hydrateConversationMembers(r.Context(), conv)
	msg.ConversationID = convID
	if msg.Kind == "" {
		msg.Kind = "text"
	}
	if msg.ClientMsgID == "" {
		msg.ClientMsgID = core.NewID()
	}
	// Remote senders are not local members; ingestion relies on the HMAC
	// trust established by the shared federation secret (v1 limitation,
	// documented in ADR-0002). The message is stored verbatim (sender ID is
	// the remote server's user ID) and broadcast to local members.
	if err := s.store.CreateMessage(r.Context(), msg); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(r.Context(), "", "federation.message", string(convID), env.FromServer)
	s.broadcastEvent(core.Event{
		Type: "message.created", ConversationID: convID, Message: msg, Timestamp: time.Now(),
	}, conversationAudience(conv))
	writeJSONResponse(w, http.StatusAccepted, map[string]any{
		"status": "accepted", "id": msg.ID, "seq": msg.Seq,
	})
}
