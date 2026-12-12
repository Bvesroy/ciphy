// Cycle D handlers: presence listing, single-webhook test delivery, and
// per-conversation read-sequence lookup.
package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

func (s *Server) handleListPresence(w http.ResponseWriter, r *http.Request) {
	presence, err := s.store.ListPresence(r.Context())
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	if presence == nil {
		presence = []core.Presence{}
	}
	writeJSONResponse(w, http.StatusOK, presence)
}

// sendWebhook delivers a single event to one webhook, HMAC-signed exactly
// like dispatchWebhooks in webhooks.go. It sends synchronously; callers
// that want async delivery launch it in a goroutine.
func (s *Server) sendWebhook(ctx context.Context, wh core.Webhook, event string, msg *core.Message) {
	payload, err := json.Marshal(map[string]any{
		"event":     event,
		"message":   msg,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	reqCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	req, rerr := http.NewRequestWithContext(reqCtx, http.MethodPost, wh.URL, bytes.NewReader(payload))
	if rerr != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Ciphy-Event", event)
	if wh.Secret != "" {
		mac := hmac.New(sha256.New, []byte(wh.Secret))
		mac.Write(payload)
		sig := hex.EncodeToString(mac.Sum(nil))
		req.Header.Set("X-Cipher-Signature", sig)
		req.Header.Set("X-Ciphy-Signature", sig)
	}
	resp, derr := client.Do(req)
	if derr != nil {
		s.logger.Debug("webhook delivery failed", "webhook", wh.ID, "error", derr)
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

func (s *Server) handleWebhookTest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	me := currentUserID(r)
	hooks, err := s.store.ListWebhooks(r.Context(), me)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	var target *core.Webhook
	for i := range hooks {
		if hooks[i].ID == id {
			target = &hooks[i]
			break
		}
	}
	if target == nil {
		writeErrorResponse(w, fmt.Errorf("%w: webhook not found", core.ErrNotFound))
		return
	}
	wh := *target
	go s.sendWebhook(r.Context(), wh, "webhook.test", nil)
	s.audit(r.Context(), me, "webhook.test", id, "")
	writeJSONResponse(w, http.StatusAccepted, map[string]any{"status": "sent", "webhook": id})
}

func (s *Server) handleGetReadSeq(w http.ResponseWriter, r *http.Request) {
	convID := core.ConversationID(r.PathValue("id"))
	conv, _, ok := s.loadConversationForMember(w, r, convID)
	if !ok {
		return
	}
	me := currentUserID(r)
	seq, err := s.store.ReadSeq(r.Context(), me, convID)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"conversation_id": conv.ID,
		"user_id":         me,
		"seq":             seq,
	})
}
