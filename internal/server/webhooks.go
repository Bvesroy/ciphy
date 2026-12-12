// Outbound webhooks (message.created, file.uploaded, ...) with HMAC-signed
// POSTs, inbound hook tokens (POST /hooks/{token} -> system message), and
// the persisted hook-token store the server constructor loads.
package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// --- hook token store -------------------------------------------------------
// Raw hook tokens are returned exactly once (POST /hooks/token); only their
// SHA-256 hashes are persisted, in a 0600 JSON file next to the data dir.

type hookTokenStore struct {
	mu     sync.Mutex
	path   string
	byHash map[string]core.UserID // tokenHash -> user
	byUser map[core.UserID]string // user -> tokenHash
}

func loadHookTokenStore(path string) (*hookTokenStore, error) {
	h := &hookTokenStore{
		path:   path,
		byHash: map[string]core.UserID{},
		byUser: map[core.UserID]string{},
	}
	data, err := os.ReadFile(path) // #nosec G304 -- path built from server-generated IDs / operator-configured data dir, not client input
	if err != nil {
		if os.IsNotExist(err) {
			return h, nil
		}
		return nil, fmt.Errorf("read hook tokens: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return h, nil
	}
	if err := json.Unmarshal(data, &h.byHash); err != nil {
		return nil, fmt.Errorf("parse hook tokens: %w", err)
	}
	for hash, user := range h.byHash {
		h.byUser[user] = hash
	}
	return h, nil
}

func (h *hookTokenStore) persistLocked() error {
	data, err := json.Marshal(h.byHash)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(h.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	tmp := h.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.path)
}

func (h *hookTokenStore) has(userID core.UserID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.byUser[userID]
	return ok
}

// issue rotates the user's hook token and returns the raw value (once only).
func (h *hookTokenStore) issue(userID core.UserID) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate hook token: %w", err)
	}
	token := "ciphy_hook_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])
	h.mu.Lock()
	defer h.mu.Unlock()
	if old, ok := h.byUser[userID]; ok {
		delete(h.byHash, old)
	}
	h.byHash[hash] = userID
	h.byUser[userID] = hash
	if err := h.persistLocked(); err != nil {
		return "", err
	}
	return token, nil
}

func (h *hookTokenStore) lookup(raw string) (core.UserID, bool) {
	sum := sha256.Sum256([]byte(raw))
	hash := hex.EncodeToString(sum[:])
	h.mu.Lock()
	defer h.mu.Unlock()
	u, ok := h.byHash[hash]
	return u, ok
}

// --- outbound webhooks -------------------------------------------------------

type createWebhookRequest struct {
	URL    string   `json:"url"`
	Events []string `json:"events"`
	Secret string   `json:"secret"`
}

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var req createWebhookRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		writeErrorResponse(w, fmt.Errorf("%w: url must be an absolute http(s) URL", core.ErrValidation))
		return
	}
	if len(req.Events) == 0 {
		req.Events = []string{"message.created"}
	}
	secret := req.Secret
	if secret == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err == nil {
			secret = hex.EncodeToString(b)
		}
	}
	wh := &core.Webhook{
		ID:        core.NewID(),
		OwnerID:   currentUserID(r),
		URL:       req.URL,
		Events:    req.Events,
		Secret:    secret,
		Active:    true,
		CreatedAt: time.Now(),
	}
	if err := s.store.CreateWebhook(r.Context(), wh); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(r.Context(), wh.OwnerID, "webhook.create", wh.ID, wh.URL)
	// Secret is json:"-" on core.Webhook: never returned after creation.
	writeJSONResponse(w, http.StatusCreated, wh)
}

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	hooks, err := s.store.ListWebhooks(r.Context(), currentUserID(r))
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	if hooks == nil {
		hooks = []core.Webhook{}
	}
	writeJSONResponse(w, http.StatusOK, hooks)
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// Ownership check: only the owner's listing may contain it.
	hooks, err := s.store.ListWebhooks(r.Context(), currentUserID(r))
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	found := false
	for _, h := range hooks {
		if h.ID == id {
			found = true
			break
		}
	}
	if !found {
		writeErrorResponse(w, fmt.Errorf("%w: webhook not found", core.ErrNotFound))
		return
	}
	if err := s.store.DeleteWebhook(r.Context(), id); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(r.Context(), currentUserID(r), "webhook.delete", id, "")
	writeJSONResponse(w, http.StatusOK, map[string]any{"status": "ok"})
}

// dispatchWebhooks POSTs an HMAC-signed JSON payload to every active
// webhook subscribed to event (or "*"). Delivery is best-effort async: a
// failing endpoint never blocks the originating request. The audience
// parameter is accepted for future per-user filtering; v1 delivers to all
// matching webhooks on the server.
func (s *Server) dispatchWebhooks(ctx context.Context, event string, msg *core.Message, _ []core.UserID) { // audience reserved for per-user filtering (v2)
	hooks, err := s.store.ListActiveWebhooks(ctx)
	if err != nil {
		return
	}
	var matched []core.Webhook
	for _, h := range hooks {
		if !h.Active {
			continue
		}
		for _, e := range h.Events {
			if e == event || e == "*" {
				matched = append(matched, h)
				break
			}
		}
	}
	if len(matched) == 0 {
		return
	}
	payload, err := json.Marshal(map[string]any{
		"event":     event,
		"message":   msg,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return
	}
	for _, h := range matched {
		h := h
		go func() {
			client := &http.Client{Timeout: 5 * time.Second}
			reqCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second) // async delivery outlives the request by design
			defer cancel()
			req, rerr := http.NewRequestWithContext(reqCtx, http.MethodPost, h.URL, bytes.NewReader(payload))
			if rerr != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Ciphy-Event", event)
			if h.Secret != "" {
				mac := hmac.New(sha256.New, []byte(h.Secret))
				mac.Write(payload)
				req.Header.Set("X-Ciphy-Signature", hex.EncodeToString(mac.Sum(nil)))
			}
			resp, derr := client.Do(req)
			if derr != nil {
				s.logger.Debug("webhook delivery failed", "webhook", h.ID, "error", derr)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}
}

// --- inbound hooks -----------------------------------------------------------

func (s *Server) handleCreateHookToken(w http.ResponseWriter, r *http.Request) {
	raw, err := s.hooks.issue(currentUserID(r))
	if err != nil {
		writeErrorResponse(w, fmt.Errorf("issue hook token: %w", err))
		return
	}
	s.audit(r.Context(), currentUserID(r), "hook_token.issue", string(currentUserID(r)), "")
	writeJSONResponse(w, http.StatusOK, map[string]any{"token": raw, "hook_token": raw})
}

type inboundHookRequest struct {
	Text           string              `json:"text"`
	ConversationID core.ConversationID `json:"conversation_id"`
	Source         string              `json:"source"`
}

// handleInboundHook turns a POST /hooks/{token} into a system message in the
// given conversation (used by `ciphy notify` for git/CI notifications). The
// token identifies the acting user; membership is still required.
func (s *Server) handleInboundHook(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.hooks.lookup(r.PathValue("token"))
	if !ok {
		writeErrorResponse(w, fmt.Errorf("%w: invalid hook token", core.ErrUnauthorized))
		return
	}
	var req inboundHookRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	text := strings.TrimSpace(req.Text)
	if text == "" {
		writeErrorResponse(w, fmt.Errorf("%w: text is required", core.ErrValidation))
		return
	}
	if req.ConversationID == "" {
		writeErrorResponse(w, fmt.Errorf("%w: conversation_id is required", core.ErrValidation))
		return
	}
	// Inject the user into request context for the member loader.
	ctx := context.WithValue(r.Context(), authContextKey{}, &authInfo{User: &core.User{ID: userID}})
	r = r.WithContext(ctx)
	conv, _, ok2 := s.loadConversationForMember(w, r, req.ConversationID)
	if !ok2 {
		return
	}
	body := text
	if src := strings.TrimSpace(req.Source); src != "" {
		body = "[" + src + "] " + text
	}
	msg := &core.Message{
		Kind:           "system",
		Body:           body,
		ClientMsgID:    core.NewID(),
		ConversationID: conv.ID,
		SenderID:       userID,
	}
	if err := s.store.CreateMessage(r.Context(), msg); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.broadcastEvent(core.Event{
		Type: "message.created", ConversationID: conv.ID, Message: msg, Timestamp: time.Now(),
	}, conversationAudience(conv))
	s.dispatchWebhooks(r.Context(), "message.created", msg, conversationAudience(conv))
	s.audit(r.Context(), userID, "hook.message", string(conv.ID), req.Source)
	writeJSONResponse(w, http.StatusCreated, msg)
}
