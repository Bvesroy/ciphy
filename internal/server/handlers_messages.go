// Message handlers: send/list/search/edit/delete/pin/reactions/read/
// save/bookmark. Authorization: sender must be a non-banned member;
// edit/delete are sender-or-moderator; pin requires moderator+.
package server

import (
	"fmt"
	"net/http"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// createMessage is the shared ingress used by SendText and the transport
// frame relay: validates, rate-limits, persists (idempotent), broadcasts,
// and dispatches webhooks. It returns the stored message; dedup returns the
// original (created=false).
func (s *Server) createMessage(r *http.Request, sender core.UserID, conv *core.Conversation, m *core.Message) (*core.Message, error) {
	ctx := r.Context()
	if ok, _ := s.msgLimiter.allow(string(sender)); !ok {
		return nil, fmt.Errorf("%w: message rate limit exceeded", core.ErrRateLimited)
	}
	if m.Kind == "" {
		m.Kind = "text"
	}
	if err := core.ValidateMessageBody(m.Body, m.Kind); err != nil && len(m.FileIDs) == 0 {
		return nil, err
	}
	// DM blocking: neither party may send to a DM when either has blocked
	// the other.
	if conv.Kind == core.KindDM {
		for _, mem := range conv.Members {
			if mem.UserID == sender {
				continue
			}
			if blocked, _ := s.store.IsBlocked(ctx, sender, mem.UserID); blocked {
				return nil, fmt.Errorf("%w: recipient has blocked you", core.ErrBlocked)
			}
			if blocked, _ := s.store.IsBlocked(ctx, mem.UserID, sender); blocked {
				return nil, fmt.Errorf("%w: you have blocked the recipient", core.ErrBlocked)
			}
		}
	}
	if len(m.FileIDs) > 0 {
		for _, fid := range m.FileIDs {
			f, err := s.store.GetFile(ctx, fid)
			if err != nil {
				return nil, fmt.Errorf("%w: attachment file not found", core.ErrValidation)
			}
			if f.OwnerID != sender && f.ConversationID != conv.ID {
				return nil, fmt.Errorf("%w: attachment not usable in this conversation", core.ErrForbidden)
			}
		}
	}
	m.ConversationID = conv.ID
	m.SenderID = sender
	if m.ClientMsgID == "" {
		m.ClientMsgID = core.NewID()
	}
	if !m.Encrypted {
		m.Mentions = mergeMentions(m.Mentions, extractMentions(m.Body))
	}
	// Idempotency: store.CreateMessage dedups on (conversation, sender,
	// client_msg_id) and returns the original record in m.
	if err := s.store.CreateMessage(ctx, m); err != nil {
		return nil, err
	}
	stored := *m
	if s.metrics != nil {
		s.metrics.IncMessage()
	}
	scheduled := stored.ScheduledFor != nil && stored.ScheduledFor.After(time.Now())
	if !scheduled {
		audience := conversationAudience(conv)
		s.broadcastEvent(core.Event{
			Type:           "message.created",
			ConversationID: conv.ID,
			Message:        &stored,
			Timestamp:      time.Now(),
		}, audience)
		s.dispatchWebhooks(ctx, "message.created", &stored, audience)
	}
	return &stored, nil
}

func (s *Server) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	convID := core.ConversationID(r.PathValue("id"))
	conv, mem, ok := s.loadConversationForMember(w, r, convID)
	if !ok {
		return
	}
	_ = mem
	var m core.Message
	if !decodeJSONBody(w, r, &m, 4<<20) {
		return
	}
	stored, err := s.createMessage(r, currentUserID(r), conv, &m)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	writeJSONResponse(w, http.StatusCreated, stored)
}

func (s *Server) handleListMessages(w http.ResponseWriter, r *http.Request) {
	convID := core.ConversationID(r.PathValue("id"))
	if _, ok := s.loadConversationForRead(w, r, convID); !ok {
		return
	}
	beforeSeq := parseInt64Query(r, "before_seq")
	if beforeSeq == 0 {
		beforeSeq = parseInt64Query(r, "before")
	}
	limit := parseLimitQuery(r, 50, 200)
	pinnedOnly := r.URL.Query().Get("pinned") == "1" || r.URL.Query().Get("pinned") == "true"
	fetchLimit := limit
	if pinnedOnly {
		fetchLimit = 500 // filter after fetch; see below
	}
	msgs, err := s.store.ListMessages(r.Context(), convID, beforeSeq, fetchLimit)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	now := time.Now()
	out := make([]core.Message, 0, len(msgs))
	for _, m := range msgs {
		if m.ScheduledFor != nil && m.ScheduledFor.After(now) {
			continue // not due yet; scheduler delivers when due
		}
		if pinnedOnly && !m.Pinned {
			continue
		}
		out = append(out, m)
	}
	if pinnedOnly && len(out) > limit {
		out = out[:limit]
	}
	writeJSONResponse(w, http.StatusOK, out)
}

// handleListScheduled returns the caller's own not-yet-due scheduled messages.
func (s *Server) handleListScheduled(w http.ResponseWriter, r *http.Request) {
	limit := parseLimitQuery(r, 50, 200)
	msgs, err := s.store.ListScheduledByUser(r.Context(), currentUserID(r), limit)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	if msgs == nil {
		msgs = []core.Message{}
	}
	writeJSONResponse(w, http.StatusOK, msgs)
}

// handleCancelScheduled clears a message's scheduled time (sender only),
// making it visible immediately. Non-scheduled messages are a 409.
func (s *Server) handleCancelScheduled(w http.ResponseWriter, r *http.Request) {
	m, conv, _, ok := s.loadMessageForMember(w, r, core.MessageID(r.PathValue("id")))
	if !ok {
		return
	}
	if m.SenderID != currentUserID(r) {
		writeErrorResponse(w, fmt.Errorf("%w: only the sender may cancel a scheduled message", core.ErrForbidden))
		return
	}
	if m.ScheduledFor == nil {
		writeErrorResponse(w, fmt.Errorf("%w: message is not scheduled", core.ErrConflict))
		return
	}
	m.ScheduledFor = nil
	if err := s.store.UpdateMessage(r.Context(), m); err != nil {
		writeErrorResponse(w, err)
		return
	}
	now := time.Now()
	s.broadcastEvent(core.Event{Type: "message.created", ConversationID: conv.ID, Message: m, Timestamp: now}, conversationAudience(conv))
	s.dispatchWebhooks(r.Context(), "message.created", m, conversationAudience(conv))
	writeJSONResponse(w, http.StatusOK, m)
}

func (s *Server) handleSearchMessagesInConversation(w http.ResponseWriter, r *http.Request) {
	convID := core.ConversationID(r.PathValue("id"))
	if _, ok := s.loadConversationForRead(w, r, convID); !ok {
		return
	}
	q := r.URL.Query().Get("q")
	limit := parseLimitQuery(r, 50, 200)
	msgs, err := s.store.SearchMessages(r.Context(), currentUserID(r), q, limit)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	out := make([]core.Message, 0, len(msgs))
	for _, m := range msgs {
		if m.ConversationID == convID && !m.Encrypted && m.DeletedAt == nil {
			out = append(out, m)
		}
	}
	writeJSONResponse(w, http.StatusOK, out)
}

func (s *Server) handleSearchMessagesGlobal(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q == "" {
		writeJSONResponse(w, http.StatusOK, []core.Message{})
		return
	}
	limit := parseLimitQuery(r, 50, 200)
	msgs, err := s.store.SearchMessages(r.Context(), currentUserID(r), q, limit)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	out := make([]core.Message, 0, len(msgs))
	for _, m := range msgs {
		if !m.Encrypted && m.DeletedAt == nil {
			out = append(out, m)
		}
	}
	writeJSONResponse(w, http.StatusOK, out)
}

// loadMessageForMember resolves a message and requires membership in its
// conversation.
func (s *Server) loadMessageForMember(w http.ResponseWriter, r *http.Request, msgID core.MessageID) (*core.Message, *core.Conversation, *core.Member, bool) {
	m, err := s.store.GetMessage(r.Context(), msgID)
	if err != nil || m == nil {
		writeErrorResponse(w, fmt.Errorf("%w: message not found", core.ErrNotFound))
		return nil, nil, nil, false
	}
	conv, mem, ok := s.loadConversationForMember(w, r, m.ConversationID)
	if !ok {
		return nil, nil, nil, false
	}
	return m, conv, mem, true
}

func (s *Server) handleGetMessage(w http.ResponseWriter, r *http.Request) {
	m, _, _, ok := s.loadMessageForMember(w, r, core.MessageID(r.PathValue("id")))
	if !ok {
		return
	}
	writeJSONResponse(w, http.StatusOK, m)
}

func (s *Server) handleEditMessage(w http.ResponseWriter, r *http.Request) {
	m, conv, _, ok := s.loadMessageForMember(w, r, core.MessageID(r.PathValue("id")))
	if !ok {
		return
	}
	me := currentUserID(r)
	if m.SenderID != me {
		writeErrorResponse(w, fmt.Errorf("%w: only the sender may edit a message", core.ErrForbidden))
		return
	}
	if m.DeletedAt != nil {
		writeErrorResponse(w, fmt.Errorf("%w: cannot edit a deleted message", core.ErrValidation))
		return
	}
	var req struct {
		Body string `json:"body"`
	}
	if !decodeJSONBody(w, r, &req, 256<<10) {
		return
	}
	if err := core.ValidateMessageBody(req.Body, m.Kind); err != nil {
		writeErrorResponse(w, err)
		return
	}
	m.Body = req.Body
	now := time.Now()
	m.EditedAt = &now
	if !m.Encrypted {
		m.Mentions = mergeMentions(extractMentions(req.Body))
	}
	if err := s.store.UpdateMessage(r.Context(), m); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.broadcastEvent(core.Event{Type: "message.updated", ConversationID: conv.ID, Message: m, Timestamp: now}, conversationAudience(conv))
	writeJSONResponse(w, http.StatusOK, m)
}

func (s *Server) handleDeleteMessage(w http.ResponseWriter, r *http.Request) {
	m, conv, mem, ok := s.loadMessageForMember(w, r, core.MessageID(r.PathValue("id")))
	if !ok {
		return
	}
	me := currentUserID(r)
	if m.SenderID != me {
		if err := requireMinRole(mem, core.RoleRank(core.RoleModerator), "delete others' messages"); err != nil {
			writeErrorResponse(w, err)
			return
		}
	}
	now := time.Now()
	m.DeletedAt = &now
	m.Body = ""
	m.Pinned = false
	if err := s.store.UpdateMessage(r.Context(), m); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(r.Context(), me, "message.delete", string(m.ID), string(conv.ID))
	s.broadcastEvent(core.Event{Type: "message.updated", ConversationID: conv.ID, Message: m, Timestamp: now}, conversationAudience(conv))
	writeJSONResponse(w, http.StatusOK, m)
}

func (s *Server) handlePinMessage(w http.ResponseWriter, r *http.Request) {
	m, conv, mem, ok := s.loadMessageForMember(w, r, core.MessageID(r.PathValue("id")))
	if !ok {
		return
	}
	// Pinning: moderators+ in groups/communities; any member in a DM
	// (1:1 pinning is a personal/room-level bookmark, spec Part 4.1 has
	// no role restriction for DMs).
	if conv.Kind != core.KindDM {
		if err := requireMinRole(mem, core.RoleRank(core.RoleModerator), "pin messages"); err != nil {
			writeErrorResponse(w, err)
			return
		}
	}
	var req struct {
		Pinned *bool `json:"pinned"`
	}
	// Body optional: absent means pin=true. decode errors only fail when a
	// body was actually sent.
	if r.ContentLength != 0 {
		if !decodeJSONBody(w, r, &req, 64<<10) {
			return
		}
	}
	pinned := true
	if req.Pinned != nil {
		pinned = *req.Pinned
	}
	m.Pinned = pinned
	if err := s.store.UpdateMessage(r.Context(), m); err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.broadcastEvent(core.Event{Type: "message.updated", ConversationID: conv.ID, Message: m, Timestamp: time.Now()}, conversationAudience(conv))
	writeJSONResponse(w, http.StatusOK, m)
}

func (s *Server) handleAddReaction(w http.ResponseWriter, r *http.Request) {
	m, conv, _, ok := s.loadMessageForMember(w, r, core.MessageID(r.PathValue("id")))
	if !ok {
		return
	}
	var req struct {
		Emoji string `json:"emoji"`
	}
	if !decodeJSONBody(w, r, &req, 16<<10) {
		return
	}
	if req.Emoji == "" {
		writeErrorResponse(w, fmt.Errorf("%w: emoji is required", core.ErrValidation))
		return
	}
	if len([]rune(req.Emoji)) > 16 {
		writeErrorResponse(w, fmt.Errorf("%w: emoji too long", core.ErrValidation))
		return
	}
	if err := s.store.AddReaction(r.Context(), m.ID, currentUserID(r), req.Emoji); err != nil {
		writeErrorResponse(w, err)
		return
	}
	updated, _ := s.store.GetMessage(r.Context(), m.ID)
	if updated == nil {
		updated = m
	}
	s.broadcastEvent(core.Event{Type: "message.updated", ConversationID: conv.ID, Message: updated, Timestamp: time.Now()}, conversationAudience(conv))
	writeJSONResponse(w, http.StatusOK, updated)
}

func (s *Server) handleRemoveReaction(w http.ResponseWriter, r *http.Request) {
	m, conv, _, ok := s.loadMessageForMember(w, r, core.MessageID(r.PathValue("id")))
	if !ok {
		return
	}
	emoji := r.URL.Query().Get("emoji")
	if emoji == "" {
		writeErrorResponse(w, fmt.Errorf("%w: emoji query parameter is required", core.ErrValidation))
		return
	}
	if err := s.store.RemoveReaction(r.Context(), m.ID, currentUserID(r), emoji); err != nil {
		writeErrorResponse(w, err)
		return
	}
	updated, _ := s.store.GetMessage(r.Context(), m.ID)
	if updated == nil {
		updated = m
	}
	s.broadcastEvent(core.Event{Type: "message.updated", ConversationID: conv.ID, Message: updated, Timestamp: time.Now()}, conversationAudience(conv))
	writeJSONResponse(w, http.StatusOK, updated)
}

func (s *Server) handleMarkRead(w http.ResponseWriter, r *http.Request) {
	convID := core.ConversationID(r.PathValue("id"))
	if _, _, ok := s.loadConversationForMember(w, r, convID); !ok {
		return
	}
	var req struct {
		Seq int64 `json:"seq"`
	}
	if !decodeJSONBody(w, r, &req, 16<<10) {
		return
	}
	if err := s.store.MarkRead(r.Context(), currentUserID(r), convID, req.Seq); err != nil {
		writeErrorResponse(w, err)
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{"status": "ok", "seq": req.Seq})
}

// handleReadMessageShortcut marks the conversation read up to a message.
func (s *Server) handleReadMessageShortcut(w http.ResponseWriter, r *http.Request) {
	m, conv, _, ok := s.loadMessageForMember(w, r, core.MessageID(r.PathValue("id")))
	if !ok {
		return
	}
	if err := s.store.MarkRead(r.Context(), currentUserID(r), conv.ID, m.Seq); err != nil {
		writeErrorResponse(w, err)
		return
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{"status": "ok", "seq": m.Seq})
}

func (s *Server) saveEntryHandler(kind string, save bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		m, _, _, ok := s.loadMessageForMember(w, r, core.MessageID(r.PathValue("id")))
		if !ok {
			return
		}
		var err error
		if save {
			err = s.store.SaveEntry(r.Context(), currentUserID(r), m.ID, kind)
		} else {
			err = s.store.UnsaveEntry(r.Context(), currentUserID(r), m.ID, kind)
		}
		if err != nil {
			writeErrorResponse(w, err)
			return
		}
		writeJSONResponse(w, http.StatusOK, map[string]any{"status": "ok"})
	}
}

func (s *Server) handleSaveMessage(w http.ResponseWriter, r *http.Request) {
	s.saveEntryHandler("saved", true)(w, r)
}
func (s *Server) handleUnsaveMessage(w http.ResponseWriter, r *http.Request) {
	s.saveEntryHandler("saved", false)(w, r)
}
func (s *Server) handleBookmarkMessage(w http.ResponseWriter, r *http.Request) {
	s.saveEntryHandler("bookmark", true)(w, r)
}
func (s *Server) handleUnbookmarkMessage(w http.ResponseWriter, r *http.Request) {
	s.saveEntryHandler("bookmark", false)(w, r)
}

func (s *Server) listEntriesHandler(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit := parseLimitQuery(r, 100, 500)
		msgs, err := s.store.ListEntries(r.Context(), currentUserID(r), kind, limit)
		if err != nil {
			writeErrorResponse(w, err)
			return
		}
		if msgs == nil {
			msgs = []core.Message{}
		}
		writeJSONResponse(w, http.StatusOK, msgs)
	}
}

func (s *Server) handleListSaved(w http.ResponseWriter, r *http.Request) {
	s.listEntriesHandler("saved")(w, r)
}
func (s *Server) handleListBookmarks(w http.ResponseWriter, r *http.Request) {
	s.listEntriesHandler("bookmark")(w, r)
}
