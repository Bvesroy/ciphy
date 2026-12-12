// HTTPS transport relay endpoints (POST /transport/frame, GET
// /transport/poll). Frames are core.Event JSON. Delivery here is ephemeral
// in-memory (bounded per-user queues): durable delivery remains
// GET /conversations/{id}/messages polling. See interface-contract.md.
package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

const (
	maxPollQueuePerUser = 1000
	maxFrameBytes       = 1 << 20
)

func (s *Server) handleTransportFrame(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFrameBytes))
	if err != nil {
		writeErrorResponse(w, fmt.Errorf("%w: reading frame: %w", core.ErrValidation, err))
		return
	}
	var ev core.Event
	_ = json.Unmarshal(body, &ev) // opaque frames without a message still relay
	sender := currentUserID(r)

	if ev.Message != nil && ev.ConversationID != "" {
		conv, err := s.store.GetConversation(r.Context(), ev.ConversationID)
		if err != nil || conv == nil {
			writeErrorResponse(w, fmt.Errorf("%w: conversation not found", core.ErrNotFound))
			return
		}
		conv = s.hydrateConversationMembers(r.Context(), conv)
		mem := conv.MemberByID(sender)
		if mem == nil || mem.Banned {
			writeErrorResponse(w, fmt.Errorf("%w: not a member of this conversation", core.ErrForbidden))
			return
		}
		stored, cerr := s.createMessage(r, sender, conv, ev.Message)
		if cerr != nil {
			writeErrorResponse(w, cerr)
			return
		}
		ev.Message = stored
		ev.ConversationID = conv.ID
		// Re-marshal so poll recipients see the stored (seq-assigned) form.
		if raw, merr := json.Marshal(ev); merr == nil {
			body = raw
		}
		// createMessage already broadcast via hub; enqueue copies for
		// pollers excluding the sender.
		s.enqueuePollFrame(conv, sender, body)
		writeJSONResponse(w, http.StatusAccepted, map[string]any{"status": "accepted", "id": stored.ID})
		return
	}

	// Opaque frame: fan out to conversation members if addressed, else 400.
	if ev.ConversationID == "" {
		writeErrorResponse(w, fmt.Errorf("%w: frame must carry conversation_id (or a message)", core.ErrValidation))
		return
	}
	conv, err := s.store.GetConversation(r.Context(), ev.ConversationID)
	if err != nil || conv == nil {
		writeErrorResponse(w, fmt.Errorf("%w: conversation not found", core.ErrNotFound))
		return
	}
	conv = s.hydrateConversationMembers(r.Context(), conv)
	if mem := conv.MemberByID(sender); mem == nil || mem.Banned {
		writeErrorResponse(w, fmt.Errorf("%w: not a member of this conversation", core.ErrForbidden))
		return
	}
	s.enqueuePollFrame(conv, sender, body)
	s.broadcastEvent(ev, conversationAudience(conv))
	writeJSONResponse(w, http.StatusAccepted, map[string]any{"status": "accepted"})
}

func (s *Server) enqueuePollFrame(conv *core.Conversation, except core.UserID, frame []byte) {
	s.transportMu.Lock()
	defer s.transportMu.Unlock()
	if s.transportQueues == nil {
		s.transportQueues = map[core.UserID][][]byte{}
	}
	for _, m := range conv.Members {
		if m.UserID == except || m.Banned {
			continue
		}
		q := s.transportQueues[m.UserID]
		q = append(q, frame)
		if len(q) > maxPollQueuePerUser {
			q = q[len(q)-maxPollQueuePerUser:]
		}
		s.transportQueues[m.UserID] = q
	}
}

func (s *Server) handleTransportPoll(w http.ResponseWriter, r *http.Request) {
	me := currentUserID(r)
	timeout := 25 * time.Second
	q := r.URL.Query()
	if v := q.Get("timeout_ms"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			timeout = time.Duration(n) * time.Millisecond
		}
	} else if v := q.Get("timeout"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			timeout = time.Duration(n) * time.Second
		} else if d, derr := time.ParseDuration(v); derr == nil && d >= 0 {
			timeout = d
		}
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		s.transportMu.Lock()
		queue := s.transportQueues[me]
		if len(queue) > 0 {
			frame := queue[0]
			s.transportQueues[me] = queue[1:]
			s.transportMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(frame)
			return
		}
		s.transportMu.Unlock()
		if time.Now().After(deadline) || r.Context().Err() != nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		select {
		case <-r.Context().Done():
			w.WriteHeader(http.StatusNoContent)
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}
