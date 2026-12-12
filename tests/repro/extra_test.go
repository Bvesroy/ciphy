// Cycle B red-first specs (pins list filter + scheduled cancel/delivery).
//
// Written BEFORE the Cycle B implementation, against:
//   - docs/architecture/interface-contract.md messages section (lines 71-73:
//     scheduled_for on POST messages, POST /messages/{id}/pin {pinned});
//   - internal/server/handlers_messages.go: pin exists today and requires
//     moderator+ in non-DM conversations, any member in a DM (lines
//     261-268), but handleListMessages (lines 102-126) ignores any
//     `pinned` query param today;
//   - internal/server/server.go routes (lines 268-286): there is NO
//     GET /messages/scheduled and NO DELETE /messages/{id}/schedule today,
//     so TestScheduledCancel is expected to fail (404) pre-implementation.
//     The scheduler (schedulerIntervalMS=1000, server.go:54,351) clears
//     ScheduledFor and broadcasts when due (deliverDueScheduled, :363-400).
//
// Same package (repro_test) as repro_test.go, so its helpers are reused
// directly: newTestEnv, register, createGroup, sendMessage, sendScheduled
// (repro_test.go:383), listMessages, decodeMessages/decodeMessage/
// decodeConversation, countByClientMsgID, require2xx/requireStatus.
// repro_test.go is NOT edited; new helpers here are extra*-prefixed.
package repro_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// ---------------------------------------------------------------------------
// extra helpers (unique names; repro_test.go helpers are reused as-is).
// ---------------------------------------------------------------------------

func (e *testEnv) extraCreateDM(token string, other core.UserID) core.Conversation {
	e.t.Helper()
	status, b := e.doJSON(http.MethodPost, "/api/v1/conversations/dm", token, map[string]any{
		"user_id": string(other),
	})
	require2xx(e.t, "create DM", status, b)
	conv := decodeConversation(e.t, b)
	if conv.ID == "" {
		e.t.Fatalf("create DM: empty id (body=%s)", b)
	}
	return conv
}

func (e *testEnv) extraPinMessage(token string, msgID core.MessageID, pinned bool) (int, core.Message, []byte) {
	e.t.Helper()
	status, b := e.doJSON(http.MethodPost, "/api/v1/messages/"+string(msgID)+"/pin", token, map[string]any{
		"pinned": pinned,
	})
	var m core.Message
	if status >= 200 && status < 300 {
		m = decodeMessage(e.t, b)
	}
	return status, m, b
}

// extraListPinned GETs the conversation history with the Cycle B filter
// ?pinned=1. Decodes tolerantly like decodeMessages (bare array or
// wrapped under "messages").
func (e *testEnv) extraListPinned(token string, convID core.ConversationID) (int, []core.Message, []byte) {
	e.t.Helper()
	status, b := e.doJSON(http.MethodGet, messagesPath(convID)+"?pinned=1&limit=200", token, nil)
	var msgs []core.Message
	if status >= 200 && status < 300 {
		msgs = decodeMessages(e.t, b)
	}
	return status, msgs, b
}

// extraScheduledList GETs the caller's own scheduled messages
// (Cycle B: GET /api/v1/messages/scheduled).
func (e *testEnv) extraScheduledList(token string) (int, []core.Message, []byte) {
	e.t.Helper()
	status, b := e.doJSON(http.MethodGet, "/api/v1/messages/scheduled", token, nil)
	var msgs []core.Message
	if status >= 200 && status < 300 {
		msgs = decodeMessages(e.t, b)
	}
	return status, msgs, b
}

// extraCancelSchedule DELETEs a message's schedule
// (Cycle B: DELETE /api/v1/messages/{id}/schedule). Assumed semantics per
// the Cycle B task: clears scheduled_for (message becomes visible at
// once), sender only; it does NOT delete the message.
func (e *testEnv) extraCancelSchedule(token string, msgID core.MessageID) (int, []byte) {
	e.t.Helper()
	return e.doJSON(http.MethodDelete, "/api/v1/messages/"+string(msgID)+"/schedule", token, nil)
}

func extraCountByID(msgs []core.Message, id core.MessageID) int {
	n := 0
	for _, m := range msgs {
		if m.ID == id {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------------------
// (1) Pins list: ?pinned=1 returns exactly the pinned messages.
// Pin path per existing rules (handlers_messages.go:261-268): DM = any
// member; group = moderator+ (alice is the group owner below).
// ---------------------------------------------------------------------------

func extraPinsFlow(t *testing.T, e *testEnv, alice registered, conv core.Conversation, prefix string) {
	t.Helper()

	sendStatus, m1, b := e.sendMessage(alice.token, conv.ID, prefix+"-1", "first (to pin)")
	require2xx(t, "alice sends msg #1", sendStatus, b)
	if m1.ID == "" {
		t.Fatalf("alice msg #1: empty id (body=%s)", b)
	}
	sendStatus, m2, b := e.sendMessage(alice.token, conv.ID, prefix+"-2", "second (stays unpinned)")
	require2xx(t, "alice sends msg #2", sendStatus, b)
	if m2.ID == "" {
		t.Fatalf("alice msg #2: empty id (body=%s)", b)
	}

	status, pinnedMsg, b := e.extraPinMessage(alice.token, m1.ID, true)
	require2xx(t, "pin msg #1", status, b)
	if !pinnedMsg.Pinned {
		t.Errorf("pin response Pinned=false, want true (body=%s)", b)
	}

	status, pinned, b := e.extraListPinned(alice.token, conv.ID)
	require2xx(t, "GET ?pinned=1 after pin", status, b)
	// Errorf (not Fatalf) so the unpin / non-member assertions below are
	// also exercised in a single pre-implementation run.
	if len(pinned) != 1 {
		t.Errorf("GET ?pinned=1 after pinning msg #1: got %d messages, want exactly 1 (body=%s)", len(pinned), b)
	}
	if len(pinned) == 1 {
		if pinned[0].ID != m1.ID {
			t.Errorf("GET ?pinned=1 returned id %s, want pinned msg #1 %s", pinned[0].ID, m1.ID)
		}
		if !pinned[0].Pinned {
			t.Errorf("GET ?pinned=1 entry Pinned=false, want true")
		}
	}

	status, unpinnedMsg, b := e.extraPinMessage(alice.token, m1.ID, false)
	require2xx(t, "unpin msg #1", status, b)
	if unpinnedMsg.Pinned {
		t.Errorf("unpin response Pinned=true, want false (body=%s)", b)
	}

	status, pinned, b = e.extraListPinned(alice.token, conv.ID)
	require2xx(t, "GET ?pinned=1 after unpin", status, b)
	if len(pinned) != 0 {
		t.Errorf("GET ?pinned=1 after unpin: got %d messages, want empty list (body=%s)", len(pinned), b)
	}
}

func TestPinsList(t *testing.T) {
	t.Run("group-owner-pins", func(t *testing.T) {
		e := newTestEnv(t)
		alice := e.register("pinalice")
		bob := e.register("pinbob")
		carol := e.register("pincarol") // never a member
		conv := e.createGroup(alice.token, "pins-room", bob.user.ID)

		extraPinsFlow(t, e, alice, conv, "pin-group")

		// Non-member must not read the pinned list.
		status, _, b := e.extraListPinned(carol.token, conv.ID)
		requireStatus(t, "non-member GET ?pinned=1 (group)", status, http.StatusForbidden, b)
	})

	t.Run("dm-member-pins", func(t *testing.T) {
		e := newTestEnv(t)
		alice := e.register("pindmalice")
		bob := e.register("pindmbob")
		carol := e.register("pindmcarol") // never a member
		conv := e.extraCreateDM(alice.token, bob.user.ID)

		extraPinsFlow(t, e, alice, conv, "pin-dm")

		status, _, b := e.extraListPinned(carol.token, conv.ID)
		requireStatus(t, "non-member GET ?pinned=1 (dm)", status, http.StatusForbidden, b)
	})
}

// ---------------------------------------------------------------------------
// (2) Scheduled cancel: sender-scoped list + DELETE .../schedule.
// Bob's 403 attempt is made BEFORE alice's successful cancel so the
// expectation holds regardless of sender-vs-state check order, and so we
// can assert the failed attempt left the schedule intact.
// Pre-implementation this fails at GET /messages/scheduled (404 today).
// ---------------------------------------------------------------------------

func TestScheduledCancel(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register("schedalice")
	bob := e.register("schedbob")
	conv := e.createGroup(alice.token, "scheduled-cancel-room", bob.user.ID)

	due := time.Now().Add(time.Hour)
	status, sched, b := e.sendScheduled(alice.token, conv.ID, "cancel-1", "future hello", due)
	require2xx(t, "alice sends scheduled message", status, b)
	if sched.ID == "" {
		t.Fatalf("scheduled send: empty id (body=%s)", b)
	}
	if sched.ScheduledFor == nil {
		t.Fatalf("scheduled send response has nil ScheduledFor (body=%s)", b)
	}

	// Not visible in the normal list before due (future schedule).
	if n := countByClientMsgID(e.listMessages(alice.token, conv.ID), "cancel-1"); n != 0 {
		t.Fatalf("scheduled message visible in normal list before due (%d copies), want 0", n)
	}

	// Sender-scoped scheduled list: alice sees it, bob (member, non-sender) does not.
	status, aliceSched, b := e.extraScheduledList(alice.token)
	require2xx(t, "alice GET /messages/scheduled", status, b)
	if n := extraCountByID(aliceSched, sched.ID); n != 1 {
		t.Fatalf("alice scheduled list contains msg %s %d times, want exactly 1 (body=%s)", sched.ID, n, b)
	}
	for _, m := range aliceSched {
		if m.ID == sched.ID {
			if m.ScheduledFor == nil || !m.ScheduledFor.After(time.Now()) {
				t.Errorf("alice scheduled entry ScheduledFor=%v, want future", m.ScheduledFor)
			}
			if m.SenderID != alice.user.ID {
				t.Errorf("scheduled entry SenderID=%s, want alice %s", m.SenderID, alice.user.ID)
			}
		}
	}

	status, bobSched, b := e.extraScheduledList(bob.token)
	require2xx(t, "bob GET /messages/scheduled", status, b)
	if n := extraCountByID(bobSched, sched.ID); n != 0 {
		t.Errorf("bob (non-sender) scheduled list contains alice's msg %s (%d copies), want 0 (body=%s)", sched.ID, n, b)
	}

	// Non-sender cancel → 403, and the schedule must survive the attempt.
	status, b = e.extraCancelSchedule(bob.token, sched.ID)
	requireStatus(t, "bob DELETE schedule (non-sender)", status, http.StatusForbidden, b)
	status, aliceSched, b = e.extraScheduledList(alice.token)
	require2xx(t, "alice scheduled list after bob's failed cancel", status, b)
	if n := extraCountByID(aliceSched, sched.ID); n != 1 {
		t.Fatalf("after bob's 403 cancel attempt, alice scheduled list has msg %d times, want 1", n)
	}
	if n := countByClientMsgID(e.listMessages(alice.token, conv.ID), "cancel-1"); n != 0 {
		t.Fatalf("message became visible after bob's failed cancel (%d copies), want still hidden", n)
	}

	// Sender cancel → 200; schedule cleared, message now visible normally.
	status, b = e.extraCancelSchedule(alice.token, sched.ID)
	requireStatus(t, "alice DELETE schedule (sender)", status, http.StatusOK, b)

	status, aliceSched, b = e.extraScheduledList(alice.token)
	require2xx(t, "alice scheduled list after cancel", status, b)
	if n := extraCountByID(aliceSched, sched.ID); n != 0 {
		t.Errorf("alice scheduled list still contains cancelled msg (%d copies), want 0 (body=%s)", n, b)
	}
	if n := countByClientMsgID(e.listMessages(alice.token, conv.ID), "cancel-1"); n != 1 {
		t.Errorf("cancelled message not visible in normal list (%d copies), want exactly 1", n)
	}

	// DELETE schedule on a never-scheduled message → 400 or 409.
	status, immediate, b := e.sendMessage(alice.token, conv.ID, "cancel-immediate", "visible now")
	require2xx(t, "alice sends immediate message", status, b)
	if immediate.ID == "" {
		t.Fatalf("immediate send: empty id (body=%s)", b)
	}
	status, b = e.extraCancelSchedule(alice.token, immediate.ID)
	if status != http.StatusBadRequest && status != http.StatusConflict {
		t.Errorf("DELETE schedule on non-scheduled message: status %d, want 400 or 409 (body=%s)", status, b)
	}
}

// ---------------------------------------------------------------------------
// (3) Scheduled delivery after due: short-future schedule + poll.
// The past-due-at-send variant is deliberately NOT used: a server may
// legitimately reject a past scheduled_for as validation, which would
// make this spec fail for the wrong reason. Short future (now+1.2s)
// exercises the real path: handleListMessages hides future-scheduled
// messages (handlers_messages.go:120) and the 1s-ticker scheduler
// (schedulerIntervalMS=1000, server.go:54) clears ScheduledFor and
// broadcasts (server.go:382-397). Poll for up to 3s after due; broadcast
// (WS) delivery is not asserted, only list visibility.
// ---------------------------------------------------------------------------

func TestScheduledDeliveredAfterDue(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register("duealice")
	conv := e.createGroup(alice.token, "scheduled-due-room")

	due := time.Now().Add(1200 * time.Millisecond)
	status, sched, b := e.sendScheduled(alice.token, conv.ID, "due-1", "soon hello", due)
	require2xx(t, "alice sends short-future scheduled message", status, b)
	if sched.ID == "" {
		t.Fatalf("scheduled send: empty id (body=%s)", b)
	}

	// Still before due: must not be listed yet.
	if n := countByClientMsgID(e.listMessages(alice.token, conv.ID), "due-1"); n != 0 {
		t.Fatalf("scheduled message visible before due (%d copies), want 0", n)
	}

	deadline := due.Add(3 * time.Second)
	for {
		msgs := e.listMessages(alice.token, conv.ID)
		if n := extraCountByID(msgs, sched.ID); n == 1 {
			break // eventually listed, exactly once
		} else if time.Now().After(deadline) {
			t.Fatalf("scheduled message %s not visible within 3s after due (count=%d, total listed=%d)", sched.ID, n, len(msgs))
		}
		time.Sleep(100 * time.Millisecond)
	}
}
