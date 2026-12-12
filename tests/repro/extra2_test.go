// Cycle C contract specs (typing frames + local cache search-all).
//
// Written against the Cycle C specs, implemented in parallel by the
// coordinator:
//   - client: (*Client).SendTyping(ctx, convID) error — POSTs
//     core.Event{type:"typing", conversation_id, user_id} to
//     /transport/frame (internal/client/client.go SendTyping);
//   - server: POST /api/v1/transport/frame fan-out + GET
//     /api/v1/transport/poll?timeout=N (already implemented:
//     internal/server/transport_relay.go — opaque frames require
//     membership, 403 otherwise, and are queued per-user for pollers);
//   - client cache: LoadCache(path), Put(convID, msgs),
//     SearchAll(query) []core.Message — all conversations, case-fold
//     substring (internal/client/cache.go SearchAll, documented
//     oldest-first).
//
// At authoring time SendTyping and SearchAll were already present in the
// tree (client.go:761, cache.go:192); these tests are written against the
// spec regardless, with no skip-if-missing.
//
// Same package (repro_test) as repro_test.go / extra_test.go, so helpers
// are reused directly: newTestEnv, registerViaClient, clientHandle,
// extraCreateDM (extra_test.go), rawDo. repro_test.go and extra_test.go
// are NOT edited; new helpers here are extra2*-prefixed.
package repro_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
)

// ---------------------------------------------------------------------------
// extra2 helpers (unique names; repro_test.go / extra_test.go reused as-is).
// ---------------------------------------------------------------------------

type extra2PollResult struct {
	status int
	body   []byte
	err    error
}

func extra2CacheMsg(convID core.ConversationID, id string, seq int64, body string, createdAt time.Time) core.Message {
	return core.Message{
		ID:             core.MessageID(id),
		ConversationID: convID,
		SenderID:       core.UserID("extra2-sender"),
		Seq:            seq,
		Kind:           "text",
		Body:           body,
		CreatedAt:      createdAt,
	}
}

// extra2AssertMessageIDSet asserts got contains exactly the messages in
// want (id → conversation), each exactly once, with matching
// ConversationID — set equality by ID, tolerant of result order.
func extra2AssertMessageIDSet(t *testing.T, what string, got []core.Message, want map[core.MessageID]core.ConversationID) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: got %d messages, want %d (got ids=%v)", what, len(got), len(want), extra2MessageIDs(got))
	}
	counts := make(map[core.MessageID]int, len(got))
	for _, m := range got {
		counts[m.ID]++
		wantConv, ok := want[m.ID]
		if !ok {
			t.Errorf("%s: unexpected message id %s (body=%q conv=%s)", what, m.ID, m.Body, m.ConversationID)
			continue
		}
		if m.ConversationID != wantConv {
			t.Errorf("%s: message %s ConversationID=%s, want %s", what, m.ID, m.ConversationID, wantConv)
		}
	}
	for id := range want {
		if counts[id] != 1 {
			t.Errorf("%s: message id %s appears %d times, want exactly 1", what, id, counts[id])
		}
	}
}

func extra2MessageIDs(msgs []core.Message) []core.MessageID {
	ids := make([]core.MessageID, 0, len(msgs))
	for _, m := range msgs {
		ids = append(ids, m.ID)
	}
	return ids
}

// ---------------------------------------------------------------------------
// (1) Typing frame delivered to the other DM member via long-poll.
// Bob's poll is started (goroutine) before alice sends; the server queues
// the frame per-user either way (transport_relay.go enqueuePollFrame), so
// delivery does not depend on poll/send ordering.
// ---------------------------------------------------------------------------

func TestTypingFrameDelivered(t *testing.T) {
	e := newTestEnv(t)
	alice := registerViaClient(t, e.base, "cyc2alice")
	bob := registerViaClient(t, e.base, "cyc2bob")
	conv := e.extraCreateDM(alice.token, bob.user.ID)

	pollCh := make(chan extra2PollResult, 1)
	go func() {
		status, body, err := e.rawDo(http.MethodGet, "/api/v1/transport/poll?timeout=3", bob.token, nil, "")
		pollCh <- extra2PollResult{status: status, body: body, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := alice.cl.SendTyping(ctx, conv.ID); err != nil {
		t.Fatalf("alice SendTyping: %v", err)
	}

	select {
	case res := <-pollCh:
		if res.err != nil {
			t.Fatalf("bob poll GET /transport/poll: %v", res.err)
		}
		if res.status == http.StatusNoContent {
			t.Fatalf("bob poll returned 204 (timeout): alice's typing frame was not delivered within the 3s poll")
		}
		if res.status != http.StatusOK {
			t.Fatalf("bob poll: status %d, want 200 (body=%s)", res.status, res.body)
		}
		var ev core.Event
		if err := json.Unmarshal(res.body, &ev); err != nil {
			t.Fatalf("decode bob poll frame as core.Event: %v (body=%s)", err, res.body)
		}
		if ev.Type != "typing" {
			t.Errorf("poll frame Type=%q, want %q (body=%s)", ev.Type, "typing", res.body)
		}
		if ev.ConversationID != conv.ID {
			t.Errorf("poll frame ConversationID=%s, want DM %s (body=%s)", ev.ConversationID, conv.ID, res.body)
		}
		// Spec: SendTyping posts user_id of the sender.
		if ev.UserID != alice.user.ID {
			t.Errorf("poll frame UserID=%s, want alice %s (body=%s)", ev.UserID, alice.user.ID, res.body)
		}
	case <-time.After(6 * time.Second):
		t.Fatalf("bob poll did not return within 6s (server poll timeout is 3s)")
	}
}

// ---------------------------------------------------------------------------
// (2) Local cache SearchAll: case-fold substring across ALL conversations.
// SearchAll is documented oldest-first (cache.go), but the primary
// assertion is set equality by ID (order-tolerant); CreatedAt ascending
// is checked separately as the documented order.
// ---------------------------------------------------------------------------

func TestCacheSearchAllLocal(t *testing.T) {
	cache, err := client.LoadCache(filepath.Join(t.TempDir(), "cache.json"))
	if err != nil {
		t.Fatalf("LoadCache: %v", err)
	}

	convA := core.ConversationID("extra2-conv-a")
	convB := core.ConversationID("extra2-conv-b")
	base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	// "Planning" contains "ing" (folded); no other body below contains
	// "ing" folded except the intended hits.
	a1 := extra2CacheMsg(convA, "extra2-a1", 1, "Planning the launch", base.Add(time.Minute))
	a2 := extra2CacheMsg(convA, "extra2-a2", 2, "see you at noon", base.Add(2*time.Minute))

	// E2EE-decrypted form as the CLI stores it (cachePutDecrypted,
	// internal/cli/commands3.go:196-208): Body is the locally decrypted
	// plaintext, Encrypted=false, WrappedKeys=nil.
	b1 := extra2CacheMsg(convB, "extra2-b1", 1, "Sending the decrypted notes", base.Add(3*time.Minute))
	b1.Encrypted = false
	b1.WrappedKeys = nil
	// Uppercase "ING" in the body: fold must work in this direction too.
	b2 := extra2CacheMsg(convB, "extra2-b2", 2, "INGRID at the gate", base.Add(4*time.Minute))
	b3 := extra2CacheMsg(convB, "extra2-b3", 3, "quiet room", base.Add(5*time.Minute))

	if err := cache.Put(convA, []core.Message{a1, a2}); err != nil {
		t.Fatalf("cache.Put(convA): %v", err)
	}
	if err := cache.Put(convB, []core.Message{b1, b2, b3}); err != nil {
		t.Fatalf("cache.Put(convB): %v", err)
	}

	got := cache.SearchAll("ING")
	want := map[core.MessageID]core.ConversationID{
		a1.ID: convA,
		b1.ID: convB,
		b2.ID: convB,
	}
	extra2AssertMessageIDSet(t, `SearchAll("ING")`, got, want)

	// Documented order (cache.go SearchAll): oldest-first by CreatedAt.
	for i := 1; i < len(got); i++ {
		if got[i].CreatedAt.Before(got[i-1].CreatedAt) {
			t.Errorf("SearchAll order: result %d (%s at %v) precedes %d (%s at %v); want CreatedAt ascending",
				i, got[i].ID, got[i].CreatedAt, i-1, got[i-1].ID, got[i-1].CreatedAt)
		}
	}

	if empty := cache.SearchAll(""); len(empty) != 0 {
		t.Errorf(`SearchAll(""): got %d messages (%v), want empty`, len(empty), extra2MessageIDs(empty))
	}
}

// ---------------------------------------------------------------------------
// (3) Typing requires membership: a non-member's SendTyping to the DM is
// rejected 403. Alice's successful send is the positive control proving
// the DM / client path works before carol's attempt.
// ---------------------------------------------------------------------------

func TestTypingRequiresMembership(t *testing.T) {
	e := newTestEnv(t)
	alice := registerViaClient(t, e.base, "cyc2malice")
	bob := registerViaClient(t, e.base, "cyc2mbob")
	carol := registerViaClient(t, e.base, "cyc2carol") // never a member of the DM
	conv := e.extraCreateDM(alice.token, bob.user.ID)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := alice.cl.SendTyping(ctx, conv.ID); err != nil {
		t.Fatalf("alice (member) SendTyping positive control: %v", err)
	}

	err := carol.cl.SendTyping(ctx, conv.ID)
	if err == nil {
		t.Fatalf("carol (non-member) SendTyping to DM %s succeeded, want 403 error", conv.ID)
	}
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("carol SendTyping error %T (%q), want *client.APIError with status 403", err, err)
	}
	if apiErr.StatusCode != http.StatusForbidden {
		t.Errorf("carol SendTyping status %d, want %d (403 ErrForbidden; transport frame membership check)", apiErr.StatusCode, http.StatusForbidden)
	}
}
