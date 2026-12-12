// Cycle D contract specs (presence list, webhook test dispatch, read seq).
//
// Written against the Cycle D specs, implemented in parallel:
//   - GET /api/v1/presence -> array of {user_id,status,last_seen},
//     reflecting PUT /api/v1/presence (existing today: PUT /presence and
//     GET /presence/{user_id}, internal/server/handlers.go:549-592 and
//     internal/server/server.go:312-313; there is no list route today);
//   - POST /api/v1/webhooks/{id}/test -> owner-only; delivers JSON
//     {event:"webhook.test",message:null,timestamp} with an
//     X-Ciphy-Signature HMAC-SHA256 hex header to the webhook URL; 202 on
//     accept; non-owner is rejected non-2xx (404 per spec's simpler
//     option) and nothing is delivered. Webhook CRUD exists today
//     (internal/server/webhooks.go:126-201; dispatch signs payloads at
//     :248-251) but there is no test route today (server.go:316-318);
//   - GET /api/v1/conversations/{id}/read -> {conversation_id,user_id,seq}
//     reflecting POST .../read (existing today:
//     internal/server/handlers_messages.go:397-413; store.ReadSeq at
//     internal/store/store.go:67). There is no GET route today
//     (server.go:282 registers POST only).
//
// Same package (repro_test) as repro_test.go / extra_test.go /
// extra2_test.go, so helpers are reused directly: newTestEnv, register,
// extraCreateDM (extra_test.go), sendMessage, require2xx/requireStatus,
// unwrapQuiet. Those files are NOT edited; new helpers here are
// extra3*-prefixed to avoid collisions with the parallel Cycle D files.
package repro_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// ---------------------------------------------------------------------------
// extra3 helpers (unique names; repro_test.go / extra*_test.go reused as-is).
// ---------------------------------------------------------------------------

// extra3DecodePresenceList decodes GET /api/v1/presence tolerantly:
// a bare JSON array of core.Presence, or the same array wrapped under a
// plausible envelope key.
func extra3DecodePresenceList(t *testing.T, b []byte) []core.Presence {
	t.Helper()
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var list []core.Presence
		if err := json.Unmarshal(trimmed, &list); err != nil {
			t.Fatalf("decode presence list: %v (body=%s)", err, b)
		}
		return list
	}
	var list []core.Presence
	if err := json.Unmarshal(unwrapQuiet(b, "presence", "presences"), &list); err != nil {
		t.Fatalf("decode presence list: %v (body=%s)", err, b)
	}
	return list
}

// extra3WebhookCapture is a thread-safe httptest receiver recording every
// webhook delivery (body + signature header).
type extra3WebhookCapture struct {
	mu     sync.Mutex
	bodies [][]byte
	sigs   []string
}

func (c *extra3WebhookCapture) handler(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.bodies = append(c.bodies, bytes.Clone(body))
	c.sigs = append(c.sigs, r.Header.Get("X-Ciphy-Signature"))
	c.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (c *extra3WebhookCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.bodies)
}

func (c *extra3WebhookCapture) at(i int) (body []byte, sig string, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if i < 0 || i >= len(c.bodies) {
		return nil, "", false
	}
	return bytes.Clone(c.bodies[i]), c.sigs[i], true
}

// ---------------------------------------------------------------------------
// (1) Presence list: alice PUTs away; bob's GET /presence contains alice
// with status "away".
// ---------------------------------------------------------------------------

func TestPresenceList(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register("cyc3alice")
	bob := e.register("cyc3bob")

	status, b := e.doJSON(http.MethodPut, "/api/v1/presence", alice.token, map[string]any{
		"status": "away",
	})
	require2xx(t, "alice PUT /presence away", status, b)

	status, b = e.doJSON(http.MethodGet, "/api/v1/presence", bob.token, nil)
	require2xx(t, "bob GET /presence", status, b)
	list := extra3DecodePresenceList(t, b)

	found := false
	for _, p := range list {
		if p.UserID == alice.user.ID {
			found = true
			if p.Status != "away" {
				t.Errorf("presence list entry for alice: status=%q, want %q (body=%s)", p.Status, "away", b)
			}
			if p.LastSeen.IsZero() {
				t.Errorf("presence list entry for alice: last_seen is zero, want the PUT timestamp (body=%s)", b)
			}
		}
	}
	if !found {
		t.Fatalf("bob GET /presence does not contain alice (%s) with status away (list=%v, body=%s)",
			alice.user.ID, list, b)
	}
}

// ---------------------------------------------------------------------------
// (2) Webhook test dispatch: owner POST .../test -> 202 and a signed
// webhook.test delivery to the registered URL; a non-owner's attempt is
// non-2xx and delivers nothing.
// ---------------------------------------------------------------------------

func TestWebhookTestDispatch(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register("cyc3walice")
	bob := e.register("cyc3wbob") // non-owner of alice's webhook

	capture := &extra3WebhookCapture{}
	receiver := httptest.NewServer(http.HandlerFunc(capture.handler))
	defer receiver.Close()

	status, b := e.doJSON(http.MethodPost, "/api/v1/webhooks", alice.token, map[string]any{
		"url":    receiver.URL,
		"events": []string{"message.created"},
		"secret": "testsecret",
	})
	require2xx(t, "alice POST /webhooks", status, b)
	var wh core.Webhook
	if err := json.Unmarshal(unwrapQuiet(b, "webhook"), &wh); err != nil {
		t.Fatalf("decode created webhook: %v (body=%s)", err, b)
	}
	if wh.ID == "" {
		t.Fatalf("created webhook has empty id (body=%s)", b)
	}
	whPath := "/api/v1/webhooks/" + wh.ID + "/test"

	// Owner test dispatch -> 202, then an async signed delivery.
	status, b = e.doJSON(http.MethodPost, whPath, alice.token, map[string]any{})
	requireStatus(t, "alice POST /webhooks/{id}/test", status, http.StatusAccepted, b)

	deadline := time.Now().Add(3 * time.Second)
	for capture.count() == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("receiver got no webhook.test delivery within 3s of alice's POST %s", whPath)
		}
		time.Sleep(25 * time.Millisecond)
	}

	body, sig, ok := capture.at(0)
	if !ok {
		t.Fatalf("receiver count changed between poll and read (count=%d)", capture.count())
	}
	var payload struct {
		Event     string          `json:"event"`
		Message   json.RawMessage `json:"message"`
		Timestamp string          `json:"timestamp"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode webhook.test payload: %v (body=%s)", err, body)
	}
	if payload.Event != "webhook.test" {
		t.Errorf("webhook.test payload event=%q, want %q (body=%s)", payload.Event, "webhook.test", body)
	}
	if string(payload.Message) != "null" {
		t.Errorf("webhook.test payload message=%s, want null (body=%s)", payload.Message, body)
	}
	if payload.Timestamp == "" {
		t.Errorf("webhook.test payload timestamp is empty (body=%s)", body)
	}
	mac := hmac.New(sha256.New, []byte("testsecret"))
	mac.Write(body)
	wantSig := hex.EncodeToString(mac.Sum(nil))
	if sig != wantSig {
		t.Errorf("X-Ciphy-Signature=%q, want hex(hmac-sha256(\"testsecret\", body))=%q (body=%s)",
			sig, wantSig, body)
	}

	// Non-owner attempt -> non-2xx (spec allows 403 or 404; assert
	// non-2xx rather than pinning one) and no further delivery. The
	// count is re-checked after a short window so a wrongly-dispatched
	// async delivery cannot slip past the assertion.
	before := capture.count()
	status, b = e.doJSON(http.MethodPost, whPath, bob.token, map[string]any{})
	if status >= 200 && status < 300 {
		t.Fatalf("bob (non-owner) POST %s: status %d, want non-2xx (body=%s)", whPath, status, b)
	}
	blockedDeadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(blockedDeadline) {
		if n := capture.count(); n != before {
			t.Fatalf("non-owner POST %s delivered to receiver (count %d -> %d); want no delivery", whPath, before, n)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if n := capture.count(); n != before {
		t.Fatalf("receiver count after non-owner attempt: got %d, want unchanged %d", n, before)
	}
}

// ---------------------------------------------------------------------------
// (3) Read seq endpoint: alice sends in a DM, bob marks read at that seq,
// bob GETs his read seq back; non-member carol is 403.
// ---------------------------------------------------------------------------

type extra3ReadResp struct {
	ConversationID core.ConversationID `json:"conversation_id"`
	UserID         core.UserID         `json:"user_id"`
	Seq            int64               `json:"seq"`
}

func extra3DecodeReadResp(t *testing.T, b []byte) extra3ReadResp {
	t.Helper()
	var r extra3ReadResp
	if err := json.Unmarshal(unwrapQuiet(b, "read", "read_seq"), &r); err != nil {
		t.Fatalf("decode read response: %v (body=%s)", err, b)
	}
	return r
}

func TestReadSeqEndpoint(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register("cyc3ralice")
	bob := e.register("cyc3rbob")
	carol := e.register("cyc3rcarol") // never a member of the DM
	conv := e.extraCreateDM(alice.token, bob.user.ID)

	status, sent, b := e.sendMessage(alice.token, conv.ID, "cyc3-read-1", "hello bob")
	require2xx(t, "alice sends DM message", status, b)
	if sent.Seq < 1 {
		t.Fatalf("alice DM send: seq=%d, want >= 1 (body=%s)", sent.Seq, b)
	}
	wantSeq := sent.Seq

	status, b = e.doJSON(http.MethodPost, "/api/v1/conversations/"+string(conv.ID)+"/read", bob.token, map[string]any{
		"seq": wantSeq,
	})
	require2xx(t, "bob POST /conversations/{id}/read", status, b)

	readPath := "/api/v1/conversations/" + string(conv.ID) + "/read"
	status, b = e.doJSON(http.MethodGet, readPath, bob.token, nil)
	require2xx(t, "bob GET /conversations/{id}/read", status, b)
	got := extra3DecodeReadResp(t, b)
	if got.ConversationID != conv.ID {
		t.Errorf("GET read conversation_id=%s, want %s (body=%s)", got.ConversationID, conv.ID, b)
	}
	if got.UserID != bob.user.ID {
		t.Errorf("GET read user_id=%s, want bob %s (body=%s)", got.UserID, bob.user.ID, b)
	}
	if got.Seq != wantSeq {
		t.Errorf("GET read seq=%d, want %d (the seq bob marked read) (body=%s)", got.Seq, wantSeq, b)
	}

	status, b = e.doJSON(http.MethodGet, readPath, carol.token, nil)
	requireStatus(t, "carol (non-member) GET /conversations/{id}/read", status, http.StatusForbidden, b)
}
