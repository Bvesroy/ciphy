package server_test

// HTTP-level tests for the Ciphy server (interface-contract.md §HTTP API).
//
// Everything goes through real HTTP against httptest.NewServer(handler):
// register/login are raw REST JSON, exactly as a client would send them.
// Response decoding is deliberately tolerant of the two contract-plausible
// envelope shapes (bare object vs {"user"|"conversation"|"message": {...}})
// so the suite pins behaviour (status codes, state mutations, byte equality)
// rather than an un-locked envelope detail.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/server"
	"github.com/Bvesroy/ciphy/internal/store"
)

const testPassword = "long-correct-password-123"

// ---------------------------------------------------------------------------
// harness
// ---------------------------------------------------------------------------

type testEnv struct {
	base  string
	store store.Store
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	st := store.NewMemory()
	srv, err := server.New(server.Config{Store: st, FileDir: t.TempDir()})
	if err != nil || srv == nil {
		t.Fatalf("server.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &testEnv{base: ts.URL, store: st}
}

// do performs one HTTP request. body may be nil, []byte/string (raw), or any
// JSON-marshalable value. Returns status and raw response body.
func (e *testEnv) do(t *testing.T, method, path, token string, body any) (int, []byte) {
	t.Helper()
	return e.doCT(t, method, path, token, body, "")
}

func (e *testEnv) doCT(t *testing.T, method, path, token string, body any, contentType string) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	ct := contentType
	switch b := body.(type) {
	case nil:
	case []byte:
		rdr = bytes.NewReader(b)
	case string:
		rdr = strings.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(raw)
		if ct == "" {
			ct = "application/json"
		}
	}
	req, err := http.NewRequest(method, e.base+path, rdr)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, path, err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s %s: %v", method, path, err)
	}
	return resp.StatusCode, raw
}

func wantStatus(t *testing.T, what string, got int, raw []byte, wants ...int) {
	t.Helper()
	for _, w := range wants {
		if got == w {
			return
		}
	}
	t.Fatalf("%s: got status %d, want one of %v; body: %s", what, got, wants, snippet(raw))
}

func wantOK(t *testing.T, what string, got int, raw []byte) {
	t.Helper()
	wantStatus(t, what, got, raw, http.StatusOK, http.StatusCreated)
}

func snippet(raw []byte) string {
	s := string(raw)
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// ---------------------------------------------------------------------------
// auth helpers / tolerant decoders
// ---------------------------------------------------------------------------

type authResp struct {
	Token  string      `json:"token"`
	User   core.User   `json:"user"`
	Device core.Device `json:"device"`
}

func (e *testEnv) registerRaw(t *testing.T, username, password string) (int, []byte, authResp) {
	t.Helper()
	st, raw := e.do(t, http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"username":     username,
		"display_name": username,
		"password":     password,
		"device_name":  "test-device",
	})
	var ar authResp
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &ar) // best-effort; status assertions do the real work
	}
	return st, raw, ar
}

func (e *testEnv) register(t *testing.T, username string) authResp {
	t.Helper()
	st, raw, ar := e.registerRaw(t, username, testPassword)
	wantOK(t, "register "+username, st, raw)
	if ar.Token == "" {
		t.Fatalf("register %s: empty token in body %s", username, snippet(raw))
	}
	if ar.User.ID == "" {
		t.Fatalf("register %s: empty user.id in body %s", username, snippet(raw))
	}
	return ar
}

func (e *testEnv) loginRaw(t *testing.T, username, password string) (int, []byte, authResp) {
	t.Helper()
	st, raw := e.do(t, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username":    username,
		"password":    password,
		"device_name": "test-device",
	})
	var ar authResp
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &ar)
	}
	return st, raw, ar
}

// parseConversation accepts a bare Conversation or {"conversation": {...}}.
func parseConversation(raw []byte) core.Conversation {
	var bare core.Conversation
	_ = json.Unmarshal(raw, &bare)
	if bare.ID != "" {
		return bare
	}
	var wrapped struct {
		Conversation core.Conversation `json:"conversation"`
	}
	_ = json.Unmarshal(raw, &wrapped)
	return wrapped.Conversation
}

// parseMessage accepts a bare Message or {"message": {...}}.
func parseMessage(raw []byte) core.Message {
	var bare core.Message
	_ = json.Unmarshal(raw, &bare)
	if bare.ID != "" {
		return bare
	}
	var wrapped struct {
		Message core.Message `json:"message"`
	}
	_ = json.Unmarshal(raw, &wrapped)
	return wrapped.Message
}

// parseMessages accepts a bare array or {"messages"|"items": [...]}.
func parseMessages(raw []byte) []core.Message {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var arr []core.Message
		_ = json.Unmarshal(trimmed, &arr)
		return arr
	}
	var obj struct {
		Messages []core.Message `json:"messages"`
		Items    []core.Message `json:"items"`
		Data     []core.Message `json:"data"`
	}
	_ = json.Unmarshal(trimmed, &obj)
	switch {
	case obj.Messages != nil:
		return obj.Messages
	case obj.Items != nil:
		return obj.Items
	default:
		return obj.Data
	}
}

func inviteCodeFrom(raw []byte) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	if v, ok := m["code"]; ok {
		var s string
		if json.Unmarshal(v, &s) == nil && s != "" {
			return s
		}
	}
	for _, key := range []string{"invite", "data"} {
		if v, ok := m[key]; ok {
			var inv core.Invite
			if json.Unmarshal(v, &inv) == nil && inv.Code != "" {
				return string(inv.Code)
			}
		}
	}
	return ""
}

func presenceStatusFrom(raw []byte) string {
	var bare struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(raw, &bare)
	if bare.Status != "" {
		return bare.Status
	}
	var wrapped struct {
		Presence core.Presence `json:"presence"`
	}
	_ = json.Unmarshal(raw, &wrapped)
	return wrapped.Presence.Status
}

// ---------------------------------------------------------------------------
// conversation / message helpers
// ---------------------------------------------------------------------------

func (e *testEnv) createDM(t *testing.T, token string, other core.UserID) core.Conversation {
	t.Helper()
	st, raw := e.do(t, http.MethodPost, "/api/v1/conversations/dm", token, map[string]any{
		"user_id": other,
	})
	wantOK(t, "create DM", st, raw)
	conv := parseConversation(raw)
	if conv.ID == "" {
		t.Fatalf("create DM: empty conversation id in body %s", snippet(raw))
	}
	return conv
}

func (e *testEnv) createGroup(t *testing.T, token, name string, members ...core.UserID) core.Conversation {
	t.Helper()
	st, raw := e.do(t, http.MethodPost, "/api/v1/conversations", token, map[string]any{
		"kind":            "group",
		"name":            name,
		"member_user_ids": members,
		"e2ee":            false,
		"public":          false,
	})
	wantOK(t, "create group", st, raw)
	conv := parseConversation(raw)
	if conv.ID == "" {
		t.Fatalf("create group: empty conversation id in body %s", snippet(raw))
	}
	return conv
}

func (e *testEnv) sendMessageRaw(t *testing.T, token string, convID core.ConversationID, clientMsgID, body string) (int, []byte, core.Message) {
	t.Helper()
	st, raw := e.do(t, http.MethodPost, "/api/v1/conversations/"+string(convID)+"/messages", token, map[string]any{
		"client_msg_id": clientMsgID,
		"body":          body,
		"kind":          "text",
	})
	return st, raw, parseMessage(raw)
}

func (e *testEnv) sendMessage(t *testing.T, token string, convID core.ConversationID, clientMsgID, body string) core.Message {
	t.Helper()
	st, raw, msg := e.sendMessageRaw(t, token, convID, clientMsgID, body)
	wantOK(t, "send message", st, raw)
	if msg.ID == "" {
		t.Fatalf("send message: empty message id in body %s", snippet(raw))
	}
	if msg.Body != body {
		t.Fatalf("send message: body = %q, want %q (response %s)", msg.Body, body, snippet(raw))
	}
	return msg
}

func (e *testEnv) listMessages(t *testing.T, token string, convID core.ConversationID) []core.Message {
	t.Helper()
	st, raw := e.do(t, http.MethodGet, "/api/v1/conversations/"+string(convID)+"/messages?limit=50", token, nil)
	wantStatus(t, "list messages", st, raw, http.StatusOK)
	return parseMessages(raw)
}

func findMessage(msgs []core.Message, id core.MessageID) *core.Message {
	for i := range msgs {
		if msgs[i].ID == id {
			return &msgs[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 1. register validation (table): short password 400, duplicate username 409
// ---------------------------------------------------------------------------

func TestRegisterValidation(t *testing.T) {
	cases := []struct {
		name        string
		username    string
		password    string
		preRegister bool // register the same username once before the tested call
		wantStatus  int
	}{
		{name: "valid", username: "validuser", password: testPassword, wantStatus: http.StatusOK},
		{name: "short password", username: "shorty", password: "abc", wantStatus: http.StatusBadRequest},
		{name: "empty username", username: "", password: testPassword, wantStatus: http.StatusBadRequest},
		{name: "duplicate username", username: "dupuser", password: testPassword, preRegister: true, wantStatus: http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			if tc.preRegister {
				st, raw, _ := e.registerRaw(t, tc.username, tc.password)
				wantOK(t, "pre-register", st, raw)
			}
			st, raw, ar := e.registerRaw(t, tc.username, tc.password)
			if tc.wantStatus == http.StatusOK {
				wantOK(t, "register", st, raw)
				if ar.Token == "" {
					t.Fatalf("register: empty token in body %s", snippet(raw))
				}
				if got := core.NormalizeUsername(ar.User.Username); got != tc.username {
					t.Fatalf("register: username = %q, want %q", got, tc.username)
				}
				return
			}
			wantStatus(t, "register", st, raw, tc.wantStatus)
		})
	}
}

// ---------------------------------------------------------------------------
// 2. login: wrong password 401, correct password yields a usable token
// ---------------------------------------------------------------------------

func TestLoginWrongPassword(t *testing.T) {
	e := newTestEnv(t)
	reg := e.register(t, "carol")

	st, raw, _ := e.loginRaw(t, "carol", "definitely-the-wrong-password")
	wantStatus(t, "login wrong password", st, raw, http.StatusUnauthorized)

	st, raw, _ = e.loginRaw(t, "ghostuser", testPassword)
	wantStatus(t, "login unknown user", st, raw, http.StatusUnauthorized)

	st, raw, ar := e.loginRaw(t, "carol", testPassword)
	wantOK(t, "login correct password", st, raw)
	if ar.Token == "" {
		t.Fatalf("login: empty token in body %s", snippet(raw))
	}
	if ar.User.ID != reg.User.ID {
		t.Fatalf("login: user id = %q, want registered %q", ar.User.ID, reg.User.ID)
	}
}

// ---------------------------------------------------------------------------
// 3. /me requires a token
// ---------------------------------------------------------------------------

func TestMeRequiresToken(t *testing.T) {
	e := newTestEnv(t)
	me := e.register(t, "dave")

	st, raw := e.do(t, http.MethodGet, "/api/v1/me", "", nil)
	wantStatus(t, "GET /me without token", st, raw, http.StatusUnauthorized)

	st, raw = e.do(t, http.MethodGet, "/api/v1/me", "not-a-real-token", nil)
	wantStatus(t, "GET /me with bogus token", st, raw, http.StatusUnauthorized)

	st, raw = e.do(t, http.MethodGet, "/api/v1/me", me.Token, nil)
	wantStatus(t, "GET /me with token", st, raw, http.StatusOK)
	if !strings.Contains(string(raw), "dave") {
		t.Fatalf("GET /me: body does not contain username: %s", snippet(raw))
	}
}

// ---------------------------------------------------------------------------
// 4. DM flow: create DM + send + list; idempotent resend dedups
// ---------------------------------------------------------------------------

func TestDMFlowSendAndList(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register(t, "alice")
	bob := e.register(t, "bob")

	conv := e.createDM(t, alice.Token, bob.User.ID)
	if conv.Kind != "" && conv.Kind != core.KindDM {
		t.Fatalf("DM kind = %q, want %q", conv.Kind, core.KindDM)
	}

	msg := e.sendMessage(t, alice.Token, conv.ID, "alice-m1", "hello bob")
	if msg.Seq < 1 {
		t.Fatalf("sent message seq = %d, want >= 1", msg.Seq)
	}
	if msg.SenderID != alice.User.ID {
		t.Fatalf("sent message sender = %q, want %q", msg.SenderID, alice.User.ID)
	}

	msgs := e.listMessages(t, bob.Token, conv.ID)
	got := findMessage(msgs, msg.ID)
	if got == nil {
		t.Fatalf("bob list: message %s not found in %s", msg.ID, snippet(mustJSON(msgs)))
	}
	if got.Body != "hello bob" || got.Seq != msg.Seq {
		t.Fatalf("bob list: body=%q seq=%d, want body=%q seq=%d", got.Body, got.Seq, "hello bob", msg.Seq)
	}

	// Idempotency: same (sender, client_msg_id) must return the stored row,
	// not insert a second message (interface-contract delivery guarantee).
	st, raw, again := e.sendMessageRaw(t, alice.Token, conv.ID, "alice-m1", "hello bob")
	wantOK(t, "idempotent resend", st, raw)
	if again.ID != msg.ID || again.Seq != msg.Seq {
		t.Fatalf("idempotent resend: got id=%s seq=%d, want id=%s seq=%d", again.ID, again.Seq, msg.ID, msg.Seq)
	}
	if n := len(e.listMessages(t, alice.Token, conv.ID)); n != 1 {
		t.Fatalf("after resend: %d messages, want exactly 1", n)
	}
}

func mustJSON(v any) []byte {
	raw, _ := json.Marshal(v)
	return raw
}

// ---------------------------------------------------------------------------
// 5. non-member cannot send (403)
// ---------------------------------------------------------------------------

func TestNonMemberSendForbidden(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register(t, "alice")
	bob := e.register(t, "bob")
	eve := e.register(t, "eve")

	conv := e.createDM(t, alice.Token, bob.User.ID)

	st, raw, _ := e.sendMessageRaw(t, eve.Token, conv.ID, "eve-m1", "let me in")
	wantStatus(t, "non-member send", st, raw, http.StatusForbidden)

	// The rejected message must not have been stored.
	if n := len(e.listMessages(t, alice.Token, conv.ID)); n != 0 {
		t.Fatalf("non-member message was stored: %d messages present", n)
	}
}

// ---------------------------------------------------------------------------
// 6. edit by non-sender 403; sender edit succeeds
// ---------------------------------------------------------------------------

func TestEditByNonSenderForbidden(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register(t, "alice")
	bob := e.register(t, "bob")
	conv := e.createDM(t, alice.Token, bob.User.ID)
	msg := e.sendMessage(t, alice.Token, conv.ID, "alice-m1", "original")

	st, raw := e.do(t, http.MethodPatch, "/api/v1/messages/"+string(msg.ID), bob.Token, map[string]any{
		"body": "hacked by bob",
	})
	wantStatus(t, "edit by non-sender", st, raw, http.StatusForbidden)

	st, raw = e.do(t, http.MethodPatch, "/api/v1/messages/"+string(msg.ID), alice.Token, map[string]any{
		"body": "edited by alice",
	})
	wantOK(t, "edit by sender", st, raw)

	got := findMessage(e.listMessages(t, bob.Token, conv.ID), msg.ID)
	if got == nil {
		t.Fatal("edited message vanished from list")
	}
	if got.Body != "edited by alice" {
		t.Fatalf("after edit body = %q, want %q (non-sender edit must not have applied)", got.Body, "edited by alice")
	}
	if got.EditedAt == nil {
		t.Fatal("after edit EditedAt is nil, want set")
	}
}

// ---------------------------------------------------------------------------
// 7. reactions: add then remove
// ---------------------------------------------------------------------------

func TestReactionAddRemove(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register(t, "alice")
	bob := e.register(t, "bob")
	conv := e.createDM(t, alice.Token, bob.User.ID)
	msg := e.sendMessage(t, alice.Token, conv.ID, "alice-m1", "react to me")

	const emoji = "👍"
	st, raw := e.do(t, http.MethodPost, "/api/v1/messages/"+string(msg.ID)+"/reactions", bob.Token, map[string]any{
		"emoji": emoji,
	})
	wantOK(t, "add reaction", st, raw)

	got := findMessage(e.listMessages(t, alice.Token, conv.ID), msg.ID)
	if got == nil {
		t.Fatal("message vanished after reaction add")
	}
	assertReaction(t, got, emoji, bob.User.ID, true)

	st, raw = e.do(t, http.MethodDelete, "/api/v1/messages/"+string(msg.ID)+"/reactions?emoji="+url.QueryEscape(emoji), bob.Token, nil)
	wantOK(t, "remove reaction", st, raw)

	got = findMessage(e.listMessages(t, alice.Token, conv.ID), msg.ID)
	if got == nil {
		t.Fatal("message vanished after reaction remove")
	}
	assertReaction(t, got, emoji, bob.User.ID, false)
}

func assertReaction(t *testing.T, msg *core.Message, emoji string, user core.UserID, wantPresent bool) {
	t.Helper()
	present := false
	for _, u := range msg.Reactions[emoji] {
		if u == user {
			present = true
		}
	}
	if present != wantPresent {
		t.Fatalf("reactions[%q] contains %s = %v, want %v (reactions=%v)", emoji, user, present, wantPresent, msg.Reactions)
	}
}

// ---------------------------------------------------------------------------
// 8. invites: join works, expired invite 410
// ---------------------------------------------------------------------------

func TestInviteJoinAndExpired(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register(t, "alice")
	bob := e.register(t, "bob")
	carol := e.register(t, "carol")
	dave := e.register(t, "dave")

	conv := e.createGroup(t, alice.Token, "team", bob.User.ID)

	st, raw := e.do(t, http.MethodPost, "/api/v1/conversations/"+string(conv.ID)+"/invites", alice.Token, map[string]any{
		"max_uses":         5,
		"expires_in_hours": 24,
	})
	wantOK(t, "create invite", st, raw)
	code := inviteCodeFrom(raw)
	if code == "" {
		t.Fatalf("create invite: no code in body %s", snippet(raw))
	}

	// Carol joins via the invite and can then read the conversation.
	st, raw = e.do(t, http.MethodPost, "/api/v1/invites/"+url.PathEscape(code)+"/join", carol.Token, map[string]any{})
	wantOK(t, "join via invite", st, raw)
	st, raw = e.do(t, http.MethodGet, "/api/v1/conversations/"+string(conv.ID)+"/messages?limit=5", carol.Token, nil)
	wantStatus(t, "joined member lists messages", st, raw, http.StatusOK)

	// Dave is not a member and cannot read it (control for the check above).
	st, raw = e.do(t, http.MethodGet, "/api/v1/conversations/"+string(conv.ID)+"/messages?limit=5", dave.Token, nil)
	wantStatus(t, "non-member lists messages", st, raw, http.StatusForbidden)

	// Expired invite, seeded directly into the store (the HTTP layer is what
	// is under test for the 410 mapping; expiry construction via
	// expires_in_hours is implementation-defined validation).
	expired := &core.Invite{
		Code:           core.InviteCode("already-expired-code"),
		ConversationID: conv.ID,
		CreatedBy:      alice.User.ID,
		MaxUses:        5,
		ExpiresAt:      ptrTime(time.Now().Add(-time.Hour)),
	}
	if err := e.store.CreateInvite(context.Background(), expired); err != nil {
		t.Fatalf("seed expired invite: %v", err)
	}
	st, raw = e.do(t, http.MethodPost, "/api/v1/invites/already-expired-code/join", dave.Token, map[string]any{})
	wantStatus(t, "join expired invite", st, raw, http.StatusGone)
}

func ptrTime(t time.Time) *time.Time { return &t }

// ---------------------------------------------------------------------------
// 9. block prevents DM send (403)
// ---------------------------------------------------------------------------

func TestBlockPreventsDMSend(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register(t, "alice")
	bob := e.register(t, "bob")
	conv := e.createDM(t, alice.Token, bob.User.ID)

	// Sanity: alice can send before the block.
	e.sendMessage(t, alice.Token, conv.ID, "before-block", "before block")

	st, raw := e.do(t, http.MethodPost, "/api/v1/blocks", bob.Token, map[string]any{
		"user_id": alice.User.ID,
	})
	wantOK(t, "bob blocks alice", st, raw)

	st, raw, _ = e.sendMessageRaw(t, alice.Token, conv.ID, "after-block", "after block")
	wantStatus(t, "blocked sender DM send", st, raw, http.StatusForbidden)

	msgs := e.listMessages(t, bob.Token, conv.ID)
	if n := len(msgs); n != 1 {
		t.Fatalf("blocked message was stored: %d messages, want 1 (pre-block only)", n)
	}
}

// ---------------------------------------------------------------------------
// 10. first registered user is admin; /admin/audit requires admin
// ---------------------------------------------------------------------------

func TestFirstUserAdminAndAuditGating(t *testing.T) {
	e := newTestEnv(t)
	first := e.register(t, "rootuser")
	second := e.register(t, "regularuser")

	if first.User.Role != core.RoleAdmin {
		t.Fatalf("first registered user role = %q, want %q", first.User.Role, core.RoleAdmin)
	}
	if second.User.Role != "user" {
		t.Fatalf("second registered user role = %q, want %q", second.User.Role, "user")
	}

	st, raw := e.do(t, http.MethodGet, "/api/v1/admin/audit?limit=10", second.Token, nil)
	wantStatus(t, "audit as non-admin", st, raw, http.StatusForbidden)

	st, raw = e.do(t, http.MethodGet, "/api/v1/admin/audit?limit=10", "", nil)
	wantStatus(t, "audit without token", st, raw, http.StatusUnauthorized)

	st, raw = e.do(t, http.MethodGet, "/api/v1/admin/audit?limit=10", first.Token, nil)
	wantStatus(t, "audit as admin", st, raw, http.StatusOK)
}

// ---------------------------------------------------------------------------
// 11. rate limiting: a burst of auth attempts eventually yields 429
// ---------------------------------------------------------------------------

func TestAuthRateLimit(t *testing.T) {
	e := newTestEnv(t)
	e.register(t, "victim")

	const maxAttempts = 60
	saw429 := false
	for i := 0; i < maxAttempts; i++ {
		st, _ := e.do(t, http.MethodPost, "/api/v1/auth/login", "", map[string]any{
			"username":    "victim",
			"password":    "wrong-password-burst",
			"device_name": "burst-device",
		})
		if st == http.StatusTooManyRequests {
			saw429 = true
			break
		}
		if st != http.StatusUnauthorized {
			// A 200 here would mean the wrong password was accepted: fail loudly.
			t.Fatalf("burst attempt %d: got status %d, want 401 (or eventual 429)", i, st)
		}
	}
	if !saw429 {
		t.Fatalf("no 429 within %d rapid auth attempts; rate limiter did not trigger", maxAttempts)
	}
}

// ---------------------------------------------------------------------------
// 12. files: init -> PUT chunk -> complete -> download (bytes equal);
//     wrong sha256 complete -> error
// ---------------------------------------------------------------------------

type fileInitResp struct {
	File           *core.FileMeta `json:"file"`
	ChunkSize      int64          `json:"chunk_size"`
	ReceivedChunks []int          `json:"received_chunks"`
}

func parseFileInit(raw []byte) (core.FileMeta, int64) {
	var r fileInitResp
	_ = json.Unmarshal(raw, &r)
	meta := core.FileMeta{}
	if r.File != nil {
		meta = *r.File
	}
	if meta.ID == "" { // bare FileMeta body
		_ = json.Unmarshal(raw, &meta)
	}
	chunkSize := r.ChunkSize
	if chunkSize <= 0 {
		chunkSize = meta.ChunkSize
	}
	return meta, chunkSize
}

func (e *testEnv) uploadFile(t *testing.T, token string, convID core.ConversationID, name string, content []byte, shaHex string, wantCompleteStatus int) {
	t.Helper()
	st, raw := e.do(t, http.MethodPost, "/api/v1/files/init", token, map[string]any{
		"name":             name,
		"size":             len(content),
		"original_size":    len(content),
		"sha256":           shaHex,
		"mime":             "application/octet-stream",
		"conversation_id":  convID,
		"encrypted":        false,
		"expires_in_hours": 24,
	})
	wantOK(t, "file init "+name, st, raw)
	meta, chunkSize := parseFileInit(raw)
	if meta.ID == "" {
		t.Fatalf("file init: empty file id in body %s", snippet(raw))
	}
	if chunkSize <= 0 {
		chunkSize = int64(len(content))
	}

	// PUT every chunk; the last chunk may be short.
	if len(content) == 0 {
		st, raw = e.do(t, http.MethodPut, "/api/v1/files/"+string(meta.ID)+"/chunks/0", token, []byte{})
		wantOK(t, "file put empty chunk", st, raw)
	} else {
		for off, n := int64(0), 0; off < int64(len(content)); off, n = off+chunkSize, n+1 {
			end := off + chunkSize
			if end > int64(len(content)) {
				end = int64(len(content))
			}
			st, raw = e.do(t, http.MethodPut, fmt.Sprintf("/api/v1/files/%s/chunks/%d", meta.ID, n), token, content[off:end])
			wantOK(t, fmt.Sprintf("file put chunk %d", n), st, raw)
		}
	}

	st, raw = e.do(t, http.MethodPost, "/api/v1/files/"+string(meta.ID)+"/complete", token, map[string]any{})
	if wantCompleteStatus == http.StatusOK {
		wantOK(t, "file complete "+name, st, raw)
	} else {
		if st >= 200 && st < 300 {
			t.Fatalf("file complete %s with wrong sha256: got %d, want error status; body %s", name, st, snippet(raw))
		}
		return
	}

	// Download: bytes must round-trip exactly.
	st, raw = e.do(t, http.MethodGet, "/api/v1/files/"+string(meta.ID)+"/download", token, nil)
	wantStatus(t, "file download "+name, st, raw, http.StatusOK)
	if !bytes.Equal(raw, content) {
		t.Fatalf("file download %s: %d bytes, want %d bytes equal to upload (got prefix %q)", name, len(raw), len(content), snippet(raw))
	}
}

func TestFileUploadDownload(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register(t, "alice")
	bob := e.register(t, "bob")
	conv := e.createDM(t, alice.Token, bob.User.ID)

	content := bytes.Repeat([]byte("ciphy-chunk-payload-0123456789"), 200)
	sum := sha256.Sum256(content)

	t.Run("init-put-complete-download bytes equal", func(t *testing.T) {
		e.uploadFile(t, alice.Token, conv.ID, "payload.bin", content, hex.EncodeToString(sum[:]), http.StatusOK)
	})

	t.Run("wrong sha256 complete errors", func(t *testing.T) {
		bad := sha256.Sum256([]byte("some other content entirely"))
		e.uploadFile(t, alice.Token, conv.ID, "payload-bad.bin", content, hex.EncodeToString(bad[:]), http.StatusBadRequest)
	})
}

// ---------------------------------------------------------------------------
// 13. presence: set then get
// ---------------------------------------------------------------------------

func TestPresenceSetGet(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register(t, "alice")
	bob := e.register(t, "bob")

	st, raw := e.do(t, http.MethodPut, "/api/v1/presence", alice.Token, map[string]any{
		"status": "away",
	})
	wantOK(t, "PUT presence away", st, raw)

	st, raw = e.do(t, http.MethodGet, "/api/v1/presence/"+string(alice.User.ID), bob.Token, nil)
	wantStatus(t, "GET presence of alice as bob", st, raw, http.StatusOK)
	if got := presenceStatusFrom(raw); got != "away" {
		t.Fatalf("presence status = %q, want %q (body %s)", got, "away", snippet(raw))
	}

	// A second update must overwrite, not append/ignore.
	st, raw = e.do(t, http.MethodPut, "/api/v1/presence", alice.Token, map[string]any{
		"status": "dnd",
	})
	wantOK(t, "PUT presence dnd", st, raw)
	st, raw = e.do(t, http.MethodGet, "/api/v1/presence/"+string(alice.User.ID), alice.Token, nil)
	wantStatus(t, "GET own presence", st, raw, http.StatusOK)
	if got := presenceStatusFrom(raw); got != "dnd" {
		t.Fatalf("presence after second PUT = %q, want %q", got, "dnd")
	}
}

// ---------------------------------------------------------------------------
// 14. transport frame/poll: A posts a frame, B polls and receives it
// ---------------------------------------------------------------------------

func TestTransportFramePoll(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register(t, "alice")
	bob := e.register(t, "bob")
	conv := e.createDM(t, alice.Token, bob.User.ID)

	payload := []byte("frame-payload-for-bob-42")
	b64 := base64.StdEncoding.EncodeToString(payload)

	// The frame endpoint's field naming is fixed by the https transport
	// implementation; try the plausible shapes and keep the first the
	// server accepts (2xx). The poll assertion below (payload or its
	// base64 present in B's polled frames) is shape-independent.
	type shape struct {
		name        string
		contentType string
		body        any
	}
	shapes := []shape{
		{"json data+to_user_id", "application/json", map[string]any{
			"conversation_id": conv.ID, "to_user_id": bob.User.ID, "data": b64,
		}},
		{"json payload+conversation_id", "application/json", map[string]any{
			"conversation_id": conv.ID, "to_user_id": bob.User.ID, "payload": b64,
		}},
		{"json data only", "application/json", map[string]any{"data": b64}},
		{"raw bytes", "application/octet-stream", payload},
	}

	posted := false
	var lastStatus int
	var lastBody []byte
	for _, s := range shapes {
		st, raw := e.doCT(t, http.MethodPost, "/api/v1/transport/frame", alice.Token, s.body, s.contentType)
		lastStatus, lastBody = st, raw
		if st >= 200 && st < 300 {
			posted = true
			break
		}
	}
	if !posted {
		t.Fatalf("POST /transport/frame rejected by all shapes (last: %d %s)", lastStatus, snippet(lastBody))
	}

	// B polls with a short timeout; allow a few polls for async delivery.
	deadline := time.Now().Add(5 * time.Second)
	var lastPoll []byte
	for time.Now().Before(deadline) {
		st, raw := e.do(t, http.MethodGet, "/api/v1/transport/poll?timeout=1&timeout_ms=1000", bob.Token, nil)
		lastPoll = raw
		wantStatus(t, "poll as bob", st, raw, http.StatusOK)
		if bytes.Contains(raw, payload) || strings.Contains(string(raw), b64) {
			return // frame received by B
		}
	}
	t.Fatalf("bob never received alice's frame via poll; last poll body: %s", snippet(lastPoll))
}
