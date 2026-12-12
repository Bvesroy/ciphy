// Cycle F red-first contract tests: code rooms (password-code encrypted
// rooms).
//
// Spec (coordinator task + docs/architecture/interface-contract.md:140-156
// "Code rooms"; internal/core/core.go:44 KindCodeRoom, :129-135
// CodeProtected/CodeSalt/CodeVerifier):
//
//   - POST /api/v1/conversations {kind:"code_room", name,
//     code_salt:<32hex>, code_verifier:<64hex>} -> 201 conversation with
//     code_protected:true, code_salt echoed, and NO code_verifier anywhere
//     in the response JSON (the verifier is a server-only join proof,
//     core.go:135 json:"-").
//   - Create without salt/verifier -> 400.
//   - GET /api/v1/conversations/{id}/code-info (any authenticated user,
//     incl. a non-member) -> 200 {code_salt, code_protected:true};
//     unknown id -> 404.
//   - POST /api/v1/conversations/{id}/join-code {code_verifier:wrong} ->
//     401; {code_verifier:correct} -> 200 and the caller is a member
//     (GET conversation then works); repeat join -> 200 idempotent.
//   - Message opacity: alice (creator) posts a ciphertext body via the
//     raw messages API; bob's raw GET history returns that exact
//     ciphertext (server stores opaquely) and the plaintext sentinel
//     never appears in the stored/returned body.
//
// Verifier construction: hex(SHA256(saltBytes || code))
// (interface-contract.md:147, core.go:132). cryptoeng.RoomCodeVerifier
// (internal/cryptoeng/roomkey.go:97) has landed and is used here, but it
// is cross-checked against the stdlib construction in extra5Verifier so
// a drift in either one is caught by these tests.
//
// Landing status: at first authoring neither the server kind nor the
// code-info/join-code routes existed (all create-dependent tests failed
// at the 400 unknown-kind precondition, and the missing-field test
// passed only vacuously). The backend then landed in parallel
// (handlers.go:96 KindCodeRoom valid, code_room create validation at
// handlers.go:136, handlers_coderoom.go code-info/join-code, routes
// server.go:271-272) and all four tests pass against it — so the
// missing-field cases are now discriminating, not vacuous.
//
// Same package (repro_test) as repro_test.go; helpers reused as-is:
// newTestEnv, register, decodeConversation, decodeMessages, listMessages,
// messagesPath, require2xx/requireStatus. No existing file is edited;
// helpers here are extra5*-prefixed.
package repro_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
)

// ---------------------------------------------------------------------------
// extra5 helpers.
// ---------------------------------------------------------------------------

const (
	// extra5SaltHex is 16 fixed bytes (32 lower-hex chars), per spec.
	extra5SaltHex = "00112233445566778899aabbccddeeff"
	// extra5RoomCode is the shared room code (12+ chars per contract
	// guidance, interface-contract.md:148-149). It is only ever sent to
	// the server as its verifier, never in plaintext.
	extra5RoomCode  = "Tr0ub4dor-code-room-passphrase"
	extra5WrongCode = "this is the wrong code entirely"
	// extra5Ciphertext is a base64-style opaque payload ("CIPHER...")
	// standing in for AES-256-GCM ciphertext under the room key.
	extra5Ciphertext = "Q0lQSEVSQ0lQSEVS"
	// extra5PlaintextSentinel must never appear in a stored/returned body.
	extra5PlaintextSentinel = "PLAINTEXT-SENTINEL-do-not-store-me-42"
)

// extra5Verifier computes the join verifier for code under extra5SaltHex
// via the landed cryptoeng helper, cross-checked against the independent
// stdlib construction hex(SHA256(saltBytes||code)).
func extra5Verifier(t *testing.T, code string) string {
	t.Helper()
	got, err := cryptoeng.RoomCodeVerifier(code, extra5SaltHex)
	if err != nil {
		t.Fatalf("cryptoeng.RoomCodeVerifier: %v", err)
	}
	saltBytes, err := hex.DecodeString(extra5SaltHex)
	if err != nil {
		t.Fatalf("test bug: decode fixed salt: %v", err)
	}
	if len(saltBytes) != 16 {
		t.Fatalf("test bug: salt is %d bytes, want 16", len(saltBytes))
	}
	h := sha256.New()
	h.Write(saltBytes)
	h.Write([]byte(code))
	want := hex.EncodeToString(h.Sum(nil))
	if got != want {
		t.Fatalf("RoomCodeVerifier(%q, salt)=%q, stdlib hex(SHA256(salt||code))=%q; constructions diverge", code, got, want)
	}
	if len(got) != 64 {
		t.Fatalf("test bug: verifier %q is %d chars, want 64 hex", got, len(got))
	}
	return got
}

// extra5CreateCodeRoom POSTs a code_room creation request. A nil/empty
// salt or verifier is omitted semantics-equivalent: callers pass "" to
// exercise the missing-field path (the field is sent as "", which a
// correct server must still reject as missing for kind=code_room).
func (e *testEnv) extra5CreateCodeRoom(token, name, saltHex, verifier string) (int, core.Conversation, []byte) {
	e.t.Helper()
	payload := map[string]any{
		"kind":          core.KindCodeRoom,
		"name":          name,
		"code_salt":     saltHex,
		"code_verifier": verifier,
	}
	status, b := e.doJSON(http.MethodPost, "/api/v1/conversations", token, payload)
	var conv core.Conversation
	if status >= 200 && status < 300 {
		conv = decodeConversation(e.t, b)
	}
	return status, conv, b
}

type extra5CodeInfo struct {
	ConversationID string `json:"conversation_id"`
	Name           string `json:"name"`
	CodeProtected  bool   `json:"code_protected"`
	CodeSalt       string `json:"code_salt"`
}

func (e *testEnv) extra5CodeInfo(token string, convID core.ConversationID) (int, extra5CodeInfo, []byte) {
	e.t.Helper()
	status, b := e.doJSON(http.MethodGet, "/api/v1/conversations/"+string(convID)+"/code-info", token, nil)
	var info extra5CodeInfo
	if status >= 200 && status < 300 {
		if err := json.Unmarshal(unwrapJSON(e.t, b, "code_info", "conversation"), &info); err != nil {
			e.t.Fatalf("decode code-info: %v (body=%s)", err, b)
		}
	}
	return status, info, b
}

func (e *testEnv) extra5JoinCode(token string, convID core.ConversationID, verifier string) (int, core.Conversation, []byte) {
	e.t.Helper()
	status, b := e.doJSON(http.MethodPost, "/api/v1/conversations/"+string(convID)+"/join-code", token,
		map[string]any{"code_verifier": verifier})
	var conv core.Conversation
	if status >= 200 && status < 300 {
		conv = decodeConversation(e.t, b)
	}
	return status, conv, b
}

func (e *testEnv) extra5GetConversation(token string, convID core.ConversationID) (int, core.Conversation, []byte) {
	e.t.Helper()
	status, b := e.doJSON(http.MethodGet, "/api/v1/conversations/"+string(convID), token, nil)
	var conv core.Conversation
	if status >= 200 && status < 300 {
		conv = decodeConversation(e.t, b)
	}
	return status, conv, b
}

// extra5RequireNoVerifier asserts the verifier leaks neither as a
// "code_verifier" JSON key (top-level or wrapped) nor as a raw string
// value anywhere in the response body.
func extra5RequireNoVerifier(t *testing.T, what string, body []byte, verifier string) {
	t.Helper()
	for _, raw := range [][]byte{body, unwrapQuiet(body, "conversation", "code_info")} {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			continue // not a JSON object; the substring check below still applies
		}
		if _, ok := obj["code_verifier"]; ok {
			t.Errorf("%s: response contains a code_verifier key (body=%s)", what, body)
		}
	}
	if verifier != "" && strings.Contains(string(body), verifier) {
		t.Errorf("%s: response leaks the verifier value %q (body=%s)", what, verifier, body)
	}
}

func extra5CountMember(conv core.Conversation, uid core.UserID) int {
	n := 0
	for _, m := range conv.Members {
		if m.UserID == uid {
			n++
		}
	}
	return n
}

// extra5SetupCodeRoom registers alice (creator) and bob (non-member),
// creates the code room as alice, and returns everything the flow tests
// need. A non-201 create is a precondition failure (Fatalf): every later
// assertion depends on the room existing.
func extra5SetupCodeRoom(t *testing.T, aliceName, bobName, roomName string) (*testEnv, registered, registered, core.Conversation, string) {
	t.Helper()
	e := newTestEnv(t)
	alice := e.register(aliceName)
	bob := e.register(bobName)
	verifier := extra5Verifier(t, extra5RoomCode)

	status, conv, b := e.extra5CreateCodeRoom(alice.token, roomName, extra5SaltHex, verifier)
	requireStatus(t, "alice creates code room", status, http.StatusCreated, b)
	if conv.ID == "" {
		t.Fatalf("create code room: empty id (body=%s)", b)
	}
	return e, alice, bob, conv, verifier
}

// ---------------------------------------------------------------------------
// (1) Create: 201, code_protected:true, salt echoed, verifier absent.
// ---------------------------------------------------------------------------

func TestCodeRoomCreate(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register("codealice")
	verifier := extra5Verifier(t, extra5RoomCode)

	status, conv, b := e.extra5CreateCodeRoom(alice.token, "vault-room", extra5SaltHex, verifier)
	requireStatus(t, "create code_room", status, http.StatusCreated, b)
	if conv.ID == "" {
		t.Fatalf("create code_room: empty id (body=%s)", b)
	}
	if conv.Kind != core.KindCodeRoom {
		t.Errorf("created conversation Kind=%q, want %q (body=%s)", conv.Kind, core.KindCodeRoom, b)
	}
	if !conv.CodeProtected {
		t.Errorf("created conversation CodeProtected=false, want true (body=%s)", b)
	}
	if conv.CodeSalt != extra5SaltHex {
		t.Errorf("created conversation CodeSalt=%q, want echoed salt %q (body=%s)", conv.CodeSalt, extra5SaltHex, b)
	}
	if conv.OwnerID != alice.user.ID {
		t.Errorf("created conversation OwnerID=%s, want creator alice %s", conv.OwnerID, alice.user.ID)
	}
	extra5RequireNoVerifier(t, "create code_room response", b, verifier)
}

// ---------------------------------------------------------------------------
// (2) Create validation: kind=code_room without salt/verifier -> 400.
// Pre-backend this passes vacuously (unknown-kind 400); it becomes the
// real missing-field assertion once code_room creation lands.
// ---------------------------------------------------------------------------

func TestCodeRoomCreateRequiresSaltAndVerifier(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register("codeguardalice")
	verifier := extra5Verifier(t, extra5RoomCode)

	cases := []struct {
		name     string
		salt     string
		verifier string
	}{
		{"neither-salt-nor-verifier", "", ""},
		{"salt-only", extra5SaltHex, ""},
		{"verifier-only", "", verifier},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, _, b := e.extra5CreateCodeRoom(alice.token, "guard-"+tc.name, tc.salt, tc.verifier)
			requireStatus(t, "create code_room "+tc.name, status, http.StatusBadRequest, b)
		})
	}
}

// ---------------------------------------------------------------------------
// (3) Code-info + join-code: non-member can fetch the salt, wrong
// verifier is 401 (and grants nothing), correct verifier is 200 +
// membership, repeat join is 200 idempotent (member listed once).
// ---------------------------------------------------------------------------

func TestCodeRoomCodeInfoAndJoin(t *testing.T) {
	e, _, bob, conv, verifier := extra5SetupCodeRoom(t, "codejoinalice", "codejoinbob", "join-room")

	// Bob is not a member yet: the conversation itself must be unreadable
	// (loadConversationForRead: non-member + non-public -> 403).
	status, _, b := e.extra5GetConversation(bob.token, conv.ID)
	requireStatus(t, "bob GET conversation before join (non-member)", status, http.StatusForbidden, b)

	// Code-info is the one read a non-member IS allowed: it publishes
	// only the public salt so a joiner holding the code can derive the
	// verifier. The verifier itself must never appear here.
	status, info, b := e.extra5CodeInfo(bob.token, conv.ID)
	requireStatus(t, "bob GET code-info (non-member)", status, http.StatusOK, b)
	if info.ConversationID != string(conv.ID) {
		t.Errorf("code-info conversation_id=%q, want %q (body=%s)", info.ConversationID, conv.ID, b)
	}
	if !info.CodeProtected {
		t.Errorf("code-info code_protected=false, want true (body=%s)", b)
	}
	if info.CodeSalt != extra5SaltHex {
		t.Errorf("code-info code_salt=%q, want %q (body=%s)", info.CodeSalt, extra5SaltHex, b)
	}
	extra5RequireNoVerifier(t, "code-info response", b, verifier)

	// Unknown conversation id -> 404 from code-info.
	status, _, b = e.extra5CodeInfo(bob.token, core.ConversationID(core.NewID()))
	requireStatus(t, "bob GET code-info (unknown id)", status, http.StatusNotFound, b)

	// Wrong verifier (well-formed 64-hex for a different code) -> 401,
	// and it must grant nothing.
	wrongVerifier := extra5Verifier(t, extra5WrongCode)
	if wrongVerifier == verifier {
		t.Fatalf("test bug: wrong-code verifier equals correct verifier")
	}
	status, _, b = e.extra5JoinCode(bob.token, conv.ID, wrongVerifier)
	requireStatus(t, "bob join-code with wrong verifier", status, http.StatusUnauthorized, b)
	status, _, b = e.extra5GetConversation(bob.token, conv.ID)
	requireStatus(t, "bob GET conversation after wrong join-code", status, http.StatusForbidden, b)

	// Correct verifier -> 200, bob becomes a member, GET works.
	status, joined, b := e.extra5JoinCode(bob.token, conv.ID, verifier)
	requireStatus(t, "bob join-code with correct verifier", status, http.StatusOK, b)
	if joined.ID != "" && joined.ID != conv.ID {
		t.Errorf("join-code response conversation id=%s, want %s (body=%s)", joined.ID, conv.ID, b)
	}
	extra5RequireNoVerifier(t, "join-code response", b, verifier)

	status, got, b := e.extra5GetConversation(bob.token, conv.ID)
	requireStatus(t, "bob GET conversation after correct join-code", status, http.StatusOK, b)
	if !got.CodeProtected {
		t.Errorf("bob's GET conversation code_protected=false, want true (body=%s)", b)
	}
	if got.CodeSalt != extra5SaltHex {
		t.Errorf("bob's GET conversation code_salt=%q, want %q", got.CodeSalt, extra5SaltHex)
	}
	if n := extra5CountMember(got, bob.user.ID); n != 1 {
		t.Errorf("bob appears %d times in members after join, want exactly 1 (body=%s)", n, b)
	}

	// Repeat join with the correct verifier: 200 idempotent, still
	// exactly one membership row for bob.
	status, _, b = e.extra5JoinCode(bob.token, conv.ID, verifier)
	requireStatus(t, "bob repeat join-code (idempotent)", status, http.StatusOK, b)
	status, got, b = e.extra5GetConversation(bob.token, conv.ID)
	requireStatus(t, "bob GET conversation after repeat join-code", status, http.StatusOK, b)
	if n := extra5CountMember(got, bob.user.ID); n != 1 {
		t.Errorf("bob appears %d times in members after repeat join, want exactly 1 (body=%s)", n, b)
	}
}

// ---------------------------------------------------------------------------
// (4) Message opacity: alice posts ciphertext via the raw messages API;
// bob's raw history contains that exact ciphertext and no plaintext.
// ---------------------------------------------------------------------------

func TestCodeRoomMessageOpacity(t *testing.T) {
	e, alice, bob, conv, verifier := extra5SetupCodeRoom(t, "codeopaquealice", "codeopaquebob", "opaque-room")

	// Bob joins with the code so he can read history at all.
	status, _, b := e.extra5JoinCode(bob.token, conv.ID, verifier)
	requireStatus(t, "bob join-code", status, http.StatusOK, b)

	// Alice posts the ciphertext body directly (raw API, no client
	// encryption/decryption layer involved on either side).
	if strings.Contains(extra5Ciphertext, extra5PlaintextSentinel) {
		t.Fatalf("test bug: ciphertext fixture contains the plaintext sentinel")
	}
	status, b = e.doJSON(http.MethodPost, messagesPath(conv.ID), alice.token, map[string]any{
		"client_msg_id": "code-opacity-1",
		"body":          extra5Ciphertext,
		"kind":          "text",
		"encrypted":     true,
	})
	requireStatus(t, "alice posts ciphertext to code room", status, http.StatusCreated, b)
	if strings.Contains(string(b), extra5PlaintextSentinel) {
		t.Errorf("send response contains the plaintext sentinel (body=%s)", b)
	}

	// Bob's raw GET history: body must be the ciphertext verbatim.
	status, b = e.doJSON(http.MethodGet, messagesPath(conv.ID)+"?limit=200", bob.token, nil)
	require2xx(t, "bob raw GET history", status, b)
	if strings.Contains(string(b), extra5PlaintextSentinel) {
		t.Errorf("bob's raw history contains the plaintext sentinel (body=%s)", b)
	}
	msgs := decodeMessages(t, b)
	found := false
	for _, m := range msgs {
		if m.ClientMsgID != "code-opacity-1" {
			continue
		}
		found = true
		if m.Body != extra5Ciphertext {
			t.Errorf("bob's stored body=%q, want exact ciphertext %q (server must store opaquely)", m.Body, extra5Ciphertext)
		}
		if !m.Encrypted {
			t.Errorf("stored message Encrypted=false, want true for code-room ciphertext (body=%q)", m.Body)
		}
		if strings.Contains(m.Body, extra5PlaintextSentinel) {
			t.Errorf("stored body contains the plaintext sentinel %q", extra5PlaintextSentinel)
		}
	}
	if !found {
		t.Errorf("bob's history has no message with client_msg_id code-opacity-1 (got %d messages, body=%s)", len(msgs), b)
	}
}
