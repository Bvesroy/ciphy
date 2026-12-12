// Cycle G red-first contract tests: identity kinds — temporary guests,
// public no-password accounts, connect-protected accounts (hidden from
// search, DM gated by verifier), and the raised register password floor.
//
// Spec (coordinator task + docs/architecture/interface-contract.md:158-181
// "Identity, guests, public & connect-protected accounts"; the new
// core.User fields Guest/GuestExpiresAt/NoPassword/ConnectSalt/
// ConnectVerifier already exist at internal/core/core.go:82-96):
//
//   - POST /api/v1/auth/guest {device_name, x25519_public_key,
//     ed25519_public_key} -> 201 {token, user:{username:"guest-xxxxxx",
//     guest:true, guest_expires_at:~+24h}, device}. The guest token works
//     for GET /me. LIMITATION: an expired guest -> 401 cannot be asserted
//     here — expiring a guest needs direct DB manipulation or a clock
//     seam, neither of which is available through this API surface. This
//     test asserts the observable proxy (guest_expires_at ≈ now+24h±1min
//     relative to the request window, guest flag set) and expired-guest
//     rejection is left to backend unit tests of the auth middleware
//     (interface-contract.md:167-169).
//   - POST /auth/register {password:"", no_password:true, ...} -> 201
//     with user.no_password=true; login with any password -> 401; login
//     with an empty password -> 401. (The register-issued token remains
//     the only credential; it must still work for /me.)
//   - Register with {connect_salt:<32hex>, connect_verifier:<64hex =
//     SHA256(salt||code)>}: search WITHOUT a verifier excludes the user,
//     search WITH the correct connect_verifier query param includes them,
//     search with a wrong verifier excludes them again. Unprotected users
//     are the positive control (always included).
//   - GET /users/by-username/{username}/connect-info -> 200
//     {connect_salt, protected:true}; unknown username -> 404.
//   - DM gate: bob POST /conversations/dm {user_id:alice} (alice
//     connect-protected) without a verifier -> 403; with a wrong
//     code_verifier -> 403; with the correct code_verifier -> 200 DM.
//     All 403 attempts run BEFORE the successful create, so an
//     implementation that gates only the create path (after the
//     FindDM early-return at handlers.go:455) still passes.
//     NOTE the asymmetric field names in the contract: search takes
//     ?connect_verifier= (interface-contract.md:174) while the DM body
//     takes code_verifier (:179). Both are used verbatim here.
//   - Register password floor raised to 10 (interface-contract.md:161;
//     core.MinPasswordLen=10 at internal/core/validation.go:17, but the
//     server still enforces a hardcoded 6 at auth.go:192): password
//     "abc123" (6) -> 400; 9 chars -> 400; 10 chars -> 201;
//     "longenough1" -> 201.
//
// Verifier construction: hex(SHA256(saltBytes || code)) with the stdlib
// only — deliberately NOT cryptoeng.RoomCodeVerifier — matching
// internal/cryptoeng/roomkey.go:97-106 and the task spec, so a drift in
// either implementation is caught.
//
// Same package (repro_test) as repro_test.go; helpers reused as-is:
// newTestEnv, genPubKeys, decodeConversation, require2xx/requireStatus,
// testPassword. No existing file is edited; helpers here are
// extra6*-prefixed and user JSON is decoded into a local struct so the
// tests do not depend on core.User field details beyond the wire names.
package repro_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// ---------------------------------------------------------------------------
// extra6 helpers.
// ---------------------------------------------------------------------------

const (
	// extra6SaltHex is 16 fixed bytes (32 lower-hex chars), per spec.
	extra6SaltHex = "aabbccddeeff00112233445566778899"
	// extra6ConnectCode is alice's connect code. It is only ever sent to
	// the server as its verifier, never in plaintext.
	extra6ConnectCode = "connect-code-phrase-six"
	extra6WrongCode   = "this is the wrong connect code"
	extra6GuestExcess = time.Minute // tolerance window around +24h (spec: ±1min)
	extra6GuestLife   = 24 * time.Hour
)

// extra6Verifier computes hex(SHA256(saltBytes || code)) with the stdlib
// only, per the task spec (matches cryptoeng.RoomCodeVerifier,
// internal/cryptoeng/roomkey.go:97-106).
func extra6Verifier(t *testing.T, saltHex, code string) string {
	t.Helper()
	saltBytes, err := hex.DecodeString(saltHex)
	if err != nil {
		t.Fatalf("extra6Verifier: decode salt %q: %v", saltHex, err)
	}
	if len(saltBytes) != 16 {
		t.Fatalf("test bug: salt is %d bytes, want 16 (32 hex chars)", len(saltBytes))
	}
	h := sha256.New()
	h.Write(saltBytes)
	h.Write([]byte(code))
	got := hex.EncodeToString(h.Sum(nil))
	if len(got) != 64 {
		t.Fatalf("test bug: verifier %q is %d chars, want 64 hex", got, len(got))
	}
	return got
}

// extra6User is the wire projection of core.User exercised by Cycle G.
// Decoded locally so assertions pin JSON field names, not Go fields.
type extra6User struct {
	ID             string     `json:"id"`
	Username       string     `json:"username"`
	Guest          bool       `json:"guest"`
	GuestExpiresAt *time.Time `json:"guest_expires_at"`
	NoPassword     bool       `json:"no_password"`
}

type extra6AuthResp struct {
	Token  string      `json:"token"`
	User   extra6User  `json:"user"`
	Device core.Device `json:"device"`
}

// extra6RegisterRaw POSTs an arbitrary register payload and decodes the
// auth response (zero-valued on non-2xx).
func (e *testEnv) extra6RegisterRaw(payload map[string]any) (int, extra6AuthResp, []byte) {
	e.t.Helper()
	status, b := e.doJSON(http.MethodPost, "/api/v1/auth/register", "", payload)
	var a extra6AuthResp
	_ = json.Unmarshal(b, &a)
	return status, a, b
}

// extra6MustRegister registers expecting 2xx and a usable token.
func (e *testEnv) extra6MustRegister(payload map[string]any) extra6AuthResp {
	e.t.Helper()
	status, a, b := e.extra6RegisterRaw(payload)
	require2xx(e.t, "extra6 register", status, b)
	if a.Token == "" {
		e.t.Fatalf("extra6 register: empty token (body=%s)", b)
	}
	if a.User.ID == "" {
		e.t.Fatalf("extra6 register: empty user id (body=%s)", b)
	}
	return a
}

// extra6RegisterPayload builds a standard register payload (long valid
// password) with caller overrides/additions applied on top.
func extra6RegisterPayload(t *testing.T, username string, extra map[string]any) map[string]any {
	t.Helper()
	x, ed := genPubKeys(t)
	payload := map[string]any{
		"username":           username,
		"display_name":       username,
		"password":           testPassword,
		"device_name":        "test-device",
		"x25519_public_key":  x,
		"ed25519_public_key": ed,
	}
	for k, v := range extra {
		payload[k] = v
	}
	return payload
}

// extra6RegisterProtected registers a connect-protected user under the
// fixed extra6 salt/code and returns its auth response plus the correct
// verifier. It also asserts the verifier never appears in the register
// response body (server-only join proof, core.go:96 json:"-").
func (e *testEnv) extra6RegisterProtected(username string) (extra6AuthResp, string) {
	e.t.Helper()
	verifier := extra6Verifier(e.t, extra6SaltHex, extra6ConnectCode)
	payload := extra6RegisterPayload(e.t, username, map[string]any{
		"connect_salt":     extra6SaltHex,
		"connect_verifier": verifier,
	})
	status, a, b := e.extra6RegisterRaw(payload)
	require2xx(e.t, "extra6 register protected "+username, status, b)
	if a.Token == "" || a.User.ID == "" {
		e.t.Fatalf("extra6 register protected %s: empty token/user (body=%s)", username, b)
	}
	if strings.Contains(string(b), verifier) {
		e.t.Fatalf("extra6 register protected %s: connect_verifier leaked in response (body=%s)", username, b)
	}
	return a, verifier
}

// extra6Login POSTs a login with an explicit password (the shared
// repro_test login helper hardcodes testPassword).
func (e *testEnv) extra6Login(username, password string) (int, []byte) {
	e.t.Helper()
	x, ed := genPubKeys(e.t)
	status, b := e.doJSON(http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username":           username,
		"password":           password,
		"device_name":        "test-device",
		"x25519_public_key":  x,
		"ed25519_public_key": ed,
	})
	return status, b
}

// extra6Me GETs /me with token and decodes the flattened user projection
// (meResponse embeds *core.User, internal/server/auth.go:377-381).
func (e *testEnv) extra6Me(token string) (int, extra6User, []byte) {
	e.t.Helper()
	status, b := e.doJSON(http.MethodGet, "/api/v1/me", token, nil)
	var u extra6User
	if status >= 200 && status < 300 {
		if err := json.Unmarshal(unwrapQuiet(b, "user"), &u); err != nil {
			e.t.Fatalf("extra6Me: decode user: %v (body=%s)", err, b)
		}
	}
	return status, u, b
}

type extra6SearchEntry struct {
	ID       string `json:"id"`
	Username string `json:"username"`
}

// extra6Search GETs /users/search. An empty verifier omits the
// connect_verifier query param entirely (the no-proof path).
func (e *testEnv) extra6Search(token, q, verifier string) (int, []extra6SearchEntry, []byte) {
	e.t.Helper()
	query := url.Values{"q": {q}}
	if verifier != "" {
		query.Set("connect_verifier", verifier)
	}
	path := "/api/v1/users/search?" + query.Encode()
	status, b := e.doJSON(http.MethodGet, path, token, nil)
	var out []extra6SearchEntry
	if status >= 200 && status < 300 {
		trimmed := strings.TrimSpace(string(b))
		raw := b
		if !strings.HasPrefix(trimmed, "[") {
			raw = unwrapQuiet(b, "users")
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			e.t.Fatalf("extra6Search: decode results: %v (body=%s)", err, b)
		}
	}
	return status, out, b
}

func extra6SearchContains(results []extra6SearchEntry, username string) bool {
	for _, r := range results {
		if r.Username == username {
			return true
		}
	}
	return false
}

// extra6CreateDM POSTs /conversations/dm. A nil verifier sends no
// code_verifier field at all (the missing-proof path); a non-empty one
// sends it under the contract's DM field name "code_verifier"
// (interface-contract.md:179) — deliberately not "connect_verifier".
func (e *testEnv) extra6CreateDM(token, otherUserID string, verifier *string) (int, core.Conversation, []byte) {
	e.t.Helper()
	payload := map[string]any{"user_id": otherUserID}
	if verifier != nil {
		payload["code_verifier"] = *verifier
	}
	status, b := e.doJSON(http.MethodPost, "/api/v1/conversations/dm", token, payload)
	var conv core.Conversation
	if status >= 200 && status < 300 {
		conv = decodeConversation(e.t, b)
	}
	return status, conv, b
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

// TestGuestLifecycle covers POST /auth/guest: 201, guest-xxxxxx username,
// guest flag, guest_expires_at ≈ request+24h±1min, device issued, and
// the guest token working for /me. Expired-guest 401 rejection is NOT
// asserted (no API surface to expire a guest; see file header).
func TestGuestLifecycle(t *testing.T) {
	e := newTestEnv(t)
	x, ed := genPubKeys(t)

	before := time.Now()
	status, b := e.doJSON(http.MethodPost, "/api/v1/auth/guest", "", map[string]any{
		"device_name":        "guest-device",
		"x25519_public_key":  x,
		"ed25519_public_key": ed,
	})
	after := time.Now()
	requireStatus(t, "POST /auth/guest", status, http.StatusCreated, b)

	var a extra6AuthResp
	if err := json.Unmarshal(b, &a); err != nil {
		t.Fatalf("decode guest response: %v (body=%s)", err, b)
	}
	if a.Token == "" {
		t.Fatalf("guest: empty token (body=%s)", b)
	}
	if a.Device.ID == "" {
		t.Fatalf("guest: empty device id (body=%s)", b)
	}
	if !strings.HasPrefix(a.User.Username, "guest-") {
		t.Fatalf("guest: username %q, want guest-xxxxxx prefix (body=%s)", a.User.Username, b)
	}
	if suffix := strings.TrimPrefix(a.User.Username, "guest-"); len(suffix) < 4 {
		t.Fatalf("guest: username %q, want a non-trivial suffix after guest- (body=%s)", a.User.Username, b)
	}
	if !a.User.Guest {
		t.Fatalf("guest: user.guest = false, want true (body=%s)", b)
	}
	if a.User.GuestExpiresAt == nil {
		t.Fatalf("guest: user.guest_expires_at missing (body=%s)", b)
	}
	// guest_expires_at must be ≈ request time +24h, within ±1min of the
	// [before, after] request window (spec tolerance).
	lo := before.Add(extra6GuestLife - extra6GuestExcess)
	hi := after.Add(extra6GuestLife + extra6GuestExcess)
	if exp := *a.User.GuestExpiresAt; exp.Before(lo) || exp.After(hi) {
		t.Fatalf("guest: guest_expires_at=%s, want within [%s, %s] (request window %s..%s, body=%s)",
			exp, lo, hi, before, after, b)
	}

	// The guest token is a real bearer credential: /me resolves to the
	// same guest user.
	meStatus, me, meBody := e.extra6Me(a.Token)
	requireStatus(t, "GET /me with guest token", meStatus, http.StatusOK, meBody)
	if me.Username != a.User.Username {
		t.Fatalf("guest /me: username %q, want %q (body=%s)", me.Username, a.User.Username, meBody)
	}
	if !me.Guest {
		t.Fatalf("guest /me: guest = false, want true (body=%s)", meBody)
	}
}

// TestNoPasswordAccount covers public no-password registration:
// register {password:"", no_password:true} -> 201 user.no_password=true,
// the issued token works for /me, and password login is impossible with
// either an arbitrary or an empty password (401 both ways).
func TestNoPasswordAccount(t *testing.T) {
	e := newTestEnv(t)
	const username = "nopw6throwaway"

	a := e.extra6MustRegister(extra6RegisterPayload(t, username, map[string]any{
		"password":    "",
		"no_password": true,
	}))
	if !a.User.NoPassword {
		t.Fatalf("no_password register: user.no_password = false, want true")
	}

	// The issued bearer token is the only credential — it must work.
	meStatus, me, meBody := e.extra6Me(a.Token)
	requireStatus(t, "GET /me with no-password token", meStatus, http.StatusOK, meBody)
	if me.Username != username {
		t.Fatalf("no_password /me: username %q, want %q (body=%s)", me.Username, username, meBody)
	}

	status, b := e.extra6Login(username, "some-guessed-password-1")
	requireStatus(t, "no_password login with arbitrary password", status, http.StatusUnauthorized, b)

	status, b = e.extra6Login(username, "")
	requireStatus(t, "no_password login with empty password", status, http.StatusUnauthorized, b)
}

// TestConnectProtectedSearchHidden covers search visibility of a
// connect-protected user: excluded without a verifier, included with
// the correct connect_verifier query param, excluded again with a wrong
// verifier. An unprotected user is the positive control.
func TestConnectProtectedSearchHidden(t *testing.T) {
	e := newTestEnv(t)
	const protectedName = "prot6alice"
	const openName = "open6carol"
	const seekerName = "seek6bob"

	_, verifier := e.extra6RegisterProtected(protectedName)
	e.extra6MustRegister(extra6RegisterPayload(t, openName, nil))
	seeker := e.extra6MustRegister(extra6RegisterPayload(t, seekerName, nil))
	wrongVerifier := extra6Verifier(t, extra6SaltHex, extra6WrongCode)

	// Positive control: an unprotected user is found with no verifier.
	status, results, b := e.extra6Search(seeker.Token, openName, "")
	requireStatus(t, "search unprotected (control)", status, http.StatusOK, b)
	if !extra6SearchContains(results, openName) {
		t.Fatalf("search without verifier: unprotected %q missing from results %v (body=%s)", openName, results, b)
	}

	// Protected user: hidden without a verifier.
	status, results, b = e.extra6Search(seeker.Token, protectedName, "")
	requireStatus(t, "search protected without verifier", status, http.StatusOK, b)
	if extra6SearchContains(results, protectedName) {
		t.Fatalf("search without verifier: protected %q must be hidden, got results %v (body=%s)", protectedName, results, b)
	}

	// Protected user: included with the correct verifier.
	status, results, b = e.extra6Search(seeker.Token, protectedName, verifier)
	requireStatus(t, "search protected with correct verifier", status, http.StatusOK, b)
	if !extra6SearchContains(results, protectedName) {
		t.Fatalf("search with correct verifier: protected %q missing from results %v (body=%s)", protectedName, results, b)
	}

	// Protected user: still hidden with a wrong verifier.
	status, results, b = e.extra6Search(seeker.Token, protectedName, wrongVerifier)
	requireStatus(t, "search protected with wrong verifier", status, http.StatusOK, b)
	if extra6SearchContains(results, protectedName) {
		t.Fatalf("search with wrong verifier: protected %q must be hidden, got results %v (body=%s)", protectedName, results, b)
	}
}

// TestConnectProtectedInfo covers GET /users/by-username/{username}/
// connect-info: the protected user reports its salt and protected:true
// (so a connector can compute the verifier locally), an unprotected
// user reports protected:false, and an unknown username is 404.
func TestConnectProtectedInfo(t *testing.T) {
	e := newTestEnv(t)
	const protectedName = "prot6dave"
	const openName = "open6erin"
	const seekerName = "seek6frank"

	e.extra6RegisterProtected(protectedName)
	e.extra6MustRegister(extra6RegisterPayload(t, openName, nil))
	seeker := e.extra6MustRegister(extra6RegisterPayload(t, seekerName, nil))

	type connectInfo struct {
		ConnectSalt string `json:"connect_salt"`
		Protected   bool   `json:"protected"`
	}
	getInfo := func(username string) (int, connectInfo, []byte) {
		t.Helper()
		path := "/api/v1/users/by-username/" + url.PathEscape(username) + "/connect-info"
		status, b := e.doJSON(http.MethodGet, path, seeker.Token, nil)
		var info connectInfo
		if status >= 200 && status < 300 {
			if err := json.Unmarshal(unwrapQuiet(b), &info); err != nil {
				t.Fatalf("decode connect-info for %q: %v (body=%s)", username, err, b)
			}
		}
		return status, info, b
	}

	status, info, b := getInfo(protectedName)
	requireStatus(t, "connect-info protected user", status, http.StatusOK, b)
	if !info.Protected {
		t.Fatalf("connect-info %q: protected = false, want true (body=%s)", protectedName, b)
	}
	if info.ConnectSalt != extra6SaltHex {
		t.Fatalf("connect-info %q: connect_salt = %q, want %q (body=%s)", protectedName, info.ConnectSalt, extra6SaltHex, b)
	}

	status, info, b = getInfo(openName)
	requireStatus(t, "connect-info unprotected user", status, http.StatusOK, b)
	if info.Protected {
		t.Fatalf("connect-info %q: protected = true, want false (body=%s)", openName, b)
	}

	status, _, b = getInfo("nosuchuser6x")
	requireStatus(t, "connect-info unknown user", status, http.StatusNotFound, b)
}

// TestConnectProtectedDMGate covers POST /conversations/dm against a
// connect-protected target: no verifier -> 403, wrong code_verifier ->
// 403, correct code_verifier -> 200 DM with both members. The 403
// attempts precede the successful create (see file header).
func TestConnectProtectedDMGate(t *testing.T) {
	e := newTestEnv(t)
	const protectedName = "prot6grace"
	const bobName = "bob6heidi"

	alice, verifier := e.extra6RegisterProtected(protectedName)
	bob := e.extra6MustRegister(extra6RegisterPayload(t, bobName, nil))
	wrongVerifier := extra6Verifier(t, extra6SaltHex, extra6WrongCode)

	status, _, b := e.extra6CreateDM(bob.Token, alice.User.ID, nil)
	requireStatus(t, "DM to protected user without verifier", status, http.StatusForbidden, b)

	status, _, b = e.extra6CreateDM(bob.Token, alice.User.ID, &wrongVerifier)
	requireStatus(t, "DM to protected user with wrong code_verifier", status, http.StatusForbidden, b)

	status, conv, b := e.extra6CreateDM(bob.Token, alice.User.ID, &verifier)
	// Success is asserted 2xx, not the spec shorthand's exact 200: the
	// pre-existing DM create path returns 201 on create (200 only on
	// find-existing, handlers.go handleFindOrCreateDM), and that landed
	// behavior is outside this gate's contract. The discriminating
	// assertions are the two exact 403s above.
	require2xx(t, "DM to protected user with correct code_verifier", status, b)
	if conv.ID == "" {
		t.Fatalf("DM gate: empty conversation id (body=%s)", b)
	}
	if conv.Kind != core.KindDM {
		t.Fatalf("DM gate: conversation kind %q, want %q (body=%s)", conv.Kind, core.KindDM, b)
	}
	members := map[core.UserID]bool{}
	for _, m := range conv.Members {
		members[m.UserID] = true
	}
	if !members[core.UserID(alice.User.ID)] || !members[core.UserID(bob.User.ID)] {
		t.Fatalf("DM gate: members %v, want both %s (alice) and %s (bob) (body=%s)",
			conv.Members, alice.User.ID, bob.User.ID, b)
	}
}

// TestRegisterPasswordMinLength pins the raised register password
// floor (min 10): a 6-char password ("abc123") and a 9-char password
// are rejected with 400, while exactly 10 chars and the spec's
// "longenough1" are accepted with 201.
func TestRegisterPasswordMinLength(t *testing.T) {
	e := newTestEnv(t)

	cases := []struct {
		username string
		password string
		want     int
	}{
		{"shortpw6six", "abc123", http.StatusBadRequest},     // 6 chars: the spec's reject case
		{"shortpw6nine", "abc123456", http.StatusBadRequest}, // 9 chars: just under the floor
		{"longpw6ten", "abc1234567", http.StatusCreated},     // exactly 10: the floor itself
		{"longpw6ok", "longenough1", http.StatusCreated},     // 11 chars: the spec's accept case
	}
	for _, tc := range cases {
		payload := extra6RegisterPayload(t, tc.username, map[string]any{
			"password": tc.password,
		})
		status, _, b := e.extra6RegisterRaw(payload)
		requireStatus(t, "register password "+tc.password, status, tc.want, b)
	}
}
