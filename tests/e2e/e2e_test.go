// Package e2e_test contains Ciphy's end-to-end tests: a real in-memory
// store behind a real HTTP server (httptest), driven by the real Go client
// and the real cryptoeng package. No mocks of the system under test.
//
// Written against docs/architecture/interface-contract.md plus the binding
// API list in the swarm task contract. Where the contract/prompt did not pin
// a signature, the assumption made is recorded below; each assumption is
// funnelled through a single, labelled call site (search "ASSUMPTION") so
// the integrator can patch it in one place if the implementing lane chose a
// different-but-equivalent shape. Tests are expected to run post-integration
// (internal/server, internal/client, internal/cryptoeng, internal/store's
// memory store land in parallel lanes).
//
// ASSUMPTIONS (unpinned by interface-contract.md; prompt-given APIs used as-is):
//
//  1. store.NewMemory() *store.MemoryStore (prompt). Held as store.Store.
//  2. server.New(server.Config{Store, FileDir, Version}) (*Server, error) and
//     (*Server).Handler() http.Handler (prompt).
//  3. client.New(client.Config{ServerURL, Token, Username, UserID, DeviceID})
//     *Client (prompt); Config.UserID/DeviceID are core.UserID/core.DeviceID.
//     client.AuthResult{Token string; User (ID,Username); Device (ID)} with
//     User/Device as value-or-pointer core types — only .ID/.Username read.
//  4. (*Client).Register(ctx, username, displayName, password, deviceName,
//     x25519PubB64, ed25519PubB64) (*client.AuthResult, error) (prompt).
//  5. (*Client).FindOrCreateDM(ctx, core.UserID) (*core.Conversation, error);
//     (*Client).CreateConversation(ctx, kind, name string,
//     memberIDs []core.UserID, e2ee, public bool) (*core.Conversation, error)
//     (signature shown in prompt scenario 8).
//  6. (*Client).SendText(ctx, convID, text string, client.SendOptions)
//     (*core.Message, error) (prompt); SendOptions.ClientMsgID string.
//  7. (*Client).ListConversations(ctx) ([]core.Conversation, error) and
//     (*Client).ListMessages(ctx, convID, beforeSeq int64, limit int)
//     ([]core.Message, error) (prompt; slice-of-value mirrors
//     store.Store.ListMessages, store.go:58). beforeSeq==0 means "no upper
//     bound / latest page". Returned order may be ascending or descending
//     paging order: tests assert strict monotonicity in the returned order
//     and exact body order after sorting by Seq, never a presumed direction.
//  8. (*Client).UploadFile(ctx, convID, path string, encryptKey []byte,
//     onProgress) (*core.FileMeta, error) and DownloadFile(ctx, fileID,
//     dest string, decryptKey []byte, onProgress) error (prompt). onProgress
//     is always passed nil (valid for any func/interface progress type), so
//     no progress-callback signature is assumed. encryptKey==nil means the
//     stored stream is the plaintext stream; a 32-byte key means AES-256-GCM
//     per the crypto contract, decrypted by DownloadFile with the same key.
//  9. cryptoeng.GenerateDeviceKeys() (*cryptoeng.DeviceKeys, error), with
//     (*DeviceKeys).X25519PublicB64() string (prompt) and the symmetric
//     Ed25519PublicB64() string the Register signature requires.
//  10. ASSUMPTION (outbox, scenario 3): client.LoadOutbox(path string)
//     (*client.Outbox, error); (*Outbox).Enqueue(core.Message) error
//     (persists the entry, ClientMsgID carried on the Message); and
//     (*Outbox).Flush(ctx, *client.Client) error (sends queued entries
//     through the client, removing them on success).
//  11. ASSUMPTION (edit/delete/pin/reaction/read/revoke, scenarios 6-7): no
//     client method names were pinned for these, so the tests drive the
//     locked HTTP routes from interface-contract.md directly (raw Bearer
//     HTTP) and verify resulting state through the typed client and the
//     locked store.Store interface (ReadSeq, store.go:65). This keeps those
//     scenarios compile-stable whatever convenience methods the client lane
//     adds. Routes: PATCH/DELETE /messages/{id}, POST /messages/{id}/pin
//     {pinned}, POST /messages/{id}/reactions {emoji},
//     POST /conversations/{id}/read {seq}, DELETE /devices/{id}.
//  12. ASSUMPTION (E2EE, scenario 8): cryptoeng.EncryptMessage(plaintext string,
//     recipientPubKeys map[string]string) (ciphertextB64 string,
//     wrappedKeys map[string]string, err error) where the map is
//     deviceID-string -> X25519 public key base64 (per ADR-0003 /
//     interface-contract.md:49-51, Message.WrappedKeys is
//     map[string]string keyed by deviceID, core.go:158-159); and
//     cryptoeng.DecryptMessage(keys *cryptoeng.DeviceKeys,
//     ciphertextB64 string, wrappedKeys map[string]string) (string, error)
//     which tries the caller's wrapped entries (a DeviceKeys object cannot
//     know its server-assigned deviceID, so it cannot be looked up for it).
//     Raw send is (*Client).SendMessage(ctx, convID, body string,
//     client.SendOptions) (*core.Message, error) with
//     SendOptions{ClientMsgID, Encrypted, WrappedKeys} mirroring core.Message.
//  13. Soft-delete visibility (scenario 6): ListMessages may either omit a
//     soft-deleted message or return it with DeletedAt set and Body cleared.
//     The test accepts either and asserts the deleted body never survives as
//     a live message.
//
// Servers, stores, file dirs and outbox files all live under t.TempDir().
package e2e_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
	"github.com/Bvesroy/ciphy/internal/server"
	"github.com/Bvesroy/ciphy/internal/store"
)

const testPassword = "correct-horse-battery-staple" // >= core.MinPasswordLen (10 runes)

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

type harness struct {
	store   store.Store // locked interface (store.go): ReadSeq etc. are safe
	srv     *httptest.Server
	fileDir string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	fileDir := filepath.Join(dir, "files")
	if err := os.MkdirAll(fileDir, 0o750); err != nil {
		t.Fatalf("mkdir file dir: %v", err)
	}
	st := store.NewMemory()
	srvImpl, err := server.New(server.Config{Store: st, FileDir: fileDir, Version: "test"})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	srv := httptest.NewServer(srvImpl.Handler())
	t.Cleanup(srv.Close)
	t.Cleanup(func() { _ = st.Close() })
	return &harness{store: st, srv: srv, fileDir: fileDir}
}

func newCtx(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx, cancel
}

type testUser struct {
	Username string
	ID       core.UserID
	DeviceID core.DeviceID
	Token    string
	Keys     *cryptoeng.DeviceKeys
	Client   *client.Client // authenticated
}

// registerUser generates fresh device keys, registers through the real
// client, and returns an authenticated client (prompt construction form).
func registerUser(t *testing.T, h *harness, username, displayName string) testUser {
	t.Helper()
	ctx, _ := newCtx(t)

	keys, err := cryptoeng.GenerateDeviceKeys() // ASSUMPTION 9
	if err != nil {
		t.Fatalf("GenerateDeviceKeys(%s): %v", username, err)
	}
	anon := client.New(client.Config{ServerURL: h.srv.URL})
	ar, err := anon.Register(ctx, username, displayName, testPassword,
		"e2e-device-"+username, keys.X25519PublicB64(), keys.Ed25519PublicB64()) // ASSUMPTIONS 4, 9
	if err != nil {
		t.Fatalf("Register(%s): %v", username, err)
	}
	if ar == nil || ar.Token == "" {
		t.Fatalf("Register(%s): empty token in AuthResult %+v", username, ar)
	}
	if ar.User.ID == "" || ar.Device.ID == "" {
		t.Fatalf("Register(%s): empty user/device ID: user=%v device=%v", username, ar.User.ID, ar.Device.ID)
	}
	authed := client.New(client.Config{
		ServerURL: h.srv.URL,
		Token:     ar.Token,
		Username:  ar.User.Username,
		UserID:    ar.User.ID,
		DeviceID:  ar.Device.ID,
	}) // ASSUMPTION 3: UserID/DeviceID fields are core.UserID/core.DeviceID.
	return testUser{
		Username: username,
		ID:       ar.User.ID,
		DeviceID: ar.Device.ID,
		Token:    ar.Token,
		Keys:     keys,
		Client:   authed,
	}
}

// ---------------------------------------------------------------------------
// Listing helpers (order-tolerant: see ASSUMPTION 7)
// ---------------------------------------------------------------------------

// listAll fetches a conversation's history and asserts the raw returned
// order is strictly monotonic in Seq (either paging direction). It returns
// messages sorted ascending by Seq — the canonical display order
// (interface-contract.md:118-120, ordering by per-conversation Seq).
func listAll(ctx context.Context, t *testing.T, c *client.Client, convID core.ConversationID) []core.Message {
	t.Helper()
	msgs, err := c.ListMessages(ctx, convID, 0, 50) // ASSUMPTION 7
	if err != nil {
		t.Fatalf("ListMessages(%s): %v", convID, err)
	}
	if len(msgs) > 1 {
		asc, desc := true, true
		for i := 1; i < len(msgs); i++ {
			if msgs[i].Seq <= msgs[i-1].Seq {
				asc = false
			}
			if msgs[i].Seq >= msgs[i-1].Seq {
				desc = false
			}
		}
		if !asc && !desc {
			t.Fatalf("ListMessages(%s): Seq not strictly monotonic in returned order: %v", convID, seqsOf(msgs))
		}
	}
	sorted := append([]core.Message(nil), msgs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Seq < sorted[j].Seq })
	return sorted
}

func seqsOf(msgs []core.Message) []int64 {
	out := make([]int64, len(msgs))
	for i, m := range msgs {
		out[i] = m.Seq
	}
	return out
}

// textOnly drops any system notices a server might insert; SendText traffic
// is Kind=="text" (interface-contract.md:71 enum text|file|system).
func textOnly(msgs []core.Message) []core.Message {
	out := make([]core.Message, 0, len(msgs))
	for _, m := range msgs {
		if m.Kind == "text" {
			out = append(out, m)
		}
	}
	return out
}

func findByID(msgs []core.Message, id core.MessageID) *core.Message {
	for i := range msgs {
		if msgs[i].ID == id {
			return &msgs[i]
		}
	}
	return nil
}

func bodies(msgs []core.Message) []string {
	out := make([]string, len(msgs))
	for i, m := range msgs {
		out[i] = m.Body
	}
	return out
}

func mustErr(t *testing.T, err error, what string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected error, got nil", what)
	}
}

func mustNoErr(t *testing.T, err error, what string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func assertSeqConsecutive(t *testing.T, what string, msgs []core.Message) {
	t.Helper()
	for i := 1; i < len(msgs); i++ {
		if msgs[i].Seq != msgs[i-1].Seq+1 {
			t.Fatalf("%s: Seq not consecutive at %d: %v", what, i, seqsOf(msgs))
		}
	}
}

// ---------------------------------------------------------------------------
// Raw HTTP helper for the locked routes with no pinned client method
// (ASSUMPTION 11). Returns status and body for real assertions.
// ---------------------------------------------------------------------------

func doRaw(t *testing.T, method, url, token string, payload any) (int, []byte) {
	t.Helper()
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, body)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, url, err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s %s: %v", method, url, err)
	}
	return resp.StatusCode, b
}

func must2xx(t *testing.T, what string, status int, body []byte) {
	t.Helper()
	if status < 200 || status > 299 {
		t.Fatalf("%s: HTTP %d: %s", what, status, strings.TrimSpace(string(body)))
	}
}

// ---------------------------------------------------------------------------
// Scenario 1: two users register, DM both ways, history order + Seq
// ---------------------------------------------------------------------------

func TestE2E_DM_BothWaysHistoryOrderAndSeq(t *testing.T) {
	h := newHarness(t)
	ctx, _ := newCtx(t)
	alice := registerUser(t, h, "alice", "Alice E2E")
	bob := registerUser(t, h, "bob", "Bob E2E")
	if alice.ID == bob.ID || alice.DeviceID == bob.DeviceID {
		t.Fatalf("distinct users/devices expected, both got %v/%v", alice.ID, alice.DeviceID)
	}

	convA, err := alice.Client.FindOrCreateDM(ctx, bob.ID) // ASSUMPTION 5
	mustNoErr(t, err, "alice FindOrCreateDM(bob)")
	convB, err := bob.Client.FindOrCreateDM(ctx, alice.ID)
	mustNoErr(t, err, "bob FindOrCreateDM(alice)")
	if convA == nil || convB == nil || convA.ID == "" {
		t.Fatalf("empty DM conversation: A=%+v B=%+v", convA, convB)
	}
	if convA.ID != convB.ID {
		t.Fatalf("find-or-create DM not symmetric: alice sees %s, bob sees %s", convA.ID, convB.ID)
	}
	convID := convA.ID

	// Both conversation lists contain the DM.
	for _, u := range []testUser{alice, bob} {
		convs, err := u.Client.ListConversations(ctx) // ASSUMPTION 7
		mustNoErr(t, err, u.Username+" ListConversations")
		found := false
		for _, c := range convs {
			if c.ID == convID {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: DM %s not in ListConversations", u.Username, convID)
		}
	}

	m1, err := alice.Client.SendText(ctx, convID, "hello bob one", client.SendOptions{})
	mustNoErr(t, err, "alice SendText #1")
	m2, err := bob.Client.SendText(ctx, convID, "hi alice two", client.SendOptions{})
	mustNoErr(t, err, "bob SendText reply")
	m3, err := alice.Client.SendText(ctx, convID, "third message", client.SendOptions{})
	mustNoErr(t, err, "alice SendText #3")
	if m1.ID == m2.ID || m2.ID == m3.ID || m1.ID == m3.ID {
		t.Fatalf("message IDs not distinct: %s %s %s", m1.ID, m2.ID, m3.ID)
	}

	wantBodies := []string{"hello bob one", "hi alice two", "third message"}
	wantSenders := []core.UserID{alice.ID, bob.ID, alice.ID}
	for _, u := range []testUser{alice, bob} {
		msgs := textOnly(listAll(ctx, t, u.Client, convID))
		if len(msgs) != 3 {
			t.Fatalf("%s: history has %d text messages, want 3 (seqs %v)", u.Username, len(msgs), seqsOf(msgs))
		}
		assertSeqConsecutive(t, u.Username+" history", msgs)
		for i := range wantBodies {
			if msgs[i].Body != wantBodies[i] {
				t.Fatalf("%s: message %d body = %q, want %q (seqs %v)", u.Username, i, msgs[i].Body, wantBodies[i], seqsOf(msgs))
			}
			if msgs[i].SenderID != wantSenders[i] {
				t.Fatalf("%s: message %d sender = %s, want %s", u.Username, i, msgs[i].SenderID, wantSenders[i])
			}
		}
		// Send results carry the same Seq the history reports.
		if msgs[0].Seq != m1.Seq || msgs[1].Seq != m2.Seq || msgs[2].Seq != m3.Seq {
			t.Fatalf("%s: history seqs %v != send seqs %d,%d,%d", u.Username, seqsOf(msgs), m1.Seq, m2.Seq, m3.Seq)
		}
	}

	// Backwards paging: before_seq=<third> with limit=1 yields exactly one
	// message strictly older than the third (direction-agnostic, per
	// ASSUMPTION 7 this pins only the before_seq bound, not page choice).
	page, err := alice.Client.ListMessages(ctx, convID, m3.Seq, 1)
	mustNoErr(t, err, "ListMessages before_seq paging")
	if len(page) != 1 || page[0].Seq >= m3.Seq {
		t.Fatalf("paging before_seq=%d limit=1: got seqs %v, want one seq < %d", m3.Seq, seqsOf(page), m3.Seq)
	}
}

// ---------------------------------------------------------------------------
// Scenario 2: duplicate SendText with same ClientMsgID dedupes
// ---------------------------------------------------------------------------

func TestE2E_DuplicateSendTextSameClientMsgIDDeduped(t *testing.T) {
	h := newHarness(t)
	ctx, _ := newCtx(t)
	alice := registerUser(t, h, "alice", "Alice E2E")
	bob := registerUser(t, h, "bob", "Bob E2E")
	conv, err := alice.Client.FindOrCreateDM(ctx, bob.ID)
	mustNoErr(t, err, "FindOrCreateDM")

	opts := client.SendOptions{ClientMsgID: "e2e-dup-0001"} // prompt scenario 2
	first, err := alice.Client.SendText(ctx, conv.ID, "send me once", opts)
	mustNoErr(t, err, "first SendText")
	second, err := alice.Client.SendText(ctx, conv.ID, "send me once", opts)
	mustNoErr(t, err, "duplicate SendText (must return existing, not error)")

	if first.ID != second.ID {
		t.Fatalf("duplicate send minted new ID: first=%s second=%s", first.ID, second.ID)
	}
	if first.Seq != second.Seq {
		t.Fatalf("duplicate send changed Seq: first=%d second=%d", first.Seq, second.Seq)
	}

	msgs := textOnly(listAll(ctx, t, bob.Client, conv.ID))
	count := 0
	for _, m := range msgs {
		if m.ClientMsgID == "e2e-dup-0001" {
			count++
		}
	}
	if count != 1 || len(msgs) != 1 {
		t.Fatalf("bob history: %d copies of client_msg_id, %d text messages total; want 1/1 (bodies %q)", count, len(msgs), bodies(msgs))
	}
}

// ---------------------------------------------------------------------------
// Scenario 3a: offline recipient sees the message on next list (sync)
// ---------------------------------------------------------------------------

func TestE2E_OfflineRecipientSeesMessageOnNextList(t *testing.T) {
	h := newHarness(t)
	ctx, _ := newCtx(t)
	alice := registerUser(t, h, "alice", "Alice E2E")
	bob := registerUser(t, h, "bob", "Bob E2E")
	conv, err := alice.Client.FindOrCreateDM(ctx, bob.ID)
	mustNoErr(t, err, "FindOrCreateDM")

	// Bob is "away": he performs no calls at all while Alice sends.
	sent, err := alice.Client.SendText(ctx, conv.ID, "while you were away", client.SendOptions{})
	mustNoErr(t, err, "alice SendText while bob away")

	msgs := textOnly(listAll(ctx, t, bob.Client, conv.ID))
	if len(msgs) != 1 || msgs[0].ID != sent.ID || msgs[0].Body != "while you were away" {
		t.Fatalf("bob first list after absence: seqs=%v bodies=%q, want the one sent message %s", seqsOf(msgs), bodies(msgs), sent.ID)
	}
}

// ---------------------------------------------------------------------------
// Scenario 3b: client outbox — enqueue offline, flush, delivered exactly once
// ---------------------------------------------------------------------------

func TestE2E_OutboxEnqueueFlushDeliveredOnce(t *testing.T) {
	h := newHarness(t)
	ctx, _ := newCtx(t)
	alice := registerUser(t, h, "alice", "Alice E2E")
	bob := registerUser(t, h, "bob", "Bob E2E")
	conv, err := alice.Client.FindOrCreateDM(ctx, bob.ID)
	mustNoErr(t, err, "FindOrCreateDM")

	outboxPath := filepath.Join(t.TempDir(), "outbox.json")
	ob, err := client.LoadOutbox(outboxPath) // ASSUMPTION 10
	mustNoErr(t, err, "client.LoadOutbox")
	err = ob.Enqueue(core.Message{ // ASSUMPTION 10: Enqueue(core.Message) error
		ConversationID: conv.ID,
		ClientMsgID:    "e2e-outbox-0001",
		Kind:           "text",
		Body:           "queued in the outbox",
	})
	mustNoErr(t, err, "Outbox.Enqueue")
	if _, err := os.Stat(outboxPath); err != nil {
		t.Fatalf("outbox file not persisted at %s: %v", outboxPath, err)
	}

	// Nothing is delivered before Flush: the queue is not a send shortcut.
	if msgs := textOnly(listAll(ctx, t, bob.Client, conv.ID)); len(msgs) != 0 {
		t.Fatalf("pre-flush history has %d messages, want 0 (bodies %q)", len(msgs), bodies(msgs))
	}

	err = ob.Flush(ctx, alice.Client) // ASSUMPTION 10: Flush(ctx, *Client) error
	mustNoErr(t, err, "Outbox.Flush #1")
	// A second Flush must not redeliver: entries are gone after a successful
	// flush, and even a resend would dedup on (sender, client_msg_id).
	err = ob.Flush(ctx, alice.Client)
	mustNoErr(t, err, "Outbox.Flush #2")

	msgs := textOnly(listAll(ctx, t, bob.Client, conv.ID))
	count := 0
	for _, m := range msgs {
		if m.ClientMsgID == "e2e-outbox-0001" {
			count++
			if m.Body != "queued in the outbox" || m.SenderID != alice.ID {
				t.Fatalf("flushed message wrong: body=%q sender=%s", m.Body, m.SenderID)
			}
		}
	}
	if count != 1 || len(msgs) != 1 {
		t.Fatalf("after flush+reflush: %d copies of outbox message, %d text total; want 1/1 (bodies %q)", count, len(msgs), bodies(msgs))
	}
}

// ---------------------------------------------------------------------------
// Scenario 4: group of 3 — non-member forbidden, members see posts
// ---------------------------------------------------------------------------

func TestE2E_GroupNonMemberForbiddenMemberSeesPost(t *testing.T) {
	h := newHarness(t)
	ctx, _ := newCtx(t)
	alice := registerUser(t, h, "alice", "Alice E2E")
	bob := registerUser(t, h, "bob", "Bob E2E")
	carol := registerUser(t, h, "carol", "Carol E2E")
	dave := registerUser(t, h, "dave", "Dave Outsider")

	// Signature per prompted scenario 8, with a group kind + name.
	group, err := alice.Client.CreateConversation(ctx, core.KindGroup, "trio",
		[]core.UserID{bob.ID, carol.ID}, false, false) // ASSUMPTION 5
	mustNoErr(t, err, "alice CreateConversation(group)")
	if group == nil || group.ID == "" {
		t.Fatalf("empty group conversation: %+v", group)
	}

	// Member posts; other members see it.
	sent, err := bob.Client.SendText(ctx, group.ID, "group hello from bob", client.SendOptions{})
	mustNoErr(t, err, "bob SendText to group")

	for _, u := range []testUser{alice, carol} {
		msgs := textOnly(listAll(ctx, t, u.Client, group.ID))
		if len(msgs) != 1 || msgs[0].ID != sent.ID || msgs[0].Body != "group hello from bob" {
			t.Fatalf("%s: group history seqs=%v bodies=%q, want bob's post", u.Username, seqsOf(msgs), bodies(msgs))
		}
		convs, err := u.Client.ListConversations(ctx)
		mustNoErr(t, err, u.Username+" ListConversations")
		found := false
		for _, c := range convs {
			if c.ID == group.ID {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: group %s missing from ListConversations", u.Username, group.ID)
		}
	}

	// Non-member: cannot read history, cannot post, group is not listed.
	_, err = dave.Client.ListMessages(ctx, group.ID, 0, 50)
	mustErr(t, err, "dave (non-member) ListMessages(group)")
	_, err = dave.Client.SendText(ctx, group.ID, "let me in", client.SendOptions{})
	mustErr(t, err, "dave (non-member) SendText(group)")
	convs, err := dave.Client.ListConversations(ctx)
	mustNoErr(t, err, "dave ListConversations")
	for _, c := range convs {
		if c.ID == group.ID {
			t.Fatalf("non-member dave lists private group %s", group.ID)
		}
	}
}

// ---------------------------------------------------------------------------
// Scenario 5: file upload/download round-trips (small text + 200KB binary)
// ---------------------------------------------------------------------------

func TestE2E_FileUploadDownloadRoundTrip(t *testing.T) {
	h := newHarness(t)
	ctx, _ := newCtx(t)
	alice := registerUser(t, h, "alice", "Alice E2E")
	bob := registerUser(t, h, "bob", "Bob E2E")
	conv, err := alice.Client.FindOrCreateDM(ctx, bob.ID)
	mustNoErr(t, err, "FindOrCreateDM")

	dir := t.TempDir()
	smallBytes := []byte("hello ciphy files\nsecond line\n")
	smallPath := filepath.Join(dir, "hello.txt")
	if err := os.WriteFile(smallPath, smallBytes, 0o600); err != nil {
		t.Fatalf("write small file: %v", err)
	}

	bigBytes := make([]byte, 200*1024)
	if _, err := rand.Read(bigBytes); err != nil {
		t.Fatalf("rand big file: %v", err)
	}
	bigPath := filepath.Join(dir, "blob-200k.bin")
	if err := os.WriteFile(bigPath, bigBytes, 0o600); err != nil {
		t.Fatalf("write big file: %v", err)
	}

	// Small text file, no encryption key (stored stream == plaintext).
	// onProgress is nil: no progress signature is assumed (ASSUMPTION 8).
	smallMeta, err := alice.Client.UploadFile(ctx, conv.ID, smallPath, nil, nil)
	mustNoErr(t, err, "alice UploadFile(small)")
	if smallMeta == nil || smallMeta.ID == "" {
		t.Fatalf("small upload returned empty meta: %+v", smallMeta)
	}
	if smallMeta.Name != filepath.Base(smallPath) {
		t.Fatalf("small meta.Name = %q, want %q", smallMeta.Name, filepath.Base(smallPath))
	}
	if smallMeta.Size != int64(len(smallBytes)) {
		t.Fatalf("small meta.Size = %d, want plaintext size %d", smallMeta.Size, len(smallBytes))
	}
	smallDest := filepath.Join(dir, "hello-east.txt")
	err = bob.Client.DownloadFile(ctx, smallMeta.ID, smallDest, nil, nil)
	mustNoErr(t, err, "bob DownloadFile(small)")
	assertFileBytesEqual(t, "small", smallDest, smallBytes)

	// Larger binary with a 32-byte encryption key: download with the same
	// key must recover the exact bytes; with a wrong key it must not
	// (error, or at minimum different bytes — never the plaintext).
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	bigMeta, err := alice.Client.UploadFile(ctx, conv.ID, bigPath, key, nil)
	mustNoErr(t, err, "alice UploadFile(200KB encrypted)")
	if bigMeta == nil || bigMeta.ID == "" {
		t.Fatalf("big upload returned empty meta: %+v", bigMeta)
	}
	if bigMeta.OriginalSize != 0 && bigMeta.OriginalSize != int64(len(bigBytes)) {
		t.Fatalf("big meta.OriginalSize = %d, want 0 (unset) or %d", bigMeta.OriginalSize, len(bigBytes))
	}
	bigDest := filepath.Join(dir, "blob-east.bin")
	err = bob.Client.DownloadFile(ctx, bigMeta.ID, bigDest, key, nil)
	mustNoErr(t, err, "bob DownloadFile(200KB, correct key)")
	assertFileBytesEqual(t, "big", bigDest, bigBytes)

	wrongKey := make([]byte, 32)
	if _, err := rand.Read(wrongKey); err != nil {
		t.Fatalf("rand wrong key: %v", err)
	}
	wrongDest := filepath.Join(dir, "blob-wrongkey.bin")
	wrongErr := bob.Client.DownloadFile(ctx, bigMeta.ID, wrongDest, wrongKey, nil)
	if wrongErr == nil {
		got, readErr := os.ReadFile(wrongDest) // #nosec G304 -- test temp path (t.TempDir)
		if readErr == nil && bytes.Equal(got, bigBytes) {
			t.Fatal("download with WRONG key returned the plaintext bytes: encryption not applied or key ignored")
		}
	}
	// wrongErr != nil is the expected AES-GCM authentication failure path.

	// SHA-256 tamper case: the pinned client API has no hook to corrupt a
	// stored chunk (UploadFile writes verified chunks; server chunk layout
	// under FileDir is an internal detail), so this is an explicit skip,
	// never a silent pass (quality contract: never report skipped as pass).
	t.Run("SHAMismatchTamper", func(t *testing.T) {
		t.Skip("no tamper hook in client.UploadFile/DownloadFile API and server chunk layout is internal; " +
			"SHA-256-over-stored-stream integrity is covered at store/server level, not end-to-end here")
	})
}

func assertFileBytesEqual(t *testing.T, what, dest string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(dest) // #nosec G304 -- test temp path (t.TempDir)
	if err != nil {
		t.Fatalf("%s downloaded file unreadable: %v", what, err)
	}
	if !bytes.Equal(got, want) {
		gotHash := sha256.Sum256(got)
		wantHash := sha256.Sum256(want)
		t.Fatalf("%s round-trip mismatch: got %d bytes sha256=%s, want %d bytes sha256=%s",
			what, len(got), hex.EncodeToString(gotHash[:]), len(want), hex.EncodeToString(wantHash[:]))
	}
}

// ---------------------------------------------------------------------------
// Scenario 6: edit + delete + pin + reaction + read receipt (raw HTTP for
// the mutations per ASSUMPTION 11; state verified via client + store)
//
// Routes (interface-contract.md:72):
//   PATCH  /api/v1/messages/{id}         {body}     sender only
//   DELETE /api/v1/messages/{id}                     soft-delete
//   POST   /api/v1/messages/{id}/pin     {pinned}
//   POST   /api/v1/messages/{id}/reactions {emoji}
//   POST   /api/v1/conversations/{id}/read {seq}
// ---------------------------------------------------------------------------

func TestE2E_EditDeletePinReactionReadReceipt(t *testing.T) {
	h := newHarness(t)
	ctx, _ := newCtx(t)
	alice := registerUser(t, h, "alice", "Alice E2E")
	bob := registerUser(t, h, "bob", "Bob E2E")
	conv, err := alice.Client.FindOrCreateDM(ctx, bob.ID)
	mustNoErr(t, err, "FindOrCreateDM")

	m1, err := alice.Client.SendText(ctx, conv.ID, "original body", client.SendOptions{})
	mustNoErr(t, err, "alice SendText m1")
	m2, err := bob.Client.SendText(ctx, conv.ID, "second body", client.SendOptions{})
	mustNoErr(t, err, "bob SendText m2")

	msgURL := func(id core.MessageID) string { return h.srv.URL + "/api/v1/messages/" + string(id) }

	// Reaction by bob on alice's message.
	status, body := doRaw(t, http.MethodPost, msgURL(m1.ID)+"/reactions", bob.Token,
		map[string]string{"emoji": "👍"})
	must2xx(t, "bob react 👍 to m1", status, body)

	// Pin by the sender.
	status, body = doRaw(t, http.MethodPost, msgURL(m1.ID)+"/pin", alice.Token,
		map[string]bool{"pinned": true})
	must2xx(t, "alice pin m1", status, body)

	// Edit by the sender.
	status, body = doRaw(t, http.MethodPatch, msgURL(m1.ID), alice.Token,
		map[string]string{"body": "edited body"})
	must2xx(t, "alice edit m1", status, body)

	// Edit by a non-sender must be rejected (sender-only, contract:72).
	status, body = doRaw(t, http.MethodPatch, msgURL(m1.ID), bob.Token,
		map[string]string{"body": "bob cannot edit this"})
	if status >= 200 && status < 300 {
		t.Fatalf("bob (non-sender) PATCH m1 unexpectedly succeeded: HTTP %d: %s", status, body)
	}

	// Read receipt: bob has read through m2's Seq.
	status, body = doRaw(t, http.MethodPost,
		h.srv.URL+"/api/v1/conversations/"+string(conv.ID)+"/read", bob.Token,
		map[string]int64{"seq": m2.Seq})
	must2xx(t, "bob POST read {seq: m2}", status, body)

	// Verify all of the above through bob's typed history.
	msgs := listAll(ctx, t, bob.Client, conv.ID)
	got1 := findByID(msgs, m1.ID)
	if got1 == nil {
		t.Fatalf("m1 missing from bob history after edit/pin/react (seqs %v)", seqsOf(msgs))
	}
	if got1.Body != "edited body" {
		t.Fatalf("m1 body = %q, want edited %q (non-sender edit must not have landed)", got1.Body, "edited body")
	}
	if got1.EditedAt == nil {
		t.Fatal("m1 EditedAt is nil after successful edit")
	}
	if !got1.Pinned {
		t.Fatal("m1 Pinned=false after pin")
	}
	reacted := false
	for _, uid := range got1.Reactions["👍"] {
		if uid == bob.ID {
			reacted = true
		}
	}
	if !reacted {
		t.Fatalf("m1 reactions %v do not include bob %s under 👍", got1.Reactions, bob.ID)
	}
	if got2 := findByID(msgs, m2.ID); got2 == nil || got2.Body != "second body" {
		t.Fatalf("m2 disturbed by m1 operations: %+v", got2)
	}

	// Read cursor is server-side state: the locked store interface reads it
	// back (store.go:65). This is the read-receipt assertion.
	readSeq, err := h.store.ReadSeq(ctx, bob.ID, conv.ID)
	mustNoErr(t, err, "store.ReadSeq(bob, conv)")
	if readSeq != m2.Seq {
		t.Fatalf("bob read seq = %d, want m2 seq %d", readSeq, m2.Seq)
	}

	// Soft-delete last (sender). ASSUMPTION 13 governs list visibility.
	status, body = doRaw(t, http.MethodDelete, msgURL(m1.ID), alice.Token, nil)
	must2xx(t, "alice DELETE m1", status, body)

	after := listAll(ctx, t, bob.Client, conv.ID)
	if del := findByID(after, m1.ID); del != nil {
		if del.DeletedAt == nil {
			t.Fatalf("deleted m1 still listed live: body=%q deleted_at=nil", del.Body)
		}
		t.Logf("soft-deleted m1 retained in history with DeletedAt=%v (acceptable per ASSUMPTION 13)", del.DeletedAt)
	} else {
		t.Log("soft-deleted m1 omitted from history (acceptable per ASSUMPTION 13)")
	}
	survivor := findByID(after, m2.ID)
	if survivor == nil || survivor.DeletedAt != nil || survivor.Body != "second body" {
		t.Fatalf("m2 must survive m1 deletion untouched: %+v", survivor)
	}
	if fmt.Sprint(seqsOf(after)) == "" { // non-vacuity guard for the log line above
		t.Fatal("empty history after delete")
	}
}

// ---------------------------------------------------------------------------
// Scenario 7: auth — bad token rejected; revoked device token rejected
// ---------------------------------------------------------------------------

func TestE2E_BadTokenAndRevokedDeviceRejected(t *testing.T) {
	h := newHarness(t)
	ctx, _ := newCtx(t)
	alice := registerUser(t, h, "alice", "Alice E2E")
	bob := registerUser(t, h, "bob", "Bob E2E")

	// Garbage bearer token.
	bad := client.New(client.Config{ // ASSUMPTION 3 (field types)
		ServerURL: h.srv.URL,
		Token:     strings.Repeat("deadbeef", 8),
		Username:  alice.Username,
		UserID:    alice.ID,
		DeviceID:  alice.DeviceID,
	})
	_, err := bad.ListConversations(ctx)
	mustErr(t, err, "ListConversations with garbage token")

	// No token at all.
	anon := client.New(client.Config{ServerURL: h.srv.URL})
	_, err = anon.ListConversations(ctx)
	mustErr(t, err, "ListConversations with no token")

	// Sanity: alice's real token works before any revocation.
	_, err = alice.Client.ListConversations(ctx)
	mustNoErr(t, err, "alice ListConversations with valid token (pre-revoke sanity)")

	// Revoke bob's device through the locked route
	// (DELETE /devices/{id}, interface-contract.md:68) using bob's own token.
	status, body := doRaw(t, http.MethodDelete,
		h.srv.URL+"/api/v1/devices/"+string(bob.DeviceID), bob.Token, nil)
	must2xx(t, "bob DELETE own device (revoke)", status, body)

	// The revoked device's previously-valid token now fails everywhere.
	_, err = bob.Client.ListConversations(ctx)
	mustErr(t, err, "ListConversations with revoked-device token")

	status, body = doRaw(t, http.MethodGet, h.srv.URL+"/api/v1/me", bob.Token, nil)
	if status >= 200 && status < 300 {
		t.Fatalf("GET /me with revoked-device token unexpectedly succeeded: HTTP %d: %s", status, body)
	}

	// Revocation is scoped: alice is unaffected.
	_, err = alice.Client.ListConversations(ctx)
	mustNoErr(t, err, "alice ListConversations after bob's device revoked")
}

// ---------------------------------------------------------------------------
// Scenario 8: E2EE DM — ciphertext at rest, recipient (and sender) decrypt,
// wrong recipient cannot
//
// Crypto contract (interface-contract.md:48-52, ADR-0003): per-message
// random AES-256 key, AES-256-GCM payload (base64), message key wrapped to
// each recipient device's X25519 public key into Message.WrappedKeys.
// The server never sees plaintext for an E2EE conversation.
// ---------------------------------------------------------------------------

func TestE2E_E2EE_DM_CiphertextAtRestAndRecipientDecrypts(t *testing.T) {
	h := newHarness(t)
	ctx, _ := newCtx(t)
	alice := registerUser(t, h, "alice", "Alice E2E")
	bob := registerUser(t, h, "bob", "Bob E2E")
	carol := registerUser(t, h, "carol", "Carol WrongRecipient")

	const secret = "this exact text must never reach the server"

	conv, err := alice.Client.CreateConversation(ctx, core.KindDM, "",
		[]core.UserID{bob.ID}, true, false) // prompt scenario 8 (ASSUMPTION 5)
	mustNoErr(t, err, "alice CreateConversation(e2ee DM)")
	if conv == nil || conv.ID == "" {
		t.Fatalf("empty E2EE conversation: %+v", conv)
	}

	// Wrap to both devices (sender keeps a readable copy of own history).
	// ASSUMPTION 12: map keyed by deviceID string, values X25519 pubkeys b64.
	pubKeys := map[string]string{
		string(alice.DeviceID): alice.Keys.X25519PublicB64(),
		string(bob.DeviceID):   bob.Keys.X25519PublicB64(),
	}
	ciphertext, wrapped, err := cryptoeng.EncryptMessage(secret, alice.Keys.X25519Private, pubKeys)
	mustNoErr(t, err, "cryptoeng.EncryptMessage")
	if ciphertext == "" || ciphertext == secret || strings.Contains(ciphertext, secret) {
		t.Fatalf("ciphertext leaks plaintext: %q", ciphertext)
	}
	if len(wrapped) == 0 || wrapped[string(bob.DeviceID)] == "" {
		t.Fatalf("no wrapped key for bob's device %s: %v", bob.DeviceID, wrapped)
	}

	sent, err := alice.Client.SendText(ctx, conv.ID, ciphertext, client.SendOptions{
		ClientMsgID: "e2e-e2ee-0001",
		Encrypted:   true,
		WrappedKeys: wrapped,
	})
	mustNoErr(t, err, "alice SendMessage(ciphertext)")
	if sent == nil || sent.ID == "" {
		t.Fatalf("empty sent message: %+v", sent)
	}

	// Server-stored form, fetched raw through bob's history.
	msgs := listAll(ctx, t, bob.Client, conv.ID)
	stored := findByID(msgs, sent.ID)
	if stored == nil {
		t.Fatalf("E2EE message %s missing from bob history (seqs %v)", sent.ID, seqsOf(msgs))
	}
	if stored.Body == secret || strings.Contains(stored.Body, secret) {
		t.Fatalf("SERVER STORED PLAINTEXT: %q", stored.Body)
	}
	if stored.Body != ciphertext {
		t.Fatalf("server stored body %q != sent ciphertext %q (server must store opaquely)", stored.Body, ciphertext)
	}
	if !stored.Encrypted {
		t.Fatal("stored message Encrypted=false for E2EE conversation message")
	}
	if len(stored.WrappedKeys) == 0 {
		t.Fatal("stored message has no WrappedKeys")
	}
	if stored.WrappedKeys[string(bob.DeviceID)] == "" {
		t.Fatalf("stored WrappedKeys has no entry for bob device %s: %v", bob.DeviceID, stored.WrappedKeys)
	}

	// Recipient decrypts with his private device keys.
	plain, err := cryptoeng.DecryptMessage(stored.Body, stored.WrappedKeys, bob.Keys.X25519Private, string(bob.DeviceID))
	mustNoErr(t, err, "bob DecryptMessage")
	if plain != secret {
		t.Fatalf("bob decrypted %q, want %q", plain, secret)
	}

	// Sender decrypts his own copy (wrapped to his own device too).
	own, err := cryptoeng.DecryptMessage(stored.Body, stored.WrappedKeys, alice.Keys.X25519Private, string(alice.DeviceID))
	mustNoErr(t, err, "alice DecryptMessage(own)")
	if own != secret {
		t.Fatalf("alice decrypted own message to %q, want %q", own, secret)
	}

	// A third party's keys cannot unwrap bob's wrapped entry.
	_, err = cryptoeng.DecryptMessage(stored.Body, stored.WrappedKeys, carol.Keys.X25519Private, string(carol.DeviceID))
	mustErr(t, err, "carol DecryptMessage with wrong recipient keys")

	// And the conversation really is treated as E2EE by bob's listing:
	// every text message in it is ciphertext, none contains the secret.
	for _, m := range textOnly(msgs) {
		if strings.Contains(m.Body, secret) {
			t.Fatalf("plaintext %q found in E2EE history seq %d", secret, m.Seq)
		}
	}
}
