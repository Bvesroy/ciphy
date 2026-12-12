// Package repro_test contains falsification / edge-case tests for Ciphy,
// written against the binding interface contract
// (docs/architecture/interface-contract.md) BEFORE the server, client and
// in-memory store landed (parallel swarm). These tests are meant to run
// post-integration: `go test -race ./tests/repro/...`
//
// API ASSUMPTIONS — verify at integration, fix only the adapter helpers:
//
//  1. store.NewMemory() returns a store.Store (single return value).
//     server.New(server.Config{Store: st, FileDir: dir}) returns a value
//     with Handler() http.Handler (single return value). Both spellings are
//     given in the swarm task contract; return arity is assumed.
//
//  2. HTTP routes, JSON field names and status codes are NOT assumed: they
//     are locked by interface-contract.md:62-81 and core.HTTPStatus
//     (internal/core/core.go:271-293). Response envelopes are decoded
//     tolerantly (bare object, or wrapped under "message"/"messages"/
//     "conversation"/"invite"/"file") so an envelope choice by the server
//     owner does not break the falsification assertions.
//
//  3. The client package API is assumed as follows (isolated in the
//     "client adapters" section; if the api-integrator chose different
//     signatures, ONLY that section needs patching):
//
//     client.New(baseURL string) *client.Client
//     (*Client).Register(ctx, username, displayName, password, deviceName string) (token string, err error)
//     (*Client).SendText(ctx, convID core.ConversationID, clientMsgID, body string) (*core.Message, error)
//     (*Client).ListMessages(ctx, convID core.ConversationID, beforeSeq int64, limit int) ([]core.Message, error)
//     (*Client).UploadFile(ctx, convID core.ConversationID, name string, data []byte) (*core.FileMeta, error)
//     (*Client).DownloadFile(ctx, fileID core.FileID) ([]byte, error)
//
//     Register is assumed to retain the token on the Client (stateful), so
//     SendText/ListMessages/UploadFile/DownloadFile need no token argument.
//
//  4. cryptoeng.GenerateDeviceKeys is deliberately NOT used: for server
//     falsification the public keys only need to be genuine base64 raw
//     32-byte X25519/Ed25519 keys (core.go:93-94), which the tests generate
//     with the standard library. This keeps the suite independent of the
//     cryptoeng return shape.
//
//  5. File chunk numbering is assumed 0-based (PUT /files/{id}/chunks/0 …),
//     per interface-contract.md:75. Chunk size is read from the init
//     response, never hardcoded.
//
// Known contract deviation flagged by TestEdge_UsernameCaseInsensitivity:
// the task shorthand "@Alice vs alice" suggests stripping a leading '@',
// but the locked core.NormalizeUsername (core.go:256) only trims+lowercases
// and ValidateUsername (validation.go:40-44) rejects '@'. The test asserts
// the locked-core behaviour (non-2xx) and documents the discrepancy.
package repro_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
	"github.com/Bvesroy/ciphy/internal/server"
	"github.com/Bvesroy/ciphy/internal/store"
)

const testPassword = "correct horse battery staple" // >= core.MinPasswordLen runes

// ---------------------------------------------------------------------------
// Test environment: in-memory store + httptest server (task contract API).
// ---------------------------------------------------------------------------

type testEnv struct {
	t    *testing.T
	st   store.Store
	base string // httptest server base URL
	hc   *http.Client
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })

	srv, err := server.New(server.Config{Store: st, FileDir: t.TempDir()})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &testEnv{t: t, st: st, base: ts.URL, hc: ts.Client()}
}

// rawDo is goroutine-safe (no t.Fatal inside); used by concurrent tests.
func (e *testEnv) rawDo(method, path, token string, body []byte, contentType string) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, e.base+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := e.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, b, nil
}

func (e *testEnv) rawDoJSON(method, path, token string, payload any) (int, []byte, error) {
	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
	}
	return e.rawDo(method, path, token, body, "application/json")
}

// do / doJSON are main-goroutine wrappers that fail the test on transport error.
func (e *testEnv) do(method, path, token string, body []byte, contentType string) (int, []byte) {
	e.t.Helper()
	status, b, err := e.rawDo(method, path, token, body, contentType)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	return status, b
}

func (e *testEnv) doJSON(method, path, token string, payload any) (int, []byte) {
	e.t.Helper()
	status, b, err := e.rawDoJSON(method, path, token, payload)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	return status, b
}

// ---------------------------------------------------------------------------
// Tolerant decoders (bare object or wrapped envelope).
// ---------------------------------------------------------------------------

func unwrapQuiet(b []byte, keys ...string) []byte {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err != nil {
		return b
	}
	for _, k := range keys {
		if v, ok := obj[k]; ok {
			return v
		}
	}
	return b
}

func unwrapJSON(t *testing.T, b []byte, keys ...string) []byte {
	t.Helper()
	return unwrapQuiet(b, keys...)
}

type authResp struct {
	Token  string      `json:"token"`
	User   core.User   `json:"user"`
	Device core.Device `json:"device"`
}

func decodeMessage(t *testing.T, b []byte) core.Message {
	t.Helper()
	var m core.Message
	if err := json.Unmarshal(unwrapJSON(t, b, "message"), &m); err != nil {
		t.Fatalf("decode message: %v (body=%s)", err, b)
	}
	return m
}

func decodeMessages(t *testing.T, b []byte) []core.Message {
	t.Helper()
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var msgs []core.Message
		if err := json.Unmarshal(trimmed, &msgs); err != nil {
			t.Fatalf("decode message list: %v (body=%s)", err, b)
		}
		return msgs
	}
	var msgs []core.Message
	if err := json.Unmarshal(unwrapJSON(t, b, "messages"), &msgs); err != nil {
		t.Fatalf("decode message list: %v (body=%s)", err, b)
	}
	return msgs
}

func decodeConversation(t *testing.T, b []byte) core.Conversation {
	t.Helper()
	var c core.Conversation
	if err := json.Unmarshal(unwrapJSON(t, b, "conversation"), &c); err != nil {
		t.Fatalf("decode conversation: %v (body=%s)", err, b)
	}
	return c
}

func decodeInvite(t *testing.T, b []byte) core.Invite {
	t.Helper()
	var inv core.Invite
	if err := json.Unmarshal(unwrapJSON(t, b, "invite"), &inv); err != nil {
		t.Fatalf("decode invite: %v (body=%s)", err, b)
	}
	return inv
}

// decodeFileInit handles both {file, chunk_size, received_chunks} and a bare
// FileMeta (whose own chunk_size field is then authoritative).
func decodeFileInit(t *testing.T, b []byte) (core.FileMeta, int64) {
	t.Helper()
	var env struct {
		File      core.FileMeta `json:"file"`
		ChunkSize int64         `json:"chunk_size"`
	}
	_ = json.Unmarshal(b, &env)
	if env.File.ID != "" {
		cs := env.ChunkSize
		if cs == 0 {
			cs = env.File.ChunkSize
		}
		return env.File, cs
	}
	var fm core.FileMeta
	if err := json.Unmarshal(unwrapJSON(t, b, "file"), &fm); err != nil {
		t.Fatalf("decode file init: %v (body=%s)", err, b)
	}
	return fm, fm.ChunkSize
}

func require2xx(t *testing.T, what string, status int, body []byte) {
	t.Helper()
	if status < 200 || status >= 300 {
		t.Fatalf("%s: status %d, want 2xx (body=%s)", what, status, body)
	}
}

func requireStatus(t *testing.T, what string, got, want int, body []byte) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: status %d, want %d (body=%s)", what, got, want, body)
	}
}

// ---------------------------------------------------------------------------
// Account / conversation helpers (raw HTTP, contract routes).
// ---------------------------------------------------------------------------

// genPubKeys returns base64 raw 32-byte X25519 / Ed25519 public keys
// (core.go:93-94) from the standard library — see assumption 4 above.
func genPubKeys(t *testing.T) (x25519Pub, ed25519Pub string) {
	t.Helper()
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate X25519 key: %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	return base64.StdEncoding.EncodeToString(xk.PublicKey().Bytes()),
		base64.StdEncoding.EncodeToString([]byte(edPub))
}

func (e *testEnv) registerRaw(username string) (int, authResp, []byte) {
	x, ed := genPubKeys(e.t)
	status, b := e.doJSON(http.MethodPost, "/api/v1/auth/register", "", map[string]any{
		"username":           username,
		"display_name":       username,
		"password":           testPassword,
		"device_name":        "test-device",
		"x25519_public_key":  x,
		"ed25519_public_key": ed,
	})
	var a authResp
	_ = json.Unmarshal(b, &a)
	return status, a, b
}

type registered struct {
	token  string
	user   core.User
	device core.Device
}

func (e *testEnv) register(username string) registered {
	e.t.Helper()
	status, a, b := e.registerRaw(username)
	require2xx(e.t, "register "+username, status, b)
	if a.Token == "" {
		e.t.Fatalf("register %s: empty token (body=%s)", username, b)
	}
	if a.User.ID == "" {
		e.t.Fatalf("register %s: empty user id (body=%s)", username, b)
	}
	return registered{token: a.Token, user: a.User, device: a.Device}
}

func (e *testEnv) login(username, deviceName string) (int, authResp, []byte) {
	x, ed := genPubKeys(e.t)
	status, b := e.doJSON(http.MethodPost, "/api/v1/auth/login", "", map[string]any{
		"username":           username,
		"password":           testPassword,
		"device_name":        deviceName,
		"x25519_public_key":  x,
		"ed25519_public_key": ed,
	})
	var a authResp
	_ = json.Unmarshal(b, &a)
	return status, a, b
}

func (e *testEnv) createGroup(ownerToken, name string, memberIDs ...core.UserID) core.Conversation {
	e.t.Helper()
	ids := make([]string, 0, len(memberIDs))
	for _, id := range memberIDs {
		ids = append(ids, string(id))
	}
	status, b := e.doJSON(http.MethodPost, "/api/v1/conversations", ownerToken, map[string]any{
		"kind":            core.KindGroup,
		"name":            name,
		"member_user_ids": ids,
		"e2ee":            false,
		"public":          false,
	})
	require2xx(e.t, "create conversation "+name, status, b)
	conv := decodeConversation(e.t, b)
	if conv.ID == "" {
		e.t.Fatalf("create conversation %s: empty id (body=%s)", name, b)
	}
	return conv
}

func messagesPath(convID core.ConversationID) string {
	return "/api/v1/conversations/" + string(convID) + "/messages"
}

func (e *testEnv) sendMessage(token string, convID core.ConversationID, clientMsgID, body string) (int, core.Message, []byte) {
	e.t.Helper()
	status, b := e.doJSON(http.MethodPost, messagesPath(convID), token, map[string]any{
		"client_msg_id": clientMsgID,
		"body":          body,
		"kind":          "text",
	})
	var m core.Message
	if status >= 200 && status < 300 {
		m = decodeMessage(e.t, b)
	}
	return status, m, b
}

func (e *testEnv) sendScheduled(token string, convID core.ConversationID, clientMsgID, body string, at time.Time) (int, core.Message, []byte) {
	e.t.Helper()
	status, b := e.doJSON(http.MethodPost, messagesPath(convID), token, map[string]any{
		"client_msg_id": clientMsgID,
		"body":          body,
		"kind":          "text",
		"scheduled_for": at,
	})
	var m core.Message
	if status >= 200 && status < 300 {
		m = decodeMessage(e.t, b)
	}
	return status, m, b
}

func (e *testEnv) listMessages(token string, convID core.ConversationID) []core.Message {
	e.t.Helper()
	status, b := e.doJSON(http.MethodGet, messagesPath(convID)+"?limit=200", token, nil)
	require2xx(e.t, "list messages", status, b)
	return decodeMessages(e.t, b)
}

func countByClientMsgID(msgs []core.Message, clientMsgID string) int {
	n := 0
	for _, m := range msgs {
		if m.ClientMsgID == clientMsgID {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------------------
// File helpers (raw chunked transfer, contract routes).
// ---------------------------------------------------------------------------

func (e *testEnv) initFile(token string, convID core.ConversationID, name string, data []byte) (core.FileMeta, int64) {
	e.t.Helper()
	sum := sha256.Sum256(data)
	status, b := e.doJSON(http.MethodPost, "/api/v1/files/init", token, map[string]any{
		"name":             name,
		"size":             len(data),
		"original_size":    len(data),
		"sha256":           hex.EncodeToString(sum[:]),
		"mime":             "application/octet-stream",
		"conversation_id":  string(convID),
		"encrypted":        false,
		"expires_in_hours": 0,
	})
	require2xx(e.t, "init file "+name, status, b)
	fm, cs := decodeFileInit(e.t, b)
	if fm.ID == "" {
		e.t.Fatalf("init file %s: empty file id (body=%s)", name, b)
	}
	if cs <= 0 {
		e.t.Fatalf("init file %s: server returned chunk_size=%d (body=%s)", name, cs, b)
	}
	return fm, cs
}

func (e *testEnv) putChunk(token string, fileID core.FileID, n int, data []byte) int {
	e.t.Helper()
	status, _ := e.do(http.MethodPut,
		fmt.Sprintf("/api/v1/files/%s/chunks/%d", string(fileID), n),
		token, data, "application/octet-stream")
	return status
}

func (e *testEnv) completeFile(token string, fileID core.FileID) (int, []byte) {
	e.t.Helper()
	return e.doJSON(http.MethodPost, "/api/v1/files/"+string(fileID)+"/complete", token, map[string]any{})
}

func (e *testEnv) download(token string, fileID core.FileID) (int, []byte) {
	e.t.Helper()
	return e.do(http.MethodGet, "/api/v1/files/"+string(fileID)+"/download", token, nil, "")
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("randomBytes: %v", err)
	}
	return b
}

func splitChunks(data []byte, chunkSize int64) [][]byte {
	var chunks [][]byte
	for off := int64(0); off < int64(len(data)); off += chunkSize {
		end := off + chunkSize
		if end > int64(len(data)) {
			end = int64(len(data))
		}
		chunks = append(chunks, data[off:end])
	}
	return chunks
}

// makeMultiChunkData builds a payload guaranteed to span >= 3 chunks at the
// server's chunk_size (learned from a probe init), regardless of whether the
// server picked 4 KiB or 1 MiB chunks. Probe files are left incomplete.
func (e *testEnv) makeMultiChunkData(name string, token string, convID core.ConversationID) (data []byte, fm core.FileMeta, chunks [][]byte) {
	e.t.Helper()
	size := 3*(64<<10) + 7
	for attempt := 0; ; attempt++ {
		data = randomBytes(e.t, size)
		var chunkSize int64
		fm, chunkSize = e.initFile(token, convID, name, data)
		chunks = splitChunks(data, chunkSize)
		if len(chunks) >= 3 {
			return data, fm, chunks
		}
		if attempt >= 4 {
			e.t.Fatalf("chunk_size=%d too large: %d bytes still yields %d chunk(s), want >=3",
				chunkSize, size, len(chunks))
		}
		size *= 4
	}
}

// ---------------------------------------------------------------------------
// Client adapters — ASSUMED client signatures live ONLY here (assumption 3).
// If the api-integrator's signatures differ, patch this section only.
// ---------------------------------------------------------------------------

type clientHandle struct {
	cl    *client.Client
	token string
	user  core.User
}

func registerViaClient(t *testing.T, baseURL, username string) *clientHandle {
	t.Helper()
	ctx := context.Background()
	keys, err := cryptoeng.GenerateDeviceKeys()
	if err != nil {
		t.Fatalf("GenerateDeviceKeys: %v", err)
	}
	anon := client.New(client.Config{ServerURL: baseURL})
	ar, err := anon.Register(ctx, username, username, testPassword, "client-device", keys.X25519PublicB64(), keys.Ed25519PublicB64())
	if err != nil {
		t.Fatalf("client.Register(%q): %v", username, err)
	}
	if ar == nil || ar.Token == "" {
		t.Fatalf("client.Register(%q): empty token in %+v", username, ar)
	}
	cl := client.New(client.Config{ServerURL: baseURL, Token: ar.Token, Username: ar.User.Username, UserID: ar.User.ID, DeviceID: ar.Device.ID})
	return &clientHandle{cl: cl, token: ar.Token, user: ar.User}
}

// ---------------------------------------------------------------------------
// (1) Concurrent duplicate sends, same ClientMsgID → exactly one stored.
// ---------------------------------------------------------------------------

type sendResult struct {
	idx    int
	status int
	msg    core.Message
	err    error
}

func TestEdge_ConcurrentDuplicateSendSameClientMsgID(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("dupowner")
	conv := e.createGroup(owner.token, "dup-room")

	const goroutines = 10
	const clientMsgID = "dup-client-1"
	start := make(chan struct{})
	results := make(chan sendResult, goroutines)
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			status, b, err := e.rawDoJSON(http.MethodPost, messagesPath(conv.ID), owner.token, map[string]any{
				"client_msg_id": clientMsgID,
				"body":          "same body from every goroutine",
				"kind":          "text",
			})
			var m core.Message
			if err == nil && status >= 200 && status < 300 {
				_ = json.Unmarshal(unwrapQuiet(b, "message"), &m)
			}
			results <- sendResult{idx: idx, status: status, msg: m, err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	ids := map[core.MessageID]bool{}
	seqs := map[int64]bool{}
	successes := 0
	for r := range results {
		if r.err != nil {
			t.Errorf("goroutine %d: %v", r.idx, r.err)
			continue
		}
		switch {
		case r.status >= 200 && r.status < 300:
			successes++
			if r.msg.ID == "" {
				t.Errorf("goroutine %d: 2xx response with empty message id", r.idx)
			}
			ids[r.msg.ID] = true
			seqs[r.msg.Seq] = true
		case r.status == http.StatusConflict:
			// Tolerated only if the stored-count assertions below hold:
			// exactly-once *insertion* is the contract, not the status.
		default:
			t.Errorf("goroutine %d: unexpected status %d (want 2xx or 409)", r.idx, r.status)
		}
	}
	if successes == 0 {
		t.Fatalf("no goroutine succeeded; successes=%d", successes)
	}
	if len(ids) != 1 {
		t.Errorf("duplicate sends produced %d distinct message IDs, want exactly 1 (ids=%v)", len(ids), ids)
	}
	if len(seqs) != 1 {
		t.Errorf("duplicate sends produced %d distinct seqs, want exactly 1 (seqs=%v)", len(seqs), seqs)
	}

	msgs := e.listMessages(owner.token, conv.ID)
	if n := countByClientMsgID(msgs, clientMsgID); n != 1 {
		t.Errorf("stored messages with client_msg_id=%q: got %d, want exactly 1 (total=%d)", clientMsgID, n, len(msgs))
	}
	if len(msgs) != 1 {
		t.Errorf("conversation holds %d messages after 10 duplicate sends, want exactly 1", len(msgs))
	}
}

// ---------------------------------------------------------------------------
// (2) Concurrent distinct sends → seqs unique, contiguous 1..N, stable order.
// ---------------------------------------------------------------------------

func TestEdge_ConcurrentDistinctSendsContiguousSeq(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("seqowner")
	conv := e.createGroup(owner.token, "seq-room")

	const n = 20
	start := make(chan struct{})
	results := make(chan sendResult, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			status, b, err := e.rawDoJSON(http.MethodPost, messagesPath(conv.ID), owner.token, map[string]any{
				"client_msg_id": fmt.Sprintf("distinct-%02d", idx),
				"body":          fmt.Sprintf("msg-%02d", idx),
				"kind":          "text",
			})
			var m core.Message
			if err == nil && status >= 200 && status < 300 {
				_ = json.Unmarshal(unwrapQuiet(b, "message"), &m)
			}
			results <- sendResult{idx: idx, status: status, msg: m, err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	seenSeq := map[int64]bool{}
	seenID := map[core.MessageID]bool{}
	successes := 0
	for r := range results {
		if r.err != nil {
			t.Errorf("goroutine %d: %v", r.idx, r.err)
			continue
		}
		if r.status < 200 || r.status >= 300 {
			t.Errorf("goroutine %d: status %d, want 2xx for a distinct client_msg_id", r.idx, r.status)
			continue
		}
		successes++
		if seenSeq[r.msg.Seq] {
			t.Errorf("seq %d assigned twice (goroutine %d)", r.msg.Seq, r.idx)
		}
		seenSeq[r.msg.Seq] = true
		if seenID[r.msg.ID] {
			t.Errorf("message id %s assigned twice (goroutine %d)", r.msg.ID, r.idx)
		}
		seenID[r.msg.ID] = true
	}
	if successes != n {
		t.Fatalf("successful distinct sends: got %d, want %d", successes, n)
	}
	for seq := int64(1); seq <= n; seq++ {
		if !seenSeq[seq] {
			t.Errorf("seq %d missing from responses; seqs are not contiguous 1..%d (got %v)", seq, n, seenSeq)
		}
	}

	// Order must be stable and list seqs contiguous. Direction (asc/desc)
	// is the server's paging choice; monotonic + stable is the contract.
	list1 := e.listMessages(owner.token, conv.ID)
	list2 := e.listMessages(owner.token, conv.ID)
	if len(list1) != n {
		t.Fatalf("list returned %d messages, want %d", len(list1), n)
	}
	if len(list1) != len(list2) {
		t.Fatalf("consecutive lists differ in length: %d vs %d", len(list1), len(list2))
	}
	for i := range list1 {
		if list1[i].ID != list2[i].ID || list1[i].Seq != list2[i].Seq {
			t.Fatalf("list order not stable at %d: (%s,%d) vs (%s,%d)",
				i, list1[i].ID, list1[i].Seq, list2[i].ID, list2[i].Seq)
		}
	}
	listSeqSet := map[int64]bool{}
	for _, m := range list1 {
		listSeqSet[m.Seq] = true
	}
	for seq := int64(1); seq <= n; seq++ {
		if !listSeqSet[seq] {
			t.Errorf("listed seqs missing %d; got %v", seq, listSeqSet)
		}
	}
	ascending, descending := true, true
	for i := 1; i < len(list1); i++ {
		if list1[i].Seq <= list1[i-1].Seq {
			ascending = false
		}
		if list1[i].Seq >= list1[i-1].Seq {
			descending = false
		}
	}
	if !ascending && !descending {
		t.Errorf("listed seqs are not monotonic: %v", func() []int64 {
			s := make([]int64, len(list1))
			for i, m := range list1 {
				s[i] = m.Seq
			}
			return s
		}())
	}
}

// ---------------------------------------------------------------------------
// (3) Message at exact validation limits: 10000 runes OK, 10001 rejected.
//     Actual limit: core.MaxMessageBodyRunes (internal/core/validation.go:20).
// ---------------------------------------------------------------------------

func TestEdge_MessageBodyRuneLimitBoundary(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("limitowner")
	conv := e.createGroup(owner.token, "limit-room")

	// Multibyte rune ('é' = 2 bytes): proves the limit counts runes, not bytes.
	atLimit := strings.Repeat("é", core.MaxMessageBodyRunes)
	if got := utf8.RuneCountInString(atLimit); got != core.MaxMessageBodyRunes {
		t.Fatalf("test bug: atLimit has %d runes, want %d", got, core.MaxMessageBodyRunes)
	}
	status, m, b := e.sendMessage(owner.token, conv.ID, "at-limit", atLimit)
	require2xx(t, "send exactly MaxMessageBodyRunes runes", status, b)
	if m.ID == "" {
		t.Fatalf("at-limit send: empty message id (body=%s)", b)
	}

	overLimit := strings.Repeat("é", core.MaxMessageBodyRunes+1)
	if got := utf8.RuneCountInString(overLimit); got != core.MaxMessageBodyRunes+1 {
		t.Fatalf("test bug: overLimit has %d runes, want %d", got, core.MaxMessageBodyRunes+1)
	}
	status, _, b = e.sendMessage(owner.token, conv.ID, "over-limit", overLimit)
	requireStatus(t, "send MaxMessageBodyRunes+1 runes", status, core.HTTPStatus(core.ErrValidation), b)

	msgs := e.listMessages(owner.token, conv.ID)
	if n := countByClientMsgID(msgs, "over-limit"); n != 0 {
		t.Errorf("over-limit message was stored (%d copies); want 0", n)
	}
	if n := countByClientMsgID(msgs, "at-limit"); n != 1 {
		t.Errorf("at-limit message stored %d times, want 1", n)
	}
}

// ---------------------------------------------------------------------------
// (4) Invites: expired join fails, exhausted join fails (410 ErrExpired).
// ---------------------------------------------------------------------------

func TestEdge_ExpiredInviteJoinFails(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("invowner")
	conv := e.createGroup(owner.token, "invite-room")

	// Seed an already-expired invite directly in the shared store: the API
	// cannot express a past expiry (expires_in_hours >= 0), and the server
	// under test reads from this same store instance.
	past := time.Now().Add(-time.Hour)
	code := core.InviteCode("expired-invite-code-1")
	if err := e.st.CreateInvite(context.Background(), &core.Invite{
		Code:           code,
		ConversationID: conv.ID,
		CreatedBy:      owner.user.ID,
		MaxUses:        0, // unlimited — expiry alone must block the join
		Uses:           0,
		ExpiresAt:      &past,
		CreatedAt:      time.Now().Add(-2 * time.Hour),
	}); err != nil {
		t.Fatalf("seed expired invite: %v", err)
	}

	joiner := e.register("latejoiner")
	status, b := e.doJSON(http.MethodPost, "/api/v1/invites/"+string(code)+"/join", joiner.token, map[string]any{})
	requireStatus(t, "join with expired invite", status, core.HTTPStatus(core.ErrExpired), b)

	sendStatus, _, _ := e.sendMessage(joiner.token, conv.ID, "late-1", "can i reach this room?")
	if sendStatus >= 200 && sendStatus < 300 {
		t.Errorf("non-member who joined with an expired invite could send (status %d)", sendStatus)
	}
}

func TestEdge_ExhaustedInviteJoinFails(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("exhaustowner")
	conv := e.createGroup(owner.token, "exhaust-room")

	status, b := e.doJSON(http.MethodPost,
		"/api/v1/conversations/"+string(conv.ID)+"/invites", owner.token,
		map[string]any{"max_uses": 1, "expires_in_hours": 24})
	require2xx(t, "create max_uses=1 invite", status, b)
	inv := decodeInvite(t, b)
	if inv.Code == "" {
		t.Fatalf("created invite has empty code (body=%s)", b)
	}

	first := e.register("firstjoiner")
	status, b = e.doJSON(http.MethodPost, "/api/v1/invites/"+string(inv.Code)+"/join", first.token, map[string]any{})
	require2xx(t, "first join consumes the single use", status, b)

	second := e.register("secondjoiner")
	status, b = e.doJSON(http.MethodPost, "/api/v1/invites/"+string(inv.Code)+"/join", second.token, map[string]any{})
	requireStatus(t, "second join of exhausted invite", status, core.HTTPStatus(core.ErrExpired), b)
}

// ---------------------------------------------------------------------------
// (5) Files: out-of-order chunks, oversize chunk, missing chunk, tampered.
// ---------------------------------------------------------------------------

func TestEdge_FileChunksOutOfOrderComplete(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("fileowner")
	conv := e.createGroup(owner.token, "file-room")

	name := "outoforder.bin"
	data, fm, chunks := e.makeMultiChunkData(name, owner.token, conv.ID)

	// Deliberately non-sequential: last chunk first, then 0, 1, …
	order := []int{len(chunks) - 1}
	for i := 0; i < len(chunks)-1; i++ {
		order = append(order, i)
	}
	for _, n := range order {
		if status := e.putChunk(owner.token, fm.ID, n, chunks[n]); status < 200 || status >= 300 {
			t.Fatalf("PUT chunk %d (order %v): status %d, want 2xx", n, order, status)
		}
	}

	status, b := e.completeFile(owner.token, fm.ID)
	require2xx(t, "complete out-of-order upload", status, b)

	dstatus, got := e.download(owner.token, fm.ID)
	require2xx(t, "download out-of-order upload", dstatus, got)
	if !bytes.Equal(got, data) {
		t.Errorf("downloaded bytes differ from uploaded (%d vs %d bytes); out-of-order assembly corrupted the file", len(got), len(data))
	}
}

func TestEdge_FileChunkTooLargeRejected(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("bigchunkowner")
	conv := e.createGroup(owner.token, "bigchunk-room")

	data := randomBytes(t, 16)
	fm, chunkSize := e.initFile(owner.token, conv.ID, "toobig.bin", data)

	oversize := randomBytes(t, int(chunkSize)+1)
	status := e.putChunk(owner.token, fm.ID, 0, oversize)
	requireStatus(t, "PUT chunk of chunk_size+1 bytes", status, core.HTTPStatus(core.ErrValidation), nil)
}

func TestEdge_FileCompleteMissingChunkFails(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("missingowner")
	conv := e.createGroup(owner.token, "missing-room")

	_, fm, chunks := e.makeMultiChunkData("missing.bin", owner.token, conv.ID)
	// Upload every chunk EXCEPT the last, then try to complete.
	for n := 0; n < len(chunks)-1; n++ {
		if status := e.putChunk(owner.token, fm.ID, n, chunks[n]); status < 200 || status >= 300 {
			t.Fatalf("PUT chunk %d: status %d, want 2xx", n, status)
		}
	}
	status, b := e.completeFile(owner.token, fm.ID)
	if status >= 200 && status < 300 {
		t.Errorf("complete with missing chunk %d succeeded (status %d); want rejection (body=%s)", len(chunks)-1, status, b)
	}
}

func TestEdge_FileTamperedChunkFailsSHA(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("tamperowner")
	conv := e.createGroup(owner.token, "tamper-room")

	data, fm, chunks := e.makeMultiChunkData("tampered.bin", owner.token, conv.ID)
	// Flip one byte in the middle chunk; length and chunking stay valid, so
	// only the SHA-256 verification at complete can catch this.
	tampered := make([][]byte, len(chunks))
	for i, c := range chunks {
		tampered[i] = bytes.Clone(c)
	}
	tampered[1][0] ^= 0xFF
	if bytes.Equal(tampered[1], chunks[1]) {
		t.Fatalf("test bug: tampering did not change chunk 1")
	}
	_ = data
	for n, c := range tampered {
		if status := e.putChunk(owner.token, fm.ID, n, c); status < 200 || status >= 300 {
			t.Fatalf("PUT tampered chunk %d: status %d, want 2xx (rejection belongs at complete)", n, status)
		}
	}
	status, b := e.completeFile(owner.token, fm.ID)
	if status >= 200 && status < 300 {
		t.Errorf("complete with tampered chunk succeeded (status %d); want SHA mismatch rejection (body=%s)", status, b)
	}
}

// ---------------------------------------------------------------------------
// (6) Revoked device token, banned member, blocked DM sender.
// ---------------------------------------------------------------------------

func TestEdge_RevokedDeviceTokenFailsImmediately(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("revokeowner")

	// Sanity: first token works.
	status, b := e.doJSON(http.MethodGet, "/api/v1/me", owner.token, nil)
	require2xx(t, "GET /me with original token", status, b)

	// Second login on a distinct device_name mints a second device+token.
	status, auth2, b := e.login(owner.user.Username, "second-device")
	require2xx(t, "second-device login", status, b)
	if auth2.Token == "" || auth2.Device.ID == "" {
		t.Fatalf("second login: empty token/device (body=%s)", b)
	}
	status, b = e.doJSON(http.MethodGet, "/api/v1/me", auth2.Token, nil)
	require2xx(t, "GET /me with second-device token (pre-revoke)", status, b)

	// Revoke the second device using the first device's token.
	status, b = e.do(http.MethodDelete, "/api/v1/devices/"+string(auth2.Device.ID), owner.token, nil, "")
	require2xx(t, "DELETE second device", status, b)

	status, b = e.doJSON(http.MethodGet, "/api/v1/me", auth2.Token, nil)
	requireStatus(t, "GET /me with revoked device token", status, core.HTTPStatus(core.ErrUnauthorized), b)

	status, b = e.doJSON(http.MethodGet, "/api/v1/me", owner.token, nil)
	require2xx(t, "GET /me with surviving token after revocation", status, b)
}

func TestEdge_BannedMemberSendForbidden(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("banowner")
	member := e.register("bannedbee")
	conv := e.createGroup(owner.token, "ban-room", member.user.ID)

	status, _, b := e.sendMessage(member.token, conv.ID, "pre-ban-1", "before the ban")
	require2xx(t, "member send before ban (sanity)", status, b)

	status, b = e.doJSON(http.MethodPost, "/api/v1/conversations/"+string(conv.ID)+"/ban", owner.token,
		map[string]any{"user_id": string(member.user.ID), "banned": true})
	require2xx(t, "ban member", status, b)

	status, _, b = e.sendMessage(member.token, conv.ID, "post-ban-1", "after the ban")
	requireStatus(t, "banned member send", status, http.StatusForbidden, b)
}

func TestEdge_BlockedDMSendForbidden(t *testing.T) {
	e := newTestEnv(t)
	alice := e.register("dmaller")
	bob := e.register("dmbob")

	// DM exists before the block so the send (not DM creation) is tested.
	status, b := e.doJSON(http.MethodPost, "/api/v1/conversations/dm", alice.token,
		map[string]any{"user_id": string(bob.user.ID)})
	require2xx(t, "create DM alice→bob", status, b)
	conv := decodeConversation(t, b)

	status, _, b = e.sendMessage(alice.token, conv.ID, "dm-pre-block", "hello bob")
	require2xx(t, "alice DM send before block (sanity)", status, b)

	// Bob blocks Alice; Alice's next DM send must be rejected 403
	// (ErrBlocked, server-architecture §5.2).
	status, b = e.doJSON(http.MethodPost, "/api/v1/blocks", bob.token,
		map[string]any{"user_id": string(alice.user.ID)})
	require2xx(t, "bob blocks alice", status, b)

	status, _, b = e.sendMessage(alice.token, conv.ID, "dm-post-block", "are you there?")
	requireStatus(t, "blocked sender DM send", status, http.StatusForbidden, b)
	if n := countByClientMsgID(e.listMessages(bob.token, conv.ID), "dm-post-block"); n != 0 {
		t.Errorf("blocked message was stored (%d copies); want 0", n)
	}
}

// ---------------------------------------------------------------------------
// (7) Scheduled message: stored with future ScheduledFor, hidden from list.
//     Contract expectation (task + server-architecture §5.3): a scheduled
//     message has no client-visible existence before its scheduled_for.
//     If the server instead lists it flagged, THIS TEST FAILS and documents
//     the deviation — adjust the assertion deliberately, not silently.
// ---------------------------------------------------------------------------

func TestEdge_ScheduledMessageHiddenBeforeDue(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("schedowner")
	conv := e.createGroup(owner.token, "sched-room")

	status, _, b := e.sendMessage(owner.token, conv.ID, "immediate-1", "visible now")
	require2xx(t, "immediate send", status, b)

	due := time.Now().Add(time.Hour)
	status, msg, b := e.sendScheduled(owner.token, conv.ID, "sched-1", "future hello", due)
	require2xx(t, "scheduled send", status, b)
	if msg.ScheduledFor == nil {
		t.Errorf("scheduled send response has nil ScheduledFor (body=%s)", b)
	} else if !msg.ScheduledFor.After(time.Now()) {
		t.Errorf("scheduled send response ScheduledFor=%v is not in the future", msg.ScheduledFor)
	}

	msgs := e.listMessages(owner.token, conv.ID)
	if n := countByClientMsgID(msgs, "sched-1"); n != 0 {
		t.Errorf("scheduled message is visible in list before due (%d copies); contract wants exclusion until due", n)
	}
	if n := countByClientMsgID(msgs, "immediate-1"); n != 1 {
		t.Errorf("immediate message visible %d times in list, want 1", n)
	}

	// The store must still retain the message with its future ScheduledFor
	// (DueScheduled picks it up later) — hidden from list ≠ dropped.
	stored, err := e.st.ListMessages(context.Background(), conv.ID, 0, 100)
	if err != nil {
		t.Fatalf("store.ListMessages: %v", err)
	}
	found := false
	for _, m := range stored {
		if m.ClientMsgID == "sched-1" {
			found = true
			if m.ScheduledFor == nil || !m.ScheduledFor.After(time.Now()) {
				t.Errorf("stored scheduled message has ScheduledFor=%v, want future", m.ScheduledFor)
			}
		}
	}
	if !found {
		t.Errorf("scheduled message missing from store entirely; want retained with future ScheduledFor")
	}
}

// ---------------------------------------------------------------------------
// (8) Large-ish upload: 1 MiB random bytes, integrity end-to-end (raw path).
// ---------------------------------------------------------------------------

func TestEdge_LargeUploadIntegrity1MiB(t *testing.T) {
	e := newTestEnv(t)
	owner := e.register("bigfileowner")
	conv := e.createGroup(owner.token, "bigfile-room")

	data := randomBytes(t, 1<<20)
	fm, chunkSize := e.initFile(owner.token, conv.ID, "1mib.bin", data)
	chunks := splitChunks(data, chunkSize)
	for n, c := range chunks {
		if len(c) > int(chunkSize) {
			t.Fatalf("test bug: chunk %d is %d bytes > chunk_size %d", n, len(c), chunkSize)
		}
		if status := e.putChunk(owner.token, fm.ID, n, c); status < 200 || status >= 300 {
			t.Fatalf("PUT chunk %d/%d: status %d, want 2xx", n+1, len(chunks), status)
		}
	}
	status, b := e.completeFile(owner.token, fm.ID)
	require2xx(t, "complete 1 MiB upload", status, b)

	dstatus, got := e.download(owner.token, fm.ID)
	require2xx(t, "download 1 MiB upload", dstatus, got)
	if len(got) != len(data) {
		t.Fatalf("downloaded length %d, want %d", len(got), len(data))
	}
	if !bytes.Equal(got, data) {
		t.Errorf("1 MiB round-trip bytes differ from uploaded bytes")
	}
	wantSum := sha256.Sum256(data)
	gotSum := sha256.Sum256(got)
	if wantSum != gotSum {
		t.Errorf("1 MiB round-trip sha256 mismatch: got %s, want %s",
			hex.EncodeToString(gotSum[:]), hex.EncodeToString(wantSum[:]))
	}
}

// ---------------------------------------------------------------------------
// Client API round-trip (assumption 3): New/Register/SendText/
// ListMessages/UploadFile/DownloadFile against the httptest server.
// ---------------------------------------------------------------------------

func TestEdge_ClientRoundTrip(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()

	alice := registerViaClient(t, e.base, "clientalice")
	bob := registerViaClient(t, e.base, "clientbob")

	conv := e.createGroup(alice.token, "client-room", bob.user.ID)

	msg, err := alice.cl.SendText(ctx, conv.ID, "hello via client", client.SendOptions{ClientMsgID: "client-msg-1"})
	if err != nil {
		t.Fatalf("client.SendText: %v", err)
	}
	if msg == nil || msg.ID == "" || msg.ClientMsgID != "client-msg-1" {
		t.Fatalf("client.SendText returned %+v, want stored message with client_msg_id client-msg-1", msg)
	}
	if msg.Seq < 1 {
		t.Errorf("client.SendText message Seq=%d, want >= 1", msg.Seq)
	}

	msgs, err := bob.cl.ListMessages(ctx, conv.ID, 0, 100)
	if err != nil {
		t.Fatalf("client.ListMessages (bob): %v", err)
	}
	found := false
	for _, m := range msgs {
		if m.ID == msg.ID {
			found = true
		}
	}
	if !found {
		t.Errorf("bob's client.ListMessages does not contain alice's message %s (got %d messages)", msg.ID, len(msgs))
	}

	payload := bytes.Repeat([]byte("client-upload-payload\x00\x01\x02"), 512)
	uploadPath := filepath.Join(t.TempDir(), "client-note.bin")
	if err := os.WriteFile(uploadPath, payload, 0o600); err != nil {
		t.Fatalf("write upload fixture: %v", err)
	}
	fm, err := alice.cl.UploadFile(ctx, conv.ID, uploadPath, nil, nil)
	if err != nil {
		t.Fatalf("client.UploadFile: %v", err)
	}
	if fm == nil || fm.ID == "" {
		t.Fatalf("client.UploadFile returned %+v, want FileMeta with id", fm)
	}
	downloadPath := filepath.Join(t.TempDir(), "client-note.bin")
	if err := bob.cl.DownloadFile(ctx, fm.ID, downloadPath, nil, nil); err != nil {
		t.Fatalf("client.DownloadFile (bob, conversation member): %v", err)
	}
	got, err := os.ReadFile(downloadPath) // #nosec G304 -- test temp path from t.TempDir()
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("client DownloadFile bytes differ: got %d bytes, want %d", len(got), len(payload))
	}
}

// ---------------------------------------------------------------------------
// (9) Username case-insensitivity: register "Alice", log in as variants.
// ---------------------------------------------------------------------------

func TestEdge_UsernameCaseInsensitivity(t *testing.T) {
	e := newTestEnv(t)

	a := e.register("Alice")
	if a.user.Username != "alice" {
		t.Errorf("registered username stored as %q, want normalized %q (core.go:72,256)", a.user.Username, "alice")
	}

	for _, variant := range []string{"ALICE", "alice", "  AlIcE  "} {
		status, auth, b := e.login(variant, "case-device")
		if status < 200 || status >= 300 {
			t.Errorf("login as %q: status %d, want 2xx (same account as \"Alice\") (body=%s)", variant, status, b)
			continue
		}
		if auth.User.ID != a.user.ID {
			t.Errorf("login as %q returned user %s, want %s (the \"Alice\" account)", variant, auth.User.ID, a.user.ID)
		}
	}

	// '@' handling: the task shorthand mentions "@Alice", but locked
	// core.NormalizeUsername trims+lowercases only and ValidateUsername
	// rejects '@' (validation.go:40-44). Assert the locked behaviour:
	// "@alice" must NOT authenticate as the alice account. If product
	// later decides to strip '@', that needs a core change + this update.
	status, auth, _ := e.login("@alice", "case-device")
	if status >= 200 && status < 300 && auth.User.ID == a.user.ID {
		t.Errorf("login as \"@alice\" authenticated as alice; locked NormalizeUsername does not strip '@' — see test comment")
	}

	// Case-variant duplicate registration must also be rejected.
	status, _, b := e.registerRaw("ALICE")
	if status >= 200 && status < 300 {
		t.Errorf("duplicate register as \"ALICE\" succeeded (status %d); usernames are unique after normalization (body=%s)", status, b)
	}
	if status != http.StatusConflict && status != http.StatusBadRequest && status >= 400 {
		// Non-2xx is the security-relevant assertion; log unexpected codes
		// for the integrator without failing on envelope choice alone.
		t.Logf("duplicate register \"ALICE\": status %d (acceptable non-2xx; 409 ErrConflict preferred by core.HTTPStatus)", status)
	}
	if status >= 400 && status != http.StatusConflict && status != http.StatusBadRequest {
		t.Errorf("duplicate register \"ALICE\": status %d, want 409 (ErrConflict) or 400 (ErrValidation) per core.HTTPStatus (body=%s)", status, b)
	}
}
