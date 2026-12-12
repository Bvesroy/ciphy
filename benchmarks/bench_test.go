// Package benchmarks holds cross-package Go benchmarks for Ciphy's hot
// paths. It lives one level above internal/ so a single -bench run covers
// messaging, crypto, and store costs together; the packages' own unit
// tests keep their small package-local benches (e.g. messaging_test.go).
//
// API assumptions (verified against the tree when this file was written;
// if a signature drifts, integration fixes these call sites — see README):
//
//   - messaging.ExtractMentions(body string) []string
//     (internal/messaging/messaging.go)
//   - messaging.MergeHistories(a, b []core.Message) []core.Message
//   - cryptoeng.EncryptMessage(plaintext string, senderPriv []byte,
//     recipients map[string]string) (string, map[string]string, error)
//     (internal/cryptoeng/e2ee.go) — recipients values are base64 X25519
//     public keys; one fresh wrapped message key per recipient device.
//   - cryptoeng.HashPassword(pw string) (string, error) — Argon2id,
//     t=3, m=64MiB, p=4 (internal/cryptoeng/keys.go). Deliberately slow:
//     that cost IS the security parameter, not a regression to tune away.
//   - store.NewMemory() *store.MemoryStore and
//     CreateMessage(ctx, *core.Message) error, which assigns the
//     per-conversation Seq (internal/store/memory_store.go).
package benchmarks

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
	"github.com/Bvesroy/ciphy/internal/messaging"
	"github.com/Bvesroy/ciphy/internal/store"
)

// Package-level sinks keep the compiler from optimizing benchmarked calls
// away when their results are otherwise unused.
var (
	sinkStrings []string
	sinkString  string
	sinkMsgs    []core.Message
	sinkSeq     int64
)

var benchEpoch = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

// benchMsg builds a minimal message with Seq-derived timestamps, mirroring
// the fixture style in internal/messaging tests.
func benchMsg(id string, seq int64, body string) core.Message {
	return core.Message{
		ID:        core.MessageID(id),
		Seq:       seq,
		Body:      body,
		CreatedAt: benchEpoch.Add(time.Duration(seq) * time.Second),
	}
}

// makeHistory builds n messages with consecutive Seq starting at start.
func makeHistory(start, n int) []core.Message {
	msgs := make([]core.Message, 0, n)
	for i := 0; i < n; i++ {
		seq := int64(start + i)
		msgs = append(msgs, benchMsg(fmt.Sprintf("id-%d", seq), seq, "body"))
	}
	return msgs
}

// BenchmarkExtractMentions measures mention extraction over a realistic
// message body: several mentions (one duplicated), a code span that must
// be ignored, and an email-like token that must not become a mention.
func BenchmarkExtractMentions(b *testing.B) {
	body := "hey @alice and @bob, see `@carol` and mail x@y.com — @alice again please, cc @dave_2"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sinkStrings = messaging.ExtractMentions(body)
	}
}

// BenchmarkMergeHistories measures offline-sync history merging at the
// 1k-messages scale: two 1000-message histories overlapping by 500
// (1500 unique messages out), i.e. one hash-indexed union pass plus the
// final display-order sort. Inputs are prebuilt and MergeHistories does
// not mutate them, so the same slices are reused every iteration.
func BenchmarkMergeHistories(b *testing.B) {
	a := makeHistory(0, 1000)   // seqs 0..999
	c := makeHistory(500, 1000) // seqs 500..1499 (500 overlap with a)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sinkMsgs = messaging.MergeHistories(a, c)
	}
}

// benchRecipients generates a sender identity and n recipient devices,
// returning the sender's raw X25519 private key and the recipients map
// EncryptMessage expects (deviceID -> base64 X25519 public key). Key
// generation happens once, outside the timed loop.
func benchRecipients(b *testing.B, n int) (senderPriv []byte, recipients map[string]string) {
	b.Helper()
	sender, err := cryptoeng.GenerateDeviceKeys()
	if err != nil {
		b.Fatalf("generate sender keys: %v", err)
	}
	recipients = make(map[string]string, n)
	for i := 0; i < n; i++ {
		dev, err := cryptoeng.GenerateDeviceKeys()
		if err != nil {
			b.Fatalf("generate recipient %d keys: %v", i, err)
		}
		recipients[fmt.Sprintf("device-%d", i)] = cryptoeng.EncodePub(dev.X25519Public)
	}
	return sender.X25519Private, recipients
}

// benchEncrypt is the shared body of the EncryptMessage benchmarks. Cost
// per call is one payload seal plus, per recipient, one X25519 ECDH, one
// HKDF, and one small AES-256-GCM wrap — so the 10-recipient bench should
// read roughly linearly above the 1-recipient one.
func benchEncrypt(b *testing.B, nRecipients int) {
	senderPriv, recipients := benchRecipients(b, nRecipients)
	const plaintext = "meet at the north gate at dawn — bring the lantern cipher and the spare key"
	// Fail fast on a contract/key mistake before timing anything.
	if _, _, err := cryptoeng.EncryptMessage(plaintext, senderPriv, recipients); err != nil {
		b.Fatalf("EncryptMessage sanity call: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ct, wrapped, err := cryptoeng.EncryptMessage(plaintext, senderPriv, recipients)
		if err != nil {
			b.Fatalf("EncryptMessage: %v", err)
		}
		sinkString = ct
		sinkStrings = sinkStrings[:0]
		for _, w := range wrapped {
			sinkStrings = append(sinkStrings, w)
		}
	}
}

// BenchmarkEncryptMessage1Recipient measures E2EE encryption for a single
// recipient device.
func BenchmarkEncryptMessage1Recipient(b *testing.B) { benchEncrypt(b, 1) }

// BenchmarkEncryptMessage10Recipients measures E2EE encryption for a
// 10-recipient group message.
func BenchmarkEncryptMessage10Recipients(b *testing.B) { benchEncrypt(b, 10) }

// BenchmarkHashPassword measures Argon2id password hashing at production
// parameters (t=3, m=64MiB, p=4, 16-byte random salt per call). EXPECT
// THIS TO BE SLOW — on the order of hundreds of milliseconds per op — by
// design: the work factor is the brute-force defense. The go test
// harness auto-scales b.N down to a handful of iterations; pin it
// explicitly (-benchtime=10x) when comparing machines.
func BenchmarkHashPassword(b *testing.B) {
	const pw = "correct-horse-battery-staple"
	if _, err := cryptoeng.HashPassword(pw); err != nil { // sanity, untimed
		b.Fatalf("HashPassword sanity call: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h, err := cryptoeng.HashPassword(pw)
		if err != nil {
			b.Fatalf("HashPassword: %v", err)
		}
		sinkString = h
	}
}

// BenchmarkSeqAllocation measures per-conversation Seq assignment in the
// in-memory store: each iteration creates a fresh store.NewMemory() and
// inserts a batch of 1000 messages into one conversation via
// CreateMessage, which assigns Seq 1..1000 (plus a server ID per message,
// since templates leave ID empty). ns/op therefore reads as cost per
// 1000-message batch, not per message. A fresh store per iteration also
// keeps retained memory bounded no matter how large b.N grows, at the
// price of including ~20 empty-map allocations per batch (negligible
// next to 1000 inserts).
func BenchmarkSeqAllocation(b *testing.B) {
	const batch = 1000
	templates := make([]core.Message, batch)
	for i := range templates {
		templates[i] = core.Message{
			ConversationID: core.ConversationID("bench-conv"),
			SenderID:       core.UserID("bench-sender"),
			ClientMsgID:    fmt.Sprintf("bench-client-%d", i),
			Kind:           "text",
			Body:           "benchmark body",
		}
	}
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st := store.NewMemory()
		for j := range templates {
			m := templates[j] // copy: CreateMessage writes back ID/Seq/CreatedAt
			if err := st.CreateMessage(ctx, &m); err != nil {
				b.Fatalf("CreateMessage: %v", err)
			}
			sinkSeq = m.Seq
		}
		if sinkSeq != batch {
			b.Fatalf("seq after %d inserts = %d, want %d", batch, sinkSeq, batch)
		}
	}
}
