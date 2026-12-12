package client

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Bvesroy/ciphy/internal/core"
)

func cacheTestMsg(conv core.ConversationID, id string, seq int64, body string) core.Message {
	return core.Message{
		ID:             core.MessageID(id),
		ConversationID: conv,
		SenderID:       core.UserID("alice"),
		Seq:            seq,
		Kind:           "text",
		Body:           body,
		CreatedAt:      time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC).Add(time.Duration(seq) * time.Minute),
	}
}

func cacheTestIDs(msgs []core.Message) []string {
	ids := make([]string, 0, len(msgs))
	for _, m := range msgs {
		ids = append(ids, string(m.ID))
	}
	return ids
}

func TestCacheLoadMissingPutDedupAndPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "cache.json")
	c, err := LoadCache(path)
	if err != nil {
		t.Fatalf("LoadCache(missing): %v", err)
	}
	if c.MaxMessages != DefaultCacheMaxMessages || c.MaxBytes != DefaultCacheMaxBytes {
		t.Fatalf("defaults = %d/%d, want %d/%d", c.MaxMessages, c.MaxBytes, DefaultCacheMaxMessages, DefaultCacheMaxBytes)
	}
	if got := c.List("conv1"); len(got) != 0 {
		t.Fatalf("missing file: List len = %d, want 0", len(got))
	}

	// Out-of-order batch must come back oldest→newest.
	err = c.Put("conv1", []core.Message{
		cacheTestMsg("conv1", "m3", 3, "third"),
		cacheTestMsg("conv1", "m1", 1, "first"),
		cacheTestMsg("conv1", "m2", 2, "second"),
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if got := strings.Join(cacheTestIDs(c.List("conv1")), ","); got != "m1,m2,m3" {
		t.Fatalf("List ids = %q, want m1,m2,m3", got)
	}

	// Re-Put of an existing ID replaces it (edit), never duplicates.
	edited := cacheTestMsg("conv1", "m2", 2, "second (edited)")
	edited.WrappedKeys = map[string]string{"dev1": "wrapped"}
	editedTwice := cacheTestMsg("conv1", "m2", 2, "second (edited twice)")
	editedTwice.WrappedKeys = map[string]string{"dev1": "wrapped2"}
	if err := c.Put("conv1", []core.Message{edited, editedTwice}); err != nil {
		t.Fatalf("Put dedup: %v", err)
	}
	list := c.List("conv1")
	if len(list) != 3 || list[1].Body != "second (edited twice)" {
		t.Fatalf("after dedup Put: len=%d body=%q, want 3 / edited twice", len(list), list[1].Body)
	}

	// Returned copies are isolated: mutating one must not corrupt the cache.
	list[1].WrappedKeys["dev1"] = "tampered"
	list[1].Body = "tampered"
	if got := c.List("conv1")[1]; got.Body != "second (edited twice)" || got.WrappedKeys["dev1"] != "wrapped2" {
		t.Fatalf("List shares state with caller: got %+v", got)
	}

	// File must exist at 0600 and round-trip through LoadCache.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat persisted cache: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("cache file perm = %o, want 600", perm)
	}
	reloaded, err := LoadCache(path)
	if err != nil {
		t.Fatalf("LoadCache(persisted): %v", err)
	}
	list = reloaded.List("conv1")
	if len(list) != 3 || list[0].Body != "first" || list[1].Body != "second (edited twice)" || list[2].Body != "third" {
		t.Fatalf("reloaded list = %+v", list)
	}
}

func TestCacheTrimPerConversationAndBytes(t *testing.T) {
	// Per-conversation count cap keeps the newest.
	c, err := LoadCache(filepath.Join(t.TempDir(), "cache.json"))
	if err != nil {
		t.Fatal(err)
	}
	c.MaxMessages = 3
	var batch []core.Message
	for i := int64(1); i <= 5; i++ {
		batch = append(batch, cacheTestMsg("conv1", string(rune('a'+i-1)), i, strings.Repeat("x", 10)))
	}
	if err := c.Put("conv1", batch); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if got := strings.Join(cacheTestIDs(c.List("conv1")), ","); got != "c,d,e" {
		t.Fatalf("count trim kept %q, want c,d,e", got)
	}

	// Total-bytes cap (sum of JSON-encoded message sizes) keeps the
	// globally newest messages, across conversations.
	c2, err := LoadCache(filepath.Join(t.TempDir(), "cache.json"))
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("y", 200)
	size := cacheMessageSize(cacheTestMsg("convA", "a1", 1, body))
	c2.MaxBytes = 2*size + 5 // room for exactly two of the equal-sized messages
	old := cacheTestMsg("convA", "a1", 1, body)
	old2 := cacheTestMsg("convA", "a2", 2, body)
	fresh := cacheTestMsg("convB", "b1", 3, body)
	fresh2 := cacheTestMsg("convB", "b2", 4, body)
	if err := c2.Put("convA", []core.Message{old, old2}); err != nil {
		t.Fatal(err)
	}
	if err := c2.Put("convB", []core.Message{fresh, fresh2}); err != nil {
		t.Fatal(err)
	}
	if got := c2.List("convA"); len(got) != 0 {
		t.Fatalf("byte trim: convA kept %d msgs, want 0 (older than convB)", len(got))
	}
	if got := strings.Join(cacheTestIDs(c2.List("convB")), ","); got != "b1,b2" {
		t.Fatalf("byte trim: convB kept %q, want b1,b2", got)
	}
}

func TestCacheSearchUnicodeCaseInsensitive(t *testing.T) {
	c, err := LoadCache(filepath.Join(t.TempDir(), "cache.json"))
	if err != nil {
		t.Fatal(err)
	}
	msgs := []core.Message{
		cacheTestMsg("conv1", "m1", 1, "Hello World"),
		cacheTestMsg("conv1", "m2", 2, "Привет мир"),
		cacheTestMsg("conv1", "m3", 3, "Äpfel und Übung"),
		cacheTestMsg("conv1", "m4", 4, "日本語のテキストです"),
		cacheTestMsg("conv1", "m5", 5, "naïve café"),
		cacheTestMsg("conv1", "m6", 6, "οδος"),
	}
	if err := c.Put("conv1", msgs); err != nil {
		t.Fatalf("Put: %v", err)
	}
	cases := []struct {
		query string
		want  string // single expected message ID, "" for none
	}{
		{"WORLD", "m1"},
		{"hello", "m1"},
		{"привет", "m2"}, // Cyrillic, case-insensitive
		{"МИР", "m2"},    // Cyrillic uppercase query
		{"ÄPFEL", "m3"},  // Latin-1 uppercase
		{"äpfel", "m3"},  // Latin-1 lowercase
		{"テキスト", "m4"},   // Japanese substring
		{"CAFÉ", "m5"},   // accented, uppercase
		{"ΟΔΟΣ", "m6"},   // Greek: Σ folds with final ς under EqualFold
		{"missing", ""},
		{"", ""},
		{"   ", ""},
	}
	for _, tc := range cases {
		got := c.Search("conv1", tc.query)
		if tc.want == "" {
			if len(got) != 0 {
				t.Errorf("Search(%q): got %v, want none", tc.query, cacheTestIDs(got))
			}
			continue
		}
		if len(got) != 1 || string(got[0].ID) != tc.want {
			t.Errorf("Search(%q): got %v, want [%s]", tc.query, cacheTestIDs(got), tc.want)
		}
	}
	if got := c.Search("unknown-conv", "hello"); len(got) != 0 {
		t.Errorf("Search(unknown conv): got %v, want none", cacheTestIDs(got))
	}
}

func TestCacheExportContextBound(t *testing.T) {
	c, err := LoadCache(filepath.Join(t.TempDir(), "cache.json"))
	if err != nil {
		t.Fatal(err)
	}
	var batch []core.Message
	for i := int64(1); i <= 5; i++ {
		m := cacheTestMsg("conv1", string(rune('0'+i)), i, "m")
		m.Body = string(rune('0' + i)) // "1".."5" as body text
		m.SenderID = "a"
		m.CreatedAt = time.Time{}
		batch = append(batch, m)
	}
	// Bodies are single digits; keep IDs distinct from bodies for order checks.
	for i := range batch {
		batch[i].ID = core.MessageID("id" + batch[i].Body)
	}
	if err := c.Put("conv1", batch); err != nil {
		t.Fatalf("Put: %v", err)
	}

	full := c.ExportContext("conv1", 10000)
	if !strings.Contains(full, "a: 1") || !strings.Contains(full, "a: 5") {
		t.Fatalf("full export missing lines: %q", full)
	}
	if strings.Index(full, "a: 1") > strings.Index(full, "a: 5") {
		t.Fatalf("export not oldest→newest: %q", full)
	}

	// Bounded: add messages 6..12 (lines "a: 6".."a: 12"). Full export is
	// 62 runes. A 50-rune budget fits the 33-rune marker
	// ("[truncated 9 earlier message(s)]\n") plus the three newest lines
	// ("a: 10", "a: 11", "a: 12" = 17 runes with separators) = 50 runes.
	var more []core.Message
	for i := int64(6); i <= 12; i++ {
		m := cacheTestMsg("conv1", strconv.FormatInt(i, 10), i, "m"+strconv.FormatInt(i, 10))
		m.Body = strconv.FormatInt(i, 10)
		m.SenderID = "a"
		m.CreatedAt = time.Time{}
		more = append(more, m)
	}
	if err := c.Put("conv1", more); err != nil {
		t.Fatalf("Put more: %v", err)
	}
	bounded := c.ExportContext("conv1", 50)
	if n := utf8.RuneCountInString(bounded); n > 50 {
		t.Fatalf("bounded export runes = %d > 50: %q", n, bounded)
	}
	if !strings.Contains(bounded, "[truncated 9 earlier message(s)]") {
		t.Fatalf("bounded export missing truncation marker: %q", bounded)
	}
	for _, keep := range []string{"a: 10", "a: 11", "a: 12"} {
		if !strings.Contains(bounded, keep) {
			t.Fatalf("bounded export missing newest line %q: %q", keep, bounded)
		}
	}
	if strings.Contains(bounded, "a: 9\n") || strings.Contains(bounded, "a: 8") {
		t.Fatalf("bounded export kept a dropped line: %q", bounded)
	}
	// Dropped lines 1..9 must be absent as whole lines (boundary-safe:
	// "a: 1" is a substring of the kept "a: 10"/"a: 11"/"a: 12").
	for _, drop := range []string{"\na: 1\n", "\na: 2\n", "\na: 3\n", "\na: 9\n"} {
		if strings.Contains(bounded, drop) {
			t.Fatalf("bounded export should drop %q: %q", drop, bounded)
		}
	}
	if strings.Index(bounded, "a: 10") > strings.Index(bounded, "a: 11") ||
		strings.Index(bounded, "a: 11") > strings.Index(bounded, "a: 12") {
		t.Fatalf("bounded export not oldest→newest among kept: %q", bounded)
	}

	// Tiny and non-positive budgets are still hard bounds.
	if got := c.ExportContext("conv1", 10); utf8.RuneCountInString(got) > 10 {
		t.Fatalf("tiny export exceeds 10 runes: %q", got)
	}
	if got := c.ExportContext("conv1", 0); got != "" {
		t.Fatalf("zero-budget export = %q, want empty", got)
	}
	if got := c.ExportContext("unknown-conv", 100); got != "" {
		t.Fatalf("unknown-conv export = %q, want empty", got)
	}

	// A single oversized message is cut to the budget (rune-safe tail).
	c2, err := LoadCache(filepath.Join(t.TempDir(), "cache.json"))
	if err != nil {
		t.Fatal(err)
	}
	big := cacheTestMsg("conv1", "big1", 1, strings.Repeat("x", 200))
	big.SenderID = "a"
	big.CreatedAt = time.Time{}
	if err := c2.Put("conv1", []core.Message{big}); err != nil {
		t.Fatal(err)
	}
	got := c2.ExportContext("conv1", 50)
	if n := utf8.RuneCountInString(got); n > 50 {
		t.Fatalf("oversized single export runes = %d > 50", n)
	}
	if !strings.Contains(got, "xxx") {
		t.Fatalf("oversized single export lost body: %q", got)
	}
}

func TestCacheLoadCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.json")
	if err := os.WriteFile(path, []byte("not json{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCache(path); err == nil {
		t.Fatalf("LoadCache(corrupt): want error, got nil")
	}
}
