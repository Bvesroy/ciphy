package messaging

import (
	"fmt"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

var testEpoch = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

// msg builds a minimal message; ids double as CreatedAt offsets via seq so
// ordering expectations stay readable.
func msg(id string, seq int64, body string) core.Message {
	return core.Message{
		ID:        core.MessageID(id),
		Seq:       seq,
		Body:      body,
		CreatedAt: testEpoch.Add(time.Duration(seq) * time.Minute),
	}
}

func ids(msgs []core.Message) []string {
	out := make([]string, len(msgs))
	for i, m := range msgs {
		out[i] = string(m.ID)
	}
	return out
}

func assertIDs(t *testing.T, got []core.Message, want []string) {
	t.Helper()
	if !slices.Equal(ids(got), want) {
		t.Errorf("ids = %v, want %v", ids(got), want)
	}
}

func TestExtractMentions(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{"empty", "", nil},
		{"no mention", "hello world", nil},
		{"at sign alone", "@", nil},
		{"at dot invalid start", "@.alice", nil},
		{"simple", "@alice hi @bob", []string{"alice", "bob"}},
		{"start of string", "@alice said hi", []string{"alice"}},
		{"dedup case-insensitive", "@Alice @ALICE @alice @Bob", []string{"alice", "bob"}},
		{"email ignored", "mail bob@example.com or write @carol", []string{"carol"}},
		{"email-like prefixes", "a@b @c@d x+tag@y.com", []string{"c"}},
		{"inline code ignored", "run `@dave` then ping @erin", []string{"erin"}},
		{"double backtick code", "`` `@frank` `` hi @grace", []string{"grace"}},
		{"fenced code ignored", "```\n@heidi\n```\n@ivan", []string{"ivan"}},
		{"unterminated code swallows rest", "hi `@judy @mallory", nil},
		{"unicode usernames", "@josé @用户二 @Zoë", []string{"josé", "用户二", "zoë"}},
		{"trailing punctuation", "@alice. @bob, (@carol) @dave!", []string{"alice", "bob", "carol", "dave"}},
		{"interior punctuation", "@a_b-1.x", []string{"a_b-1.x"}},
		{"digits and underscore start", "@user_2 @2fa", []string{"user_2", "2fa"}},
		{"escaped at sign", `\@alice @bob`, []string{"bob"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractMentions(tc.body)
			if !slices.Equal(got, tc.want) {
				t.Errorf("ExtractMentions(%q) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
}

func TestDedupKey(t *testing.T) {
	if a, b := DedupKey("u1", "m1"), DedupKey("u1", "m1"); a != b {
		t.Errorf("same inputs must give same key: %q vs %q", a, b)
	}
	pairs := []struct {
		s1 core.UserID
		m1 string
		s2 core.UserID
		m2 string
	}{
		{"u1", "m1", "u2", "m1"}, // different sender
		{"u1", "m1", "u1", "m2"}, // different client msg id
		{"ab", "c", "a", "bc"},   // concatenation-ambiguity guard
		{"u|1", "m", "u", "1|m"}, // separator-ambiguity guard
		{"", "m", "u", ""},
	}
	for _, p := range pairs {
		if DedupKey(p.s1, p.m1) == DedupKey(p.s2, p.m2) {
			t.Errorf("DedupKey(%q,%q) collides with DedupKey(%q,%q)", p.s1, p.m1, p.s2, p.m2)
		}
	}
}

func TestSortMessagesForDisplay(t *testing.T) {
	early := testEpoch
	late := testEpoch.Add(time.Hour)
	in := []core.Message{
		{ID: "c", Seq: 2, CreatedAt: early},
		{ID: "b", Seq: 1, CreatedAt: late},
		{ID: "a", Seq: 1, CreatedAt: early},
		{ID: "d", Seq: 1, CreatedAt: early}, // Seq+CreatedAt tie with a: ID decides
	}
	want := []string{"a", "d", "b", "c"}
	assertIDs(t, SortMessagesForDisplay(in), want)
	// Input must be untouched (copy-sorted).
	assertIDs(t, in, []string{"c", "b", "a", "d"})

	if got := SortMessagesForDisplay(nil); len(got) != 0 {
		t.Errorf("nil input: got %v, want empty", got)
	}
	if got := SortMessagesForDisplay([]core.Message{}); len(got) != 0 {
		t.Errorf("empty input: got %v, want empty", got)
	}
}

func TestMergeHistories(t *testing.T) {
	a := []core.Message{msg("1", 1, "one"), msg("2", 2, "two"), msg("3", 3, "three")}
	b := []core.Message{msg("2", 2, "two"), msg("3", 3, "three"), msg("4", 4, "four")}
	got := MergeHistories(a, b)
	assertIDs(t, got, []string{"1", "2", "3", "4"})

	// Unsorted inputs come back in display order; duplicates within one
	// slice collapse too.
	got = MergeHistories([]core.Message{msg("2", 2, "two"), msg("2", 2, "two")},
		[]core.Message{msg("1", 1, "one")})
	assertIDs(t, got, []string{"1", "2"})

	// Empty sides.
	assertIDs(t, MergeHistories(nil, b), []string{"2", "3", "4"})
	assertIDs(t, MergeHistories(a, nil), []string{"1", "2", "3"})
	if got := MergeHistories(nil, nil); len(got) != 0 {
		t.Errorf("both empty: got %v, want empty", got)
	}

	// Inputs not modified.
	assertIDs(t, a, []string{"1", "2", "3"})
	assertIDs(t, b, []string{"2", "3", "4"})
}

func TestMergeHistoriesConflictResolution(t *testing.T) {
	edited1 := testEpoch.Add(2 * time.Hour)
	edited2 := testEpoch.Add(3 * time.Hour)
	deletedAt := testEpoch.Add(4 * time.Hour)

	stale := msg("1", 1, "old body")
	fresh := stale
	fresh.Body = "edited body"
	fresh.EditedAt = &edited2
	midEdited := stale
	midEdited.Body = "mid body"
	midEdited.EditedAt = &edited1

	// Later EditedAt wins regardless of which side it is on.
	if got := MergeHistories([]core.Message{stale}, []core.Message{fresh}); len(got) != 1 || got[0].Body != "edited body" {
		t.Errorf("b-edited merge = %+v, want edited body", got)
	}
	if got := MergeHistories([]core.Message{fresh}, []core.Message{midEdited}); got[0].Body != "edited body" {
		t.Errorf("a-edited merge body = %q, want %q", got[0].Body, "edited body")
	}

	// With no edit timestamps, a deletion wins over a live copy.
	live := msg("1", 1, "still here")
	tombstone := live
	tombstone.DeletedAt = &deletedAt
	if got := MergeHistories([]core.Message{tombstone}, []core.Message{live}); got[0].DeletedAt == nil {
		t.Errorf("deletion must win tie, got %+v", got[0])
	}

	// Empty IDs carry no identity: never deduped away.
	got := MergeHistories([]core.Message{{Body: "x"}}, []core.Message{{Body: "y"}})
	if len(got) != 2 {
		t.Errorf("empty-ID messages must both survive, got %d", len(got))
	}
}

func TestNextSeqHint(t *testing.T) {
	cases := []struct {
		name string
		msgs []core.Message
		want int64
	}{
		{"nil", nil, 1},
		{"empty", []core.Message{}, 1},
		{"all zero seq", []core.Message{{Seq: 0}, {Seq: 0}}, 1},
		{"single", []core.Message{{Seq: 7}}, 8},
		{"max plus one", []core.Message{{Seq: 3}, {Seq: 1}, {Seq: 2}}, 4},
		{"negative ignored", []core.Message{{Seq: -5}}, 1},
		{"saturates at MaxInt64", []core.Message{{Seq: math.MaxInt64}}, math.MaxInt64},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NextSeqHint(tc.msgs); got != tc.want {
				t.Errorf("NextSeqHint = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestFilterVisible(t *testing.T) {
	deletedAt := testEpoch.Add(time.Hour)
	deleted := msg("3", 3, "secret body")
	deleted.DeletedAt = &deletedAt
	deleted.Pinned = true
	in := []core.Message{
		msg("1", 1, "from alice"),
		{ID: "2", Seq: 2, SenderID: "blocked-user", Body: "spam", CreatedAt: testEpoch},
		deleted,
	}
	got := FilterVisible(in, map[core.UserID]bool{"blocked-user": true})
	assertIDs(t, got, []string{"1", "3"})
	if got[1].Body != "" {
		t.Errorf("tombstone body = %q, want blanked", got[1].Body)
	}
	if got[1].DeletedAt == nil || !got[1].Pinned {
		t.Errorf("tombstone must preserve other fields, got %+v", got[1])
	}
	// Original slice untouched.
	if in[2].Body != "secret body" {
		t.Errorf("input mutated: body = %q", in[2].Body)
	}

	// Nil/empty block maps block nobody; empty input stays empty.
	if got := FilterVisible(in, nil); len(got) != 3 {
		t.Errorf("nil blocked map: got %d messages, want 3", len(got))
	}
	if got := FilterVisible(in, map[core.UserID]bool{}); len(got) != 3 {
		t.Errorf("empty blocked map: got %d messages, want 3", len(got))
	}
	if got := FilterVisible(nil, nil); len(got) != 0 {
		t.Errorf("nil input: got %v, want empty", got)
	}
}

func TestSearchScore(t *testing.T) {
	cases := []struct {
		name string
		body string
		q    string
		want int
	}{
		{"empty query", "hello cat", "", 0},
		{"whitespace query", "hello cat", "  ", 0},
		{"empty body", "", "cat", 0},
		{"no match", "hello dog", "cat", 0},
		{"whole word", "the cat sat", "cat", scoreWholeWord},
		{"whole word case-insensitive", "The CAT sat", "cat", scoreWholeWord},
		{"whole word punctuation bounds", "(cat)!", "cat", scoreWholeWord},
		{"whole phrase", "say hello world now", "hello world", scoreWholeWord},
		{"whole word unicode", "héllo wörld", "WÖRLD", scoreWholeWord},
		{"substring inside word", "my catapult", "cat", scoreSubstring},
		{"substring scattered", "concatenate", "cat", scoreSubstring},
		{"prefix glued to word", "catapult", "cat", scorePrefix},
		{"prefix with leading spaces", "  catalog", "cat", scorePrefix},
		{"whole word later beats prefix", "catalog the cat", "cat", scoreWholeWord},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SearchScore(tc.body, tc.q); got != tc.want {
				t.Errorf("SearchScore(%q,%q) = %d, want %d", tc.body, tc.q, got, tc.want)
			}
		})
	}
	// Tier ordering as documented: whole-word > substring > prefix > none.
	if SearchScore("a cat", "cat") <= SearchScore("a catapult", "cat") ||
		SearchScore("a catapult", "cat") <= SearchScore("catapult", "cat") ||
		SearchScore("catapult", "cat") <= SearchScore("dog", "cat") {
		t.Error("tier ordering whole > substring > prefix > none violated")
	}
}

func TestRankSearchResults(t *testing.T) {
	in := []core.Message{
		msg("prefix", 1, "catapult fails"),
		msg("none", 2, "dogs only"),
		msg("whole-b", 4, "the cat sat"),
		msg("substring", 3, "my catalog"),
		msg("whole-a", 5, "a cat here"),
	}
	got := RankSearchResults(in, "cat")
	// Whole-word (seq 4 before seq 5 on the tie) > substring > prefix;
	// non-matching messages are excluded.
	assertIDs(t, got, []string{"whole-b", "whole-a", "substring", "prefix"})
	// Input untouched.
	assertIDs(t, in, []string{"prefix", "none", "whole-b", "substring", "whole-a"})

	if got := RankSearchResults(in, ""); len(got) != 0 {
		t.Errorf("empty query: got %v, want empty", got)
	}
	if got := RankSearchResults(nil, "cat"); len(got) != 0 {
		t.Errorf("nil input: got %v, want empty", got)
	}
	if got := RankSearchResults(in, "zebra"); len(got) != 0 {
		t.Errorf("no matches: got %v, want empty", got)
	}
}

func TestDueScheduled(t *testing.T) {
	now := testEpoch
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	deletedAt := now.Add(-time.Minute)
	scheduled := func(id string, at time.Time) core.Message {
		m := msg(id, 0, "body "+id)
		m.ScheduledFor = &at
		return m
	}
	deletedDue := scheduled("deleted-due", past)
	deletedDue.DeletedAt = &deletedAt
	in := []core.Message{
		scheduled("future", future),
		msg("unscheduled", 0, "send now"),
		scheduled("past", past),
		scheduled("exact", now),
		deletedDue,
	}
	got := DueScheduled(in, now)
	assertIDs(t, got, []string{"past", "exact"}) // input order preserved

	if got := DueScheduled(nil, now); len(got) != 0 {
		t.Errorf("nil input: got %v, want empty", got)
	}
}

func BenchmarkExtractMentions(b *testing.B) {
	body := "hey @alice and @bob, see `@carol` and mail x@y.com — @alice again please"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ExtractMentions(body)
	}
}

func BenchmarkSortMessagesForDisplay(b *testing.B) {
	msgs := make([]core.Message, 0, 1000)
	for i := 999; i >= 0; i-- {
		msgs = append(msgs, msg(fmt.Sprint(i), int64(i), "body"))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SortMessagesForDisplay(msgs)
	}
}

func BenchmarkMergeHistories(b *testing.B) {
	a := make([]core.Message, 0, 1000)
	c := make([]core.Message, 0, 1000)
	for i := 0; i < 1000; i++ {
		a = append(a, msg(fmt.Sprint(i), int64(i), "body"))
		c = append(c, msg(fmt.Sprint(i+500), int64(i+500), "body"))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = MergeHistories(a, c)
	}
}
