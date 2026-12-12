package analytics

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

var fixedNow = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

func msg(conv core.ConversationID, sender core.UserID, at time.Time) core.Message {
	return core.Message{ConversationID: conv, SenderID: sender, CreatedAt: at}
}

// Fixture for the main SnapshotFrom test. now = 2026-12-12T12:00:00Z,
// cutoff (now-24h) = 2026-12-11T12:00:00Z.
func mainFixture() (msgs []core.Message, users []core.User, files []core.FileMeta, presence map[core.UserID]core.Presence) {
	now := fixedNow
	cutoff := now.Add(-24 * time.Hour)
	disabledAt := now.Add(-time.Hour)
	futureDisabledAt := now.Add(time.Hour)

	users = []core.User{
		{ID: "alice"}, {ID: "bob"}, {ID: "carol"}, {ID: "dave"},
		{ID: "erin", DisabledAt: &disabledAt},        // disabled before now: ineligible
		{ID: "frank", DisabledAt: &futureDisabledAt}, // disable is in the future: still eligible
		{ID: "grace"}, {ID: "heidi"}, {ID: "ivan"},
	}
	msgs = []core.Message{
		msg("conv-a", "alice", now),                          // last24: yes (exactly now)
		msg("conv-a", "bob", cutoff),                         // last24: yes (exactly 24h ago)
		msg("conv-b", "alice", cutoff.Add(-time.Nanosecond)), // last24: no (1ns too old)
		msg("conv-b", "carol", now.Add(-time.Hour)),          // last24: yes
		msg("conv-c", "dave", now.Add(time.Hour)),            // last24: no (future)
		msg("conv-a", "", now.Add(-2*time.Hour)),             // last24: yes, no active sender
		msg("", "frank", now.Add(-30*time.Minute)),           // last24: yes, top-conv skipped
		msg("conv-b", "erin", now.Add(-3*time.Hour)),         // last24: yes, erin ineligible
	}
	files = []core.FileMeta{
		{ID: "f1", Size: 100},
		{ID: "f2", Size: 250, OriginalSize: 9999}, // stored bytes win over original
		{ID: "f3", Size: -5},                      // corrupt negative: counts as 0
		{ID: "f4", Size: 0},
	}
	presence = map[core.UserID]core.Presence{
		"alice": {UserID: "alice", Status: "online", LastSeen: now.Add(-25 * time.Hour)},    // stale
		"grace": {UserID: "grace", Status: "offline", LastSeen: now.Add(-23 * time.Hour)},   // seen in window
		"heidi": {UserID: "heidi", Status: "online", LastSeen: cutoff},                      // exactly 24h ago
		"ivan":  {UserID: "ivan", Status: "online", LastSeen: cutoff.Add(-time.Nanosecond)}, // too old
		"erin":  {UserID: "erin", Status: "online", LastSeen: now.Add(-10 * time.Minute)},   // disabled: excluded
	}
	return msgs, users, files, presence
}

func TestSnapshotFromCountsAndBoundaries(t *testing.T) {
	msgs, users, files, presence := mainFixture()
	got := SnapshotFrom(fixedNow, msgs, users, files, presence)

	if got.MessagesTotal != 8 {
		t.Errorf("MessagesTotal = %d, want 8", got.MessagesTotal)
	}
	// In [now-24h, now]: msgs 1,2,4,6,7,8.
	if got.MessagesLast24h != 6 {
		t.Errorf("MessagesLast24h = %d, want 6", got.MessagesLast24h)
	}
	// Senders in window (eligible): alice, bob, carol, frank.
	// Presence in window (eligible): grace, heidi. Union = 6.
	if got.ActiveUsers24h != 6 {
		t.Errorf("ActiveUsers24h = %d, want 6", got.ActiveUsers24h)
	}
	if got.FilesTotal != 4 {
		t.Errorf("FilesTotal = %d, want 4", got.FilesTotal)
	}
	if got.StorageBytesApprox != 350 {
		t.Errorf("StorageBytesApprox = %d, want 350", got.StorageBytesApprox)
	}
	if !got.GeneratedAt.Equal(fixedNow) {
		t.Errorf("GeneratedAt = %v, want %v", got.GeneratedAt, fixedNow)
	}
	// conv-a: 3, conv-b: 3 (tie broken by ID ascending), conv-c: 1.
	wantTop := []ConvCount{
		{ConversationID: "conv-a", Count: 3},
		{ConversationID: "conv-b", Count: 3},
		{ConversationID: "conv-c", Count: 1},
	}
	if !reflect.DeepEqual(got.TopConversations, wantTop) {
		t.Errorf("TopConversations = %+v, want %+v", got.TopConversations, wantTop)
	}
}

func TestSnapshotFromTopConversationsTieBreakAndCap(t *testing.T) {
	at := fixedNow.Add(-time.Hour)
	counts := map[core.ConversationID]int{
		"mid": 5, "alpha": 2, "zeta": 2, "beta": 1, "delta": 1, "gamma": 1,
	}
	var msgs []core.Message
	for conv, n := range counts {
		for i := 0; i < n; i++ {
			msgs = append(msgs, msg(conv, "alice", at))
		}
	}
	got := SnapshotFrom(fixedNow, msgs, nil, nil, nil)
	want := []ConvCount{
		{ConversationID: "mid", Count: 5},
		{ConversationID: "alpha", Count: 2},
		{ConversationID: "zeta", Count: 2},
		{ConversationID: "beta", Count: 1},
		{ConversationID: "delta", Count: 1},
		// gamma (1, last by ID tie-break) is cut by TopConversationLimit.
	}
	if !reflect.DeepEqual(got.TopConversations, want) {
		t.Errorf("TopConversations = %+v, want %+v", got.TopConversations, want)
	}
}

func TestSnapshotFromEmptyAndNoRoster(t *testing.T) {
	got := SnapshotFrom(fixedNow, nil, nil, nil, nil)
	want := Snapshot{
		MessagesTotal: 0, MessagesLast24h: 0, ActiveUsers24h: 0,
		FilesTotal: 0, StorageBytesApprox: 0,
		TopConversations: []ConvCount{}, GeneratedAt: fixedNow,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("empty SnapshotFrom = %+v, want %+v", got, want)
	}

	// With no user roster supplied, senders/presence IDs count as-is.
	msgs := []core.Message{msg("c1", "zoe", fixedNow), msg("c1", "zoe", fixedNow)}
	presence := map[core.UserID]core.Presence{
		"yann": {UserID: "yann", LastSeen: fixedNow.Add(-time.Hour)},
	}
	got = SnapshotFrom(fixedNow, msgs, nil, nil, presence)
	if got.ActiveUsers24h != 2 {
		t.Errorf("ActiveUsers24h (no roster) = %d, want 2 (zoe+yann)", got.ActiveUsers24h)
	}
}

func TestSnapshotFromPresenceKeyIsAuthoritative(t *testing.T) {
	// Presence value claims a different user; the map key wins, so "heidi"
	// (in the roster) is active and "mallory" (not in roster) is not counted.
	users := []core.User{{ID: "heidi"}}
	presence := map[core.UserID]core.Presence{
		"heidi": {UserID: "mallory", LastSeen: fixedNow.Add(-time.Hour)},
	}
	got := SnapshotFrom(fixedNow, nil, users, nil, presence)
	if got.ActiveUsers24h != 1 {
		t.Errorf("ActiveUsers24h = %d, want 1 (map key heidi)", got.ActiveUsers24h)
	}
}

func TestSnapshotFromDeterministicAndNonMutating(t *testing.T) {
	msgs, users, files, presence := mainFixture()
	// Give messages IDs so input order is observable.
	before := make([]core.MessageID, len(msgs))
	for i := range msgs {
		msgs[i].ID = core.MessageID(string(rune('a' + i)))
		before[i] = msgs[i].ID
	}

	first := SnapshotFrom(fixedNow, msgs, users, files, presence)
	second := SnapshotFrom(fixedNow, msgs, users, files, presence)
	if !reflect.DeepEqual(first, second) {
		t.Errorf("repeated SnapshotFrom differs:\n%+v\n%+v", first, second)
	}
	for i, m := range msgs {
		if m.ID != before[i] {
			t.Fatalf("input mutated at index %d: ID = %q, want %q", i, m.ID, before[i])
		}
	}
}

func TestSnapshotPrivacyNoBodiesLeak(t *testing.T) {
	msgs := []core.Message{{
		ConversationID: "conv-secret", SenderID: "alice",
		Body: "super-secret-body-text", CreatedAt: fixedNow,
	}}
	got := SnapshotFrom(fixedNow, msgs, nil, nil, nil)
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "super-secret-body-text") {
		t.Errorf("snapshot JSON leaks message body: %s", raw)
	}
}

func TestDailyCountsZeroFillAndBoundaries(t *testing.T) {
	now := fixedNow // 2026-12-12T12:00:00Z; days=3 starts 2026-12-10T00:00:00Z
	msgs := []core.Message{
		{CreatedAt: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)},                     // exactly window start: counts
		{CreatedAt: time.Date(2026, 12, 9, 23, 59, 59, 0, time.UTC)},                   // before window: excluded
		{CreatedAt: time.Date(2026, 12, 12, 1, 30, 0, 0, time.FixedZone("X", 2*3600))}, // = Dec 11 23:30 UTC
		{CreatedAt: time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)},                     // today: counts
		{CreatedAt: now},                      // exactly now: counts
		{CreatedAt: now.Add(time.Nanosecond)}, // future: excluded
		{CreatedAt: time.Time{}},              // zero: excluded
	}
	want := map[string]int{
		"2026-12-10": 1,
		"2026-12-11": 1,
		"2026-12-12": 2,
	}
	if got := DailyCounts(msgs, 3, now); !reflect.DeepEqual(got, want) {
		t.Errorf("DailyCounts(days=3) = %v, want %v", got, want)
	}

	want1 := map[string]int{"2026-12-12": 2}
	if got := DailyCounts(msgs, 1, now); !reflect.DeepEqual(got, want1) {
		t.Errorf("DailyCounts(days=1) = %v, want %v", got, want1)
	}
}

func TestDailyCountsZeroFillEmptyAndNonPositive(t *testing.T) {
	// No messages: every day in the window is present with 0.
	want := map[string]int{"2026-12-10": 0, "2026-12-11": 0, "2026-12-12": 0}
	if got := DailyCounts(nil, 3, fixedNow); !reflect.DeepEqual(got, want) {
		t.Errorf("DailyCounts(nil,3) = %v, want %v", got, want)
	}
	for _, days := range []int{0, -3} {
		got := DailyCounts(nil, days, fixedNow)
		if got == nil || len(got) != 0 {
			t.Errorf("DailyCounts(days=%d) = %v, want empty non-nil map", days, got)
		}
	}
}

func TestHelpsAdminAudit(t *testing.T) {
	events := []core.AuditEvent{
		{Action: "login", ActorID: "alice"},
		{Action: "login", ActorID: "bob"},
		{Action: "user.disable"},
		{Action: "Login"}, // case-sensitive: distinct from "login"
		{Action: ""},      // skipped
	}
	want := map[string]int{"login": 2, "user.disable": 1, "Login": 1}
	if got := HelpsAdminAudit(events); !reflect.DeepEqual(got, want) {
		t.Errorf("HelpsAdminAudit = %v, want %v", got, want)
	}
	if got := HelpsAdminAudit(nil); got == nil || len(got) != 0 {
		t.Errorf("HelpsAdminAudit(nil) = %v, want empty non-nil map", got)
	}
}
