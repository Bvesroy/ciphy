package store

// Conformance suite for the Store interface. Every test runs against BOTH
// factories below (in-memory and a real SQLite file in t.TempDir()), so a
// Store implementation cannot pass by honoring only half the contract.
//
// The SQLite factory expects database-expert's constructor:
//
//	func NewSQLiteStore(path string) (*SQLiteStore, error)
//
// in sqlite_store.go, which must open the DB, call migrate(ctx, db), and
// create no tables itself (all DDL lives in migrations.go). If that
// constructor has a different name/signature, this is the single place to
// adjust — the tests themselves are implementation-agnostic.

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
	_ "modernc.org/sqlite"
)

// --- factories --------------------------------------------------------------

type storeFactory struct {
	name string
	open func(t *testing.T) Store
}

func factories() []storeFactory {
	return []storeFactory{
		{
			name: "memory",
			open: func(_ *testing.T) Store { return NewMemory() },
		},
		{
			name: "sqlite",
			open: func(t *testing.T) Store {
				t.Helper()
				s, err := NewSQLiteStore(filepath.Join(t.TempDir(), "ciphy-test.db"))
				if err != nil {
					t.Fatalf("NewSQLiteStore: %v", err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return s
			},
		},
	}
}

// eachStore runs fn once per factory as a named subtest with a fresh store.
func eachStore(t *testing.T, fn func(t *testing.T, s Store)) {
	t.Helper()
	for _, f := range factories() {
		t.Run(f.name, func(t *testing.T) {
			fn(t, f.open(t))
		})
	}
}

// --- helpers ----------------------------------------------------------------

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func mustErrIs(t *testing.T, err error, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("expected error wrapping %v, got %v", target, err)
	}
}

func seedUser(t *testing.T, s Store, username, display string) *core.User {
	t.Helper()
	u := &core.User{
		ID:          core.UserID(core.NewID()),
		Username:    username,
		DisplayName: display,
		Role:        "user",
	}
	must(t, s.CreateUser(context.Background(), u))
	return u
}

func seedDM(t *testing.T, s Store, a, b *core.User) *core.Conversation {
	t.Helper()
	c := &core.Conversation{
		ID:      core.ConversationID(core.NewID()),
		Kind:    core.KindDM,
		OwnerID: a.ID,
		Members: []core.Member{
			{UserID: a.ID, Role: core.RoleOwner},
			{UserID: b.ID, Role: core.RoleMember},
		},
	}
	must(t, s.CreateConversation(context.Background(), c))
	return c
}

func seedGroup(t *testing.T, s Store, owner *core.User, members ...*core.User) *core.Conversation {
	t.Helper()
	c := &core.Conversation{
		ID:      core.ConversationID(core.NewID()),
		Kind:    core.KindGroup,
		Name:    "group",
		OwnerID: owner.ID,
		Public:  true,
		Members: []core.Member{{UserID: owner.ID, Role: core.RoleOwner}},
	}
	for _, m := range members {
		c.Members = append(c.Members, core.Member{UserID: m.ID, Role: core.RoleMember})
	}
	must(t, s.CreateConversation(context.Background(), c))
	return c
}

func seedMessage(t *testing.T, s Store, convID core.ConversationID, sender core.UserID, clientID, body string) *core.Message {
	t.Helper()
	m := &core.Message{
		ConversationID: convID,
		SenderID:       sender,
		ClientMsgID:    clientID,
		Kind:           "text",
		Body:           body,
	}
	must(t, s.CreateMessage(context.Background(), m))
	if m.ID == "" {
		t.Fatal("CreateMessage did not assign an ID")
	}
	return m
}

func seqsOf(msgs []core.Message) []int64 {
	out := make([]int64, len(msgs))
	for i, m := range msgs {
		out[i] = m.Seq
	}
	return out
}

func containsConv(list []core.Conversation, id core.ConversationID) bool {
	for _, c := range list {
		if c.ID == id {
			return true
		}
	}
	return false
}

func containsMsg(list []core.Message, id core.MessageID) bool {
	for _, m := range list {
		if m.ID == id {
			return true
		}
	}
	return false
}

// --- migrations (direct, not factory-driven) --------------------------------

func TestMigrateIdempotentVersioned(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "migrate.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	// Applying twice must be a no-op the second time (idempotent).
	must(t, migrate(ctx, db))
	must(t, migrate(ctx, db))

	var version int
	must(t, db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&version))
	if version != latestVersion() {
		t.Fatalf("schema_version = %d, want %d (latestVersion)", version, latestVersion())
	}

	// Every table the Store contract needs must exist after v1.
	wantTables := []string{
		"users", "devices", "tokens", "conversations", "conversation_members",
		"messages", "message_reactions", "read_positions", "saved_entries",
		"files", "invites", "blocks", "reports", "audit_events", "presence",
		"webhooks",
	}
	for _, table := range wantTables {
		var name string
		err := db.QueryRowContext(ctx,
			`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		if err != nil {
			t.Fatalf("expected table %q after migrate: %v", table, err)
		}
	}

	// A database from the future must be refused, not silently downgraded.
	must(t, migrate(ctx, db)) // still fine at v1
	_, err = db.ExecContext(ctx,
		`INSERT INTO schema_version (version, name, applied_at) VALUES (999, 'future', 'now')`)
	must(t, err)
	if err := migrate(ctx, db); err == nil {
		t.Fatal("migrate against a newer schema version must fail")
	}
}

// --- conformance tests ---------------------------------------------------------

func TestStoreUsersDevicesTokens(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		alice := seedUser(t, s, "alice", "Alice A")
		bob := seedUser(t, s, "bob", "Bob B")
		seedUser(t, s, "albert", "Albert C")

		// Duplicate username (case-insensitive) conflicts.
		dup := &core.User{ID: core.UserID(core.NewID()), Username: "ALICE"}
		mustErrIs(t, s.CreateUser(ctx, dup), core.ErrConflict)

		// Lookups: by ID, by normalized username, missing.
		got, err := s.GetUserByID(ctx, alice.ID)
		must(t, err)
		if got.Username != "alice" || got.DisplayName != "Alice A" {
			t.Fatalf("GetUserByID = %+v", got)
		}
		got, err = s.GetUserByUsername(ctx, "  Alice ")
		must(t, err)
		if got.ID != alice.ID {
			t.Fatalf("GetUserByUsername ID = %q, want %q", got.ID, alice.ID)
		}
		_, err = s.GetUserByID(ctx, core.UserID("nope"))
		mustErrIs(t, err, core.ErrNotFound)

		// Search: substring over username/display name, username order.
		found, err := s.SearchUsers(ctx, "al", 10)
		must(t, err)
		if len(found) != 2 || found[0].Username != "albert" || found[1].Username != "alice" {
			t.Fatalf("SearchUsers(al) = %v, want [albert alice]", found)
		}
		found, err = s.SearchUsers(ctx, "bob", 10)
		must(t, err)
		if len(found) != 1 || found[0].ID != bob.ID {
			t.Fatalf("SearchUsers(bob) = %v", found)
		}

		// Role + disable toggles.
		must(t, s.SetUserRole(ctx, alice.ID, "admin"))
		got, _ = s.GetUserByID(ctx, alice.ID)
		if got.Role != "admin" {
			t.Fatalf("role = %q, want admin", got.Role)
		}
		must(t, s.SetUserDisabled(ctx, alice.ID, true))
		got, _ = s.GetUserByID(ctx, alice.ID)
		if got.DisabledAt == nil {
			t.Fatal("DisabledAt nil after disable")
		}
		must(t, s.SetUserDisabled(ctx, alice.ID, false))
		got, _ = s.GetUserByID(ctx, alice.ID)
		if got.DisabledAt != nil {
			t.Fatal("DisabledAt non-nil after enable")
		}
		mustErrIs(t, s.SetUserRole(ctx, core.UserID("nope"), "admin"), core.ErrNotFound)

		// Devices: list, revoke hides from list but row remains gettable.
		dev1 := &core.Device{ID: core.DeviceID(core.NewID()), UserID: alice.ID, Name: "phone"}
		dev2 := &core.Device{ID: core.DeviceID(core.NewID()), UserID: alice.ID, Name: "laptop"}
		must(t, s.CreateDevice(ctx, dev1))
		must(t, s.CreateDevice(ctx, dev2))
		devices, err := s.ListDevicesByUser(ctx, alice.ID)
		must(t, err)
		if len(devices) != 2 {
			t.Fatalf("ListDevicesByUser = %d devices, want 2", len(devices))
		}
		must(t, s.RevokeDevice(ctx, dev1.ID))
		devices, _ = s.ListDevicesByUser(ctx, alice.ID)
		if len(devices) != 1 || devices[0].ID != dev2.ID {
			t.Fatalf("after revoke, devices = %v, want [dev2]", devices)
		}
		gotDev, err := s.GetDevice(ctx, dev1.ID)
		must(t, err)
		if gotDev.RevokedAt == nil {
			t.Fatal("revoked device has nil RevokedAt")
		}
		_, err = s.GetDevice(ctx, core.DeviceID("nope"))
		mustErrIs(t, err, core.ErrNotFound)

		// Tokens: round-trip, expiry, targeted + bulk revocation.
		expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
		must(t, s.CreateToken(ctx, alice.ID, dev2.ID, "tok-alice", expiry))
		uid, did, exp, err := s.GetToken(ctx, "tok-alice")
		must(t, err)
		if uid != alice.ID || did != dev2.ID || !exp.Equal(expiry) {
			t.Fatalf("GetToken = (%q,%q,%v), want (%q,%q,%v)", uid, did, exp, alice.ID, dev2.ID, expiry)
		}
		must(t, s.CreateToken(ctx, alice.ID, dev2.ID, "tok-expired",
			time.Now().Add(-time.Minute).UTC()))
		_, _, _, err = s.GetToken(ctx, "tok-expired")
		mustErrIs(t, err, core.ErrExpired)
		must(t, s.CreateToken(ctx, bob.ID, dev2.ID, "tok-bob", expiry))
		must(t, s.RevokeDeviceTokens(ctx, dev2.ID))
		_, _, _, err = s.GetToken(ctx, "tok-bob")
		mustErrIs(t, err, core.ErrNotFound)
		must(t, s.CreateToken(ctx, alice.ID, dev2.ID, "tok-alice2", expiry))
		must(t, s.RevokeUserTokens(ctx, alice.ID))
		_, _, _, err = s.GetToken(ctx, "tok-alice2")
		mustErrIs(t, err, core.ErrNotFound)
	})
}

func TestStoreConversationsMembers(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		a := seedUser(t, s, "ann", "Ann")
		b := seedUser(t, s, "ben", "Ben")
		c := seedUser(t, s, "cat", "Cat")
		d := seedUser(t, s, "dan", "Dan")

		dm := seedDM(t, s, a, b)
		group := seedGroup(t, s, a, b, c)

		got, err := s.GetConversation(ctx, group.ID)
		must(t, err)
		if len(got.Members) != 3 {
			t.Fatalf("group members = %d, want 3", len(got.Members))
		}
		_, err = s.GetConversation(ctx, core.ConversationID("nope"))
		mustErrIs(t, err, core.ErrNotFound)

		byUser, err := s.ListConversationsByUser(ctx, c.ID)
		must(t, err)
		if len(byUser) != 1 || byUser[0].ID != group.ID {
			t.Fatalf("ListConversationsByUser(cat) = %v, want [group]", byUser)
		}
		byUser, _ = s.ListConversationsByUser(ctx, a.ID)
		if !containsConv(byUser, dm.ID) || !containsConv(byUser, group.ID) {
			t.Fatalf("ListConversationsByUser(ann) missing convs: %v", byUser)
		}

		public, err := s.ListPublicConversations(ctx, 10)
		must(t, err)
		if len(public) != 1 || public[0].ID != group.ID {
			t.Fatalf("ListPublicConversations = %v, want [group]", public)
		}

		// FindDM is order-insensitive and exact-pair only.
		found, err := s.FindDM(ctx, b.ID, a.ID)
		must(t, err)
		if found.ID != dm.ID {
			t.Fatalf("FindDM(ben,ann) = %q, want %q", found.ID, dm.ID)
		}
		_, err = s.FindDM(ctx, a.ID, c.ID)
		mustErrIs(t, err, core.ErrNotFound)

		// Member management.
		must(t, s.AddMember(ctx, group.ID, core.Member{UserID: d.ID, Role: core.RoleMember}))
		must(t, s.SetMemberRole(ctx, group.ID, d.ID, core.RoleAdmin))
		must(t, s.SetMemberBanned(ctx, group.ID, d.ID, true))
		got, _ = s.GetConversation(ctx, group.ID)
		m := got.MemberByID(d.ID)
		if m == nil || m.Role != core.RoleAdmin || !m.Banned {
			t.Fatalf("dan member = %+v, want admin+banned", m)
		}
		if got.IsMember(d.ID) {
			t.Fatal("banned member must not report IsMember")
		}
		must(t, s.SetMemberBanned(ctx, group.ID, d.ID, false))
		must(t, s.RemoveMember(ctx, group.ID, d.ID))
		got, _ = s.GetConversation(ctx, group.ID)
		if got.MemberByID(d.ID) != nil {
			t.Fatal("dan still a member after RemoveMember")
		}
		mustErrIs(t, s.AddMember(ctx, core.ConversationID("nope"),
			core.Member{UserID: d.ID}), core.ErrNotFound)
		mustErrIs(t, s.SetMemberRole(ctx, group.ID, d.ID, core.RoleAdmin), core.ErrNotFound)

		// UpdateConversation with nil Members must preserve membership.
		must(t, s.UpdateConversation(ctx, &core.Conversation{
			ID: group.ID, Kind: core.KindGroup, Name: "renamed",
			OwnerID: a.ID, Public: false,
		}))
		got, _ = s.GetConversation(ctx, group.ID)
		if got.Name != "renamed" || len(got.Members) != 3 || got.Public {
			t.Fatalf("after update: name=%q public=%v members=%d", got.Name, got.Public, len(got.Members))
		}
		public, _ = s.ListPublicConversations(ctx, 10)
		if containsConv(public, group.ID) {
			t.Fatal("group still public after UpdateConversation(Public=false)")
		}
	})
}

func TestStoreMessagesDedupSeqReactionsRead(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		a := seedUser(t, s, "amy", "Amy")
		b := seedUser(t, s, "bob", "Bob")
		group := seedGroup(t, s, a, b)
		dm := seedDM(t, s, a, b)

		m1 := seedMessage(t, s, group.ID, a.ID, "c1", "hello")
		if m1.Seq != 1 {
			t.Fatalf("first message Seq = %d, want 1", m1.Seq)
		}

		// Retry with the same client_msg_id: same ID/Seq, original body,
		// and NO Seq consumed (next real message must be Seq 2, not 3).
		retry := &core.Message{
			ConversationID: group.ID, SenderID: a.ID, ClientMsgID: "c1",
			Kind: "text", Body: "hello (retry with different body)",
		}
		must(t, s.CreateMessage(ctx, retry))
		if retry.ID != m1.ID || retry.Seq != m1.Seq {
			t.Fatalf("dedup retry = (id %q, seq %d), want (%q, %d)", retry.ID, retry.Seq, m1.ID, m1.Seq)
		}
		if retry.Body != "hello" {
			t.Fatalf("dedup retry body = %q, want original %q", retry.Body, "hello")
		}

		// Same client_msg_id from a DIFFERENT sender is a different message.
		m2 := seedMessage(t, s, group.ID, b.ID, "c1", "hi from bob")
		if m2.Seq != 2 || m2.ID == m1.ID {
			t.Fatalf("bob's c1 = (seq %d), want seq 2 distinct id", m2.Seq)
		}
		m3 := seedMessage(t, s, group.ID, a.ID, "c2", "third")
		if m3.Seq != 3 {
			t.Fatalf("third message Seq = %d, want 3 (retry must not consume Seq)", m3.Seq)
		}

		// Seq counters are per-conversation.
		dmMsg := seedMessage(t, s, dm.ID, a.ID, "c1", "dm hello")
		if dmMsg.Seq != 1 {
			t.Fatalf("DM first Seq = %d, want 1", dmMsg.Seq)
		}

		// History paging: newest first, beforeSeq exclusive.
		page, err := s.ListMessages(ctx, group.ID, 0, 10)
		must(t, err)
		if got := seqsOf(page); len(got) != 3 || got[0] != 3 || got[1] != 2 || got[2] != 1 {
			t.Fatalf("ListMessages seqs = %v, want [3 2 1]", got)
		}
		page, _ = s.ListMessages(ctx, group.ID, 3, 10)
		if got := seqsOf(page); len(got) != 2 || got[0] != 2 || got[1] != 1 {
			t.Fatalf("ListMessages(before=3) seqs = %v, want [2 1]", got)
		}
		page, _ = s.ListMessages(ctx, group.ID, 0, 1)
		if got := seqsOf(page); len(got) != 1 || got[0] != 3 {
			t.Fatalf("ListMessages(limit=1) seqs = %v, want [3]", got)
		}

		// Edit preserves Seq/identity.
		editedAt := time.Now().UTC()
		m1.Body = "hello (edited)"
		m1.EditedAt = &editedAt
		must(t, s.UpdateMessage(ctx, m1))
		gotMsg, err := s.GetMessage(ctx, m1.ID)
		must(t, err)
		if gotMsg.Body != "hello (edited)" || gotMsg.Seq != 1 || gotMsg.EditedAt == nil {
			t.Fatalf("edited message = %+v", gotMsg)
		}
		_, err = s.GetMessage(ctx, core.MessageID("nope"))
		mustErrIs(t, err, core.ErrNotFound)

		// Reactions: idempotent add, per-emoji user sets, clean removal.
		must(t, s.AddReaction(ctx, m1.ID, b.ID, "👍"))
		must(t, s.AddReaction(ctx, m1.ID, b.ID, "👍")) // duplicate: still one entry
		must(t, s.AddReaction(ctx, m1.ID, a.ID, "👍"))
		must(t, s.AddReaction(ctx, m1.ID, b.ID, "❤️"))
		gotMsg, _ = s.GetMessage(ctx, m1.ID)
		if len(gotMsg.Reactions["👍"]) != 2 || len(gotMsg.Reactions["❤️"]) != 1 {
			t.Fatalf("reactions = %v, want 👍×2 ❤️×1", gotMsg.Reactions)
		}
		must(t, s.RemoveReaction(ctx, m1.ID, b.ID, "👍"))
		must(t, s.RemoveReaction(ctx, m1.ID, b.ID, "👍")) // idempotent
		gotMsg, _ = s.GetMessage(ctx, m1.ID)
		if len(gotMsg.Reactions["👍"]) != 1 || gotMsg.Reactions["👍"][0] != a.ID {
			t.Fatalf("after remove, 👍 = %v, want [amy]", gotMsg.Reactions["👍"])
		}
		mustErrIs(t, s.AddReaction(ctx, core.MessageID("nope"), a.ID, "👍"), core.ErrNotFound)

		// Read positions are monotonic per (user, conversation).
		if seq, err := s.ReadSeq(ctx, a.ID, group.ID); err != nil || seq != 0 {
			t.Fatalf("initial ReadSeq = %d, %v; want 0, nil", seq, err)
		}
		must(t, s.MarkRead(ctx, a.ID, group.ID, 2))
		must(t, s.MarkRead(ctx, a.ID, group.ID, 1)) // backwards: must not lower
		if seq, _ := s.ReadSeq(ctx, a.ID, group.ID); seq != 2 {
			t.Fatalf("ReadSeq after backwards mark = %d, want 2", seq)
		}
		must(t, s.MarkRead(ctx, a.ID, group.ID, 3))
		if seq, _ := s.ReadSeq(ctx, a.ID, group.ID); seq != 3 {
			t.Fatalf("ReadSeq = %d, want 3", seq)
		}
		if seq, _ := s.ReadSeq(ctx, b.ID, group.ID); seq != 0 {
			t.Fatalf("bob ReadSeq = %d, want 0 (per-user)", seq)
		}
	})
}

func TestStoreSavedSearchScheduled(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		a := seedUser(t, s, "sam", "Sam")
		b := seedUser(t, s, "sue", "Sue")
		outsider := seedUser(t, s, "out", "Out")
		group := seedGroup(t, s, a, b)

		m1 := seedMessage(t, s, group.ID, a.ID, "s1", "Hello World")
		m2 := seedMessage(t, s, group.ID, b.ID, "s2", "another hello there")
		m3 := seedMessage(t, s, group.ID, a.ID, "s3", "unrelated topic")

		// Search is membership-scoped and case-insensitive.
		hits, err := s.SearchMessages(ctx, a.ID, "hello", 10)
		must(t, err)
		if len(hits) != 2 || !containsMsg(hits, m1.ID) || !containsMsg(hits, m2.ID) {
			t.Fatalf("sam search(hello) = %v, want [m1 m2]", hits)
		}
		hits, _ = s.SearchMessages(ctx, outsider.ID, "hello", 10)
		if len(hits) != 0 {
			t.Fatalf("outsider search leaked %d hits, want 0", len(hits))
		}

		// Saved entries: kind-separated, per-user, removable.
		must(t, s.SaveEntry(ctx, a.ID, m1.ID, "saved"))
		must(t, s.SaveEntry(ctx, a.ID, m1.ID, "saved")) // idempotent
		must(t, s.SaveEntry(ctx, a.ID, m2.ID, "bookmark"))
		entries, err := s.ListEntries(ctx, a.ID, "saved", 10)
		must(t, err)
		if len(entries) != 1 || entries[0].ID != m1.ID {
			t.Fatalf("saved entries = %v, want [m1]", entries)
		}
		entries, _ = s.ListEntries(ctx, a.ID, "bookmark", 10)
		if len(entries) != 1 || entries[0].ID != m2.ID {
			t.Fatalf("bookmark entries = %v, want [m2]", entries)
		}
		entries, _ = s.ListEntries(ctx, b.ID, "saved", 10)
		if len(entries) != 0 {
			t.Fatalf("bob saved entries = %v, want none", entries)
		}
		must(t, s.UnsaveEntry(ctx, a.ID, m1.ID, "saved"))
		entries, _ = s.ListEntries(ctx, a.ID, "saved", 10)
		if len(entries) != 0 {
			t.Fatalf("after unsave, entries = %v, want none", entries)
		}

		// Scheduled: only due messages surface.
		now := time.Now().UTC()
		future := now.Add(time.Hour)
		past := now.Add(-time.Minute)
		futureMsg := &core.Message{
			ConversationID: group.ID, SenderID: a.ID, ClientMsgID: "sched-f",
			Kind: "text", Body: "future", ScheduledFor: &future,
		}
		must(t, s.CreateMessage(ctx, futureMsg))
		dueMsg := &core.Message{
			ConversationID: group.ID, SenderID: a.ID, ClientMsgID: "sched-p",
			Kind: "text", Body: "due", ScheduledFor: &past,
		}
		must(t, s.CreateMessage(ctx, dueMsg))
		due, err := s.DueScheduled(ctx, now, 10)
		must(t, err)
		if len(due) != 1 || due[0].ID != dueMsg.ID {
			t.Fatalf("DueScheduled = %v, want [dueMsg]", due)
		}

		// Soft-deleted messages vanish from search and saved lists.
		deletedAt := now
		m3.DeletedAt = &deletedAt
		must(t, s.UpdateMessage(ctx, m3))
		hits, _ = s.SearchMessages(ctx, a.ID, "unrelated", 10)
		if len(hits) != 0 {
			t.Fatalf("search found soft-deleted message: %v", hits)
		}
	})
}

func TestStoreFilesInvites(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		a := seedUser(t, s, "fay", "Fay")
		b := seedUser(t, s, "gus", "Gus")
		group := seedGroup(t, s, a, b)

		// Files: CRUD + received-chunks resume state.
		f := &core.FileMeta{
			ID: core.FileID(core.NewID()), OwnerID: a.ID,
			ConversationID: group.ID, Name: "notes.txt", Size: 30,
			SHA256: "abc123", MIME: "text/plain", ChunkSize: 10, Chunks: 3,
			ReceivedChunks: []int{0, 2},
		}
		must(t, s.CreateFile(ctx, f))
		gotFile, err := s.GetFile(ctx, f.ID)
		must(t, err)
		if gotFile.Name != "notes.txt" || len(gotFile.ReceivedChunks) != 2 {
			t.Fatalf("GetFile = %+v", gotFile)
		}
		files, err := s.ListFilesByUser(ctx, a.ID, 10)
		must(t, err)
		if len(files) != 1 || files[0].ID != f.ID {
			t.Fatalf("ListFilesByUser = %v", files)
		}
		f.Complete = true
		f.ReceivedChunks = []int{0, 1, 2}
		f.Downloads = 5
		must(t, s.UpdateFile(ctx, f))
		gotFile, _ = s.GetFile(ctx, f.ID)
		if !gotFile.Complete || gotFile.Downloads != 5 || len(gotFile.ReceivedChunks) != 3 {
			t.Fatalf("after update GetFile = %+v", gotFile)
		}
		must(t, s.DeleteFile(ctx, f.ID))
		_, err = s.GetFile(ctx, f.ID)
		mustErrIs(t, err, core.ErrNotFound)
		mustErrIs(t, s.DeleteFile(ctx, f.ID), core.ErrNotFound)

		// Invites: single-use consume, then exhausted; Get still returns it.
		inv := &core.Invite{
			Code: core.InviteCode(core.NewID()), ConversationID: group.ID,
			CreatedBy: a.ID, MaxUses: 1,
		}
		must(t, s.CreateInvite(ctx, inv))
		consumed, err := s.ConsumeInvite(ctx, inv.Code)
		must(t, err)
		if consumed.Uses != 1 {
			t.Fatalf("consumed Uses = %d, want 1", consumed.Uses)
		}
		_, err = s.ConsumeInvite(ctx, inv.Code)
		mustErrIs(t, err, core.ErrExpired)
		stored, err := s.GetInvite(ctx, inv.Code)
		must(t, err)
		if stored.Uses != 1 {
			t.Fatalf("stored invite Uses = %d, want 1", stored.Uses)
		}

		// Expired invite: consume fails, Get still returns the record.
		past := time.Now().Add(-time.Hour).UTC()
		expired := &core.Invite{
			Code: core.InviteCode(core.NewID()), ConversationID: group.ID,
			CreatedBy: a.ID, ExpiresAt: &past,
		}
		must(t, s.CreateInvite(ctx, expired))
		_, err = s.ConsumeInvite(ctx, expired.Code)
		mustErrIs(t, err, core.ErrExpired)
		_, err = s.GetInvite(ctx, expired.Code)
		must(t, err)

		// Unlimited invite (MaxUses=0) never exhausts.
		unlimited := &core.Invite{
			Code: core.InviteCode(core.NewID()), ConversationID: group.ID, CreatedBy: a.ID,
		}
		must(t, s.CreateInvite(ctx, unlimited))
		for i := 1; i <= 3; i++ {
			c, err := s.ConsumeInvite(ctx, unlimited.Code)
			must(t, err)
			if c.Uses != i {
				t.Fatalf("unlimited consume #%d Uses = %d", i, c.Uses)
			}
		}
		_, err = s.ConsumeInvite(ctx, core.InviteCode("nope"))
		mustErrIs(t, err, core.ErrNotFound)
	})
}

func TestStoreBlocksReportsAuditPresenceWebhooks(t *testing.T) {
	eachStore(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		a := seedUser(t, s, "hal", "Hal")
		b := seedUser(t, s, "ivy", "Ivy")

		// Blocks are directional and idempotent.
		must(t, s.Block(ctx, a.ID, b.ID))
		must(t, s.Block(ctx, a.ID, b.ID))
		blocked, err := s.IsBlocked(ctx, a.ID, b.ID)
		must(t, err)
		if !blocked {
			t.Fatal("IsBlocked(hal,ivy) = false, want true")
		}
		blocked, _ = s.IsBlocked(ctx, b.ID, a.ID)
		if blocked {
			t.Fatal("IsBlocked must be directional (ivy did not block hal)")
		}
		list, err := s.ListBlocked(ctx, a.ID)
		must(t, err)
		if len(list) != 1 || list[0] != b.ID {
			t.Fatalf("ListBlocked = %v, want [ivy]", list)
		}
		must(t, s.Unblock(ctx, a.ID, b.ID))
		blocked, _ = s.IsBlocked(ctx, a.ID, b.ID)
		if blocked {
			t.Fatal("still blocked after Unblock")
		}

		// Reports: default status, status filtering, status transitions.
		r1 := &core.Report{ID: core.NewID(), ReporterID: a.ID, TargetType: "user",
			TargetID: string(b.ID), Reason: "spam"}
		r2 := &core.Report{ID: core.NewID(), ReporterID: b.ID, TargetType: "message",
			TargetID: "m-1", Reason: "abuse"}
		must(t, s.CreateReport(ctx, r1))
		must(t, s.CreateReport(ctx, r2))
		open, err := s.ListReports(ctx, "open", 10)
		must(t, err)
		if len(open) != 2 {
			t.Fatalf("open reports = %d, want 2 (default status must be open)", len(open))
		}
		must(t, s.SetReportStatus(ctx, r1.ID, "resolved"))
		open, _ = s.ListReports(ctx, "open", 10)
		if len(open) != 1 || open[0].ID != r2.ID {
			t.Fatalf("open after resolve = %v, want [r2]", open)
		}
		resolved, _ := s.ListReports(ctx, "resolved", 10)
		if len(resolved) != 1 || resolved[0].ID != r1.ID {
			t.Fatalf("resolved = %v, want [r1]", resolved)
		}
		mustErrIs(t, s.SetReportStatus(ctx, "nope", "resolved"), core.ErrNotFound)

		// Audit is append-only, listed newest first.
		must(t, s.AddAudit(ctx, &core.AuditEvent{ID: "evt-1", ActorID: a.ID, Action: "login"}))
		must(t, s.AddAudit(ctx, &core.AuditEvent{ID: "evt-2", ActorID: a.ID, Action: "disable", Target: string(b.ID)}))
		events, err := s.ListAudit(ctx, 10)
		must(t, err)
		if len(events) != 2 || events[0].ID != "evt-2" || events[1].ID != "evt-1" {
			t.Fatalf("ListAudit = %v, want [evt-2 evt-1]", events)
		}

		// Presence round-trip + update.
		_, err = s.GetPresence(ctx, a.ID)
		mustErrIs(t, err, core.ErrNotFound)
		must(t, s.SetPresence(ctx, a.ID, "online"))
		p, err := s.GetPresence(ctx, a.ID)
		must(t, err)
		if p.Status != "online" || p.LastSeen.IsZero() {
			t.Fatalf("presence = %+v", p)
		}
		must(t, s.SetPresence(ctx, a.ID, "away"))
		p, _ = s.GetPresence(ctx, a.ID)
		if p.Status != "away" {
			t.Fatalf("presence after update = %+v, want away", p)
		}

		// Webhooks: owner list, active filter, delete.
		w1 := &core.Webhook{ID: core.NewID(), OwnerID: a.ID, URL: "https://example.com/hook",
			Events: []string{"message.created"}, Secret: "s1", Active: true}
		w2 := &core.Webhook{ID: core.NewID(), OwnerID: a.ID, URL: "https://example.com/off",
			Events: []string{"file.uploaded"}, Active: false}
		must(t, s.CreateWebhook(ctx, w1))
		must(t, s.CreateWebhook(ctx, w2))
		hooks, err := s.ListWebhooks(ctx, a.ID)
		must(t, err)
		if len(hooks) != 2 {
			t.Fatalf("ListWebhooks = %d, want 2", len(hooks))
		}
		active, err := s.ListActiveWebhooks(ctx)
		must(t, err)
		if len(active) != 1 || active[0].ID != w1.ID {
			t.Fatalf("ListActiveWebhooks = %v, want [w1]", active)
		}
		if len(active[0].Events) != 1 || active[0].Events[0] != "message.created" {
			t.Fatalf("w1 events = %v", active[0].Events)
		}
		must(t, s.DeleteWebhook(ctx, w1.ID))
		hooks, _ = s.ListWebhooks(ctx, a.ID)
		if len(hooks) != 1 || hooks[0].ID != w2.ID {
			t.Fatalf("after delete, ListWebhooks = %v, want [w2]", hooks)
		}
	})
}
