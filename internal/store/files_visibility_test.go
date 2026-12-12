package store_test

// Files-visibility contract for ListFilesByUser: the result is the union of
// (a) files owned by the user and (b) files whose conversation_id is a
// conversation where the user is a non-banned member, deduplicated by file
// ID, newest first, with the limit applied after the union.

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/store"
)

func fvMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func fvUser(t *testing.T, s store.Store, username string) *core.User {
	t.Helper()
	u := &core.User{
		ID:          core.UserID(core.NewID()),
		Username:    username,
		DisplayName: username,
		Role:        "user",
	}
	fvMust(t, s.CreateUser(context.Background(), u))
	return u
}

func fvCount(files []core.FileMeta, id core.FileID) int {
	n := 0
	for _, f := range files {
		if f.ID == id {
			n++
		}
	}
	return n
}

func fvList(t *testing.T, s store.Store, userID core.UserID, limit int) []core.FileMeta {
	t.Helper()
	files, err := s.ListFilesByUser(context.Background(), userID, limit)
	fvMust(t, err)
	return files
}

// fvAssertCount asserts id occurs exactly want times in files.
func fvAssertCount(t *testing.T, files []core.FileMeta, id core.FileID, want int, who string) {
	t.Helper()
	if got := fvCount(files, id); got != want {
		t.Fatalf("%s: file %s occurs %d times, want %d (files=%v)", who, id, got, want, files)
	}
}

// runFilesVisibility exercises the shared visibility contract against any
// Store implementation.
func runFilesVisibility(t *testing.T, s store.Store) {
	t.Helper()
	ctx := context.Background()

	alice := fvUser(t, s, "alice")
	bob := fvUser(t, s, "bob")
	carol := fvUser(t, s, "carol")

	dm := &core.Conversation{
		ID:      core.ConversationID(core.NewID()),
		Kind:    core.KindDM,
		OwnerID: alice.ID,
		Members: []core.Member{
			{UserID: alice.ID, Role: core.RoleOwner},
			{UserID: bob.ID, Role: core.RoleMember},
		},
	}
	fvMust(t, s.CreateConversation(ctx, dm))

	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Alice uploads to the DM with Bob (oldest of the three files).
	dmFile := &core.FileMeta{
		ID:             core.FileID(core.NewID()),
		OwnerID:        alice.ID,
		ConversationID: dm.ID,
		Name:           "alice-dm.txt",
		CreatedAt:      base,
	}
	fvMust(t, s.CreateFile(ctx, dmFile))

	// Bob uploads to the same DM (middle).
	bobFile := &core.FileMeta{
		ID:             core.FileID(core.NewID()),
		OwnerID:        bob.ID,
		ConversationID: dm.ID,
		Name:           "bob-dm.txt",
		CreatedAt:      base.Add(time.Hour),
	}
	fvMust(t, s.CreateFile(ctx, bobFile))

	// Alice uploads a file with no conversation (newest).
	soloFile := &core.FileMeta{
		ID:        core.FileID(core.NewID()),
		OwnerID:   alice.ID,
		Name:      "alice-solo.txt",
		CreatedAt: base.Add(2 * time.Hour),
	}
	fvMust(t, s.CreateFile(ctx, soloFile))

	// (a) Owner sees her DM file; (b) Bob, a non-banned DM member, sees it
	// even though Alice owns it; Carol, a non-member, does not.
	aliceFiles := fvList(t, s, alice.ID, 100)
	fvAssertCount(t, aliceFiles, dmFile.ID, 1, "alice (owner and member: dedup)")
	fvAssertCount(t, aliceFiles, bobFile.ID, 1, "alice (member sees bob's DM file)")
	fvAssertCount(t, aliceFiles, soloFile.ID, 1, "alice (owner, no conversation)")

	bobFiles := fvList(t, s, bob.ID, 100)
	fvAssertCount(t, bobFiles, dmFile.ID, 1, "bob (member sees alice's DM file)")
	fvAssertCount(t, bobFiles, bobFile.ID, 1, "bob (owner and member: dedup)")
	fvAssertCount(t, bobFiles, soloFile.ID, 0, "bob (empty conversation_id: ownership only)")

	carolFiles := fvList(t, s, carol.ID, 100)
	fvAssertCount(t, carolFiles, dmFile.ID, 0, "carol (non-member)")
	fvAssertCount(t, carolFiles, bobFile.ID, 0, "carol (non-member)")
	fvAssertCount(t, carolFiles, soloFile.ID, 0, "carol (non-member)")

	// Ordering is newest first (both implementations), and the limit
	// applies after the union: Alice's newest visible file is her solo
	// file, Bob's is his own DM file.
	if len(aliceFiles) != 3 || aliceFiles[0].ID != soloFile.ID ||
		aliceFiles[1].ID != bobFile.ID || aliceFiles[2].ID != dmFile.ID {
		t.Fatalf("alice files order = %v, want [solo bob-dm alice-dm]", aliceFiles)
	}
	if got := fvList(t, s, alice.ID, 1); len(got) != 1 || got[0].ID != soloFile.ID {
		t.Fatalf("alice limit=1 = %v, want [solo]", got)
	}
	if got := fvList(t, s, bob.ID, 1); len(got) != 1 || got[0].ID != bobFile.ID {
		t.Fatalf("bob limit=1 = %v, want [bob-dm]", got)
	}

	// Banning Bob removes the DM file from his list via membership; he
	// still owns bobFile, so that one remains via ownership. Alice (owner
	// of dmFile, non-banned member) still sees everything.
	fvMust(t, s.SetMemberBanned(ctx, dm.ID, bob.ID, true))

	bobFiles = fvList(t, s, bob.ID, 100)
	fvAssertCount(t, bobFiles, dmFile.ID, 0, "bob (banned member)")
	fvAssertCount(t, bobFiles, bobFile.ID, 1, "bob (banned but owner)")

	aliceFiles = fvList(t, s, alice.ID, 100)
	fvAssertCount(t, aliceFiles, dmFile.ID, 1, "alice after bob banned")

	carolFiles = fvList(t, s, carol.ID, 100)
	fvAssertCount(t, carolFiles, dmFile.ID, 0, "carol after bob banned")
}

func TestFilesVisibilityMemory(t *testing.T) {
	runFilesVisibility(t, store.NewMemory())
}

func TestFilesVisibilitySQLite(t *testing.T) {
	s, err := store.NewSQLiteStore(filepath.Join(t.TempDir(), "files-visibility.db"))
	fvMust(t, err)
	defer func() { _ = s.Close() }()
	runFilesVisibility(t, s)
}
