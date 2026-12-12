package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBackupRestoreRoundTrip(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "config.json"), []byte(`{"server_url":"http://x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "keys.secret"), []byte("secretkey"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "ignore-me.txt"), []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := backupHome(home, dest); err != nil {
		t.Fatal(err)
	}
	home2 := t.TempDir()
	if err := restoreHome(dest, home2, false); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(home2, "config.json")) // #nosec G304 -- test temp dir path
	if err != nil || string(got) != `{"server_url":"http://x"}` {
		t.Fatalf("config restore: %q err=%v", got, err)
	}
	if _, err := os.Stat(filepath.Join(home2, "ignore-me.txt")); !os.IsNotExist(err) {
		t.Fatalf("non-backup file should not be restored, stat err=%v", err)
	}
	// Restore without force over existing must fail.
	if err := restoreHome(dest, home2, false); err == nil {
		t.Fatal("second restore without --force should fail")
	}
	if err := restoreHome(dest, home2, true); err != nil {
		t.Fatalf("forced restore: %v", err)
	}
}
