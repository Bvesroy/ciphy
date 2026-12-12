package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScratchTempDirWithoutTmp(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CIPHY_HOME", home)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "does-not-exist"))
	dir, err := scratchTempDir()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dir, home) {
		t.Fatalf("expected fallback under CIPHY_HOME %s, got %s", home, dir)
	}
	f, err := os.CreateTemp(dir, "probe-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}
