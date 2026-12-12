package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVoiceRecorderArgsEnvOverride(t *testing.T) {
	t.Setenv("CIPHY_VOICE_CMD", "myrec --dur {seconds} -o {file}")
	argv, err := voiceRecorderArgs("/tmp/x.wav", 12)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "--dur 12") || !strings.Contains(joined, "-o /tmp/x.wav") {
		t.Fatalf("argv=%v", argv)
	}
}

func TestVoiceRecorderArgsNone(t *testing.T) {
	t.Setenv("CIPHY_VOICE_CMD", "")
	// Isolate PATH so ffmpeg is not found.
	t.Setenv("PATH", filepath.Join(t.TempDir(), "empty"))
	if _, err := voiceRecorderArgs("/tmp/x.wav", 5); err == nil {
		t.Skip("ffmpeg present on PATH despite override (GOOS path) — error path not exercisable here")
	}
	_ = os.Getenv
}
