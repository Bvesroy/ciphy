package plugins

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Plugin fixtures are tiny shell scripts executed directly via their
// shebang (our code never invokes a shell itself). They only work on
// POSIX systems, so the whole suite skips on Windows.
func requirePOSIX(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell-script plugin fixtures require a POSIX shebang")
	}
}

// echoPlugin reads one stdin line and replies with it, prefixed.
const echoPlugin = "#!/bin/sh\n" +
	"IFS= read -r line || true\n" +
	"printf 'reply:%s\\n' \"$line\"\n"

// failPlugin writes to stdout and stderr, then exits non-zero.
const failPlugin = "#!/bin/sh\n" +
	"IFS= read -r line || true\n" +
	"printf 'partial output\\n'\n" +
	"printf 'something broke\\n' >&2\n" +
	"exit 3\n"

func writePluginFile(t *testing.T, home, name, body string, mode os.FileMode) {
	t.Helper()
	dir := filepath.Join(home, "plugins")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), mode); err != nil { // #nosec G306 -- test plugin script; chmod +x follows below
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	_ = path
}

func TestDiscoverFindsExecutableAndSkipsOthers(t *testing.T) {
	requirePOSIX(t)
	home := t.TempDir()
	writePluginFile(t, home, "fakeplugin", echoPlugin, 0o750)
	wantPath := filepath.Join(home, "plugins", "fakeplugin")
	if resolved, err := filepath.EvalSymlinks(wantPath); err == nil {
		wantPath = resolved // macOS /var -> /private/var etc.
	}
	writePluginFile(t, home, "notexec", echoPlugin, 0o600)
	if err := os.MkdirAll(filepath.Join(home, "plugins", "adir"), 0o750); err != nil {
		t.Fatal(err)
	}

	got, err := Discover(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "fakeplugin" || got[0].Path != wantPath {
		t.Fatalf("Discover = %+v, want exactly [{fakeplugin %s}]", got, wantPath)
	}
}

func TestListPluginsMarksExecutable(t *testing.T) {
	requirePOSIX(t)
	home := t.TempDir()
	writePluginFile(t, home, "fakeplugin", echoPlugin, 0o750)
	writePluginFile(t, home, "notexec", echoPlugin, 0o600)
	if err := os.MkdirAll(filepath.Join(home, "plugins", "adir"), 0o750); err != nil {
		t.Fatal(err)
	}

	got, err := ListPlugins(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("ListPlugins = %+v, want 2 entries (dirs skipped)", got)
	}
	byName := map[string]PluginInfo{}
	for _, p := range got {
		byName[p.Name] = p
	}
	if !byName["fakeplugin"].Executable {
		t.Errorf("fakeplugin Executable = false, want true: %+v", byName["fakeplugin"])
	}
	if byName["notexec"].Executable {
		t.Errorf("notexec Executable = true, want false: %+v", byName["notexec"])
	}
}

func TestDiscoverMissingDirReturnsEmpty(t *testing.T) {
	home := t.TempDir()
	got, err := Discover(home)
	if err != nil || len(got) != 0 {
		t.Fatalf("Discover(missing) = %v, %v; want empty, nil", got, err)
	}
	listed, err := ListPlugins(home)
	if err != nil || len(listed) != 0 {
		t.Fatalf("ListPlugins(missing) = %v, %v; want empty, nil", listed, err)
	}
	if err := RunHook(context.Background(), "message.created", map[string]string{"text": "hi"}, home); err != nil {
		t.Fatalf("RunHook(no plugins) = %v, want nil", err)
	}
	results, err := RunHookResults(context.Background(), "message.created", nil, home)
	if err != nil || len(results) != 0 {
		t.Fatalf("RunHookResults(no plugins) = %v, %v; want empty, nil", results, err)
	}
}

func TestRunHookDeliversPayloadAndCapturesReply(t *testing.T) {
	requirePOSIX(t)
	home := t.TempDir()
	writePluginFile(t, home, "fakeplugin", echoPlugin, 0o750)

	results, err := RunHookResults(context.Background(), "message.created",
		map[string]string{"text": "hello"}, home)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	r := results[0]
	if r.Name != "fakeplugin" || r.Err != nil {
		t.Fatalf("result = %+v (Err=%v), want clean fakeplugin result", r, r.Err)
	}
	for _, want := range []string{
		`reply:{`,
		`"event":"message.created"`,
		`"data":{"text":"hello"}`,
		`"timestamp":"`,
	} {
		if !strings.Contains(r.Output, want) {
			t.Errorf("Output %q does not contain %q", r.Output, want)
		}
	}

	if err := RunHook(context.Background(), "message.created", map[string]string{"text": "hello"}, home); err != nil {
		t.Fatalf("RunHook = %v, want nil", err)
	}
}

func TestRunHookContinuesAfterFailureAndJoins(t *testing.T) {
	requirePOSIX(t)
	home := t.TempDir()
	writePluginFile(t, home, "a-fail", failPlugin, 0o750)
	writePluginFile(t, home, "z-ok", echoPlugin, 0o750)

	results, err := RunHookResults(context.Background(), "message.created",
		map[string]string{"text": "hello"}, home)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v, want 2 (failure must not stop later plugins)", results)
	}
	if results[0].Name != "a-fail" || results[0].Err == nil {
		t.Fatalf("results[0] = %+v (Err=%v), want a-fail with error", results[0], results[0].Err)
	}
	if !strings.Contains(results[0].Output, "partial output") {
		t.Errorf("a-fail Output = %q, want its stdout captured despite exit 3", results[0].Output)
	}
	if !strings.Contains(results[0].Err.Error(), "something broke") {
		t.Errorf("a-fail Err = %v, want stderr included", results[0].Err)
	}
	if results[1].Name != "z-ok" || results[1].Err != nil || !strings.Contains(results[1].Output, "reply:") {
		t.Fatalf("results[1] = %+v (Err=%v), want z-ok reply after a-fail", results[1], results[1].Err)
	}

	err = RunHook(context.Background(), "message.created", map[string]string{"text": "hello"}, home)
	if err == nil || !strings.Contains(err.Error(), "a-fail") {
		t.Fatalf("RunHook = %v, want joined error naming a-fail", err)
	}
}

func TestRunHookMinimalEnv(t *testing.T) {
	requirePOSIX(t)
	home := t.TempDir()
	t.Setenv("CIPHY_SECRET_MARKER", "should-not-leak-12345")
	probe := "#!/bin/sh\n" +
		"IFS= read -r line || true\n" +
		"printf 'ciphy_home=%s\\n' \"$CIPHY_HOME\"\n" +
		"printf 'secret=%s\\n' \"${CIPHY_SECRET_MARKER:-}\"\n" +
		"printf 'path_set=%s\\n' \"$([ -n \"$PATH\" ] && echo yes)\"\n"
	writePluginFile(t, home, "envprobe", probe, 0o750)

	results, err := RunHookResults(context.Background(), "message.created", nil, home)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Err != nil {
		t.Fatalf("results = %+v, want 1 clean result", results)
	}
	out := results[0].Output
	wantHome, _ := filepath.EvalSymlinks(home)
	if !strings.Contains(out, "ciphy_home="+wantHome) {
		t.Errorf("Output %q does not contain CIPHY_HOME=%s", out, wantHome)
	}
	if strings.Contains(out, "should-not-leak-12345") || !strings.Contains(out, "secret=\n") {
		t.Errorf("Output %q leaks parent secret env or misses empty secret", out)
	}
	if !strings.Contains(out, "path_set=yes") {
		t.Errorf("Output %q missing PATH", out)
	}
}

func TestRunHookTimeout(t *testing.T) {
	requirePOSIX(t)
	home := t.TempDir()
	writePluginFile(t, home, "sleeper", "#!/bin/sh\nsleep 30\n", 0o750)

	old := hookTimeout
	hookTimeout = 150 * time.Millisecond
	t.Cleanup(func() { hookTimeout = old })

	start := time.Now()
	results, err := RunHookResults(context.Background(), "message.created", nil, home)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Err == nil {
		t.Fatalf("results = %+v, want 1 timed-out result", results)
	}
	if !errors.Is(results[0].Err, context.DeadlineExceeded) {
		t.Errorf("Err = %v, want context.DeadlineExceeded", results[0].Err)
	}
	if elapsed > 5*time.Second {
		t.Errorf("took %s, timeout not enforced", elapsed)
	}
}

func TestRunHookOutputCapped(t *testing.T) {
	requirePOSIX(t)
	home := t.TempDir()
	// ~2 MiB of stdout: the plugin must be drained, not stored whole.
	flood := "#!/bin/sh\n" +
		"IFS= read -r line || true\n" +
		"head -c 2097152 /dev/zero | tr '\\0' 'x'\n" +
		"printf '\\nend\\n'\n"
	writePluginFile(t, home, "flood", flood, 0o750)

	results, err := RunHookResults(context.Background(), "message.created", nil, home)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Err != nil {
		t.Fatalf("results = %+v, want 1 clean result (cap is not an error)", results)
	}
	if len(results[0].Output) > MaxOutputBytes {
		t.Fatalf("Output = %d bytes, want <= %d (1 MiB cap)", len(results[0].Output), MaxOutputBytes)
	}
	if len(results[0].Output) == 0 {
		t.Fatal("Output empty, want truncated flood content")
	}
}

func TestDiscoverSkipsSymlinkEscapingPluginsDir(t *testing.T) {
	requirePOSIX(t)
	home := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside-echo")
	if err := os.WriteFile(outside, []byte(echoPlugin), 0o750); err != nil { // #nosec G306 -- test plugin script; chmod +x follows below
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o750); err != nil { // #nosec G302 -- test plugin must be executable
		t.Fatal(err)
	}
	dir := filepath.Join(home, "plugins")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "escapee")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	writePluginFile(t, home, "fakeplugin", echoPlugin, 0o750)

	got, err := Discover(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range got {
		if p.Name == "escapee" {
			t.Fatalf("Discover includes symlink escaping plugins dir: %+v", got)
		}
	}
	if len(got) != 1 || got[0].Name != "fakeplugin" {
		t.Fatalf("Discover = %+v, want only fakeplugin", got)
	}
	listed, err := ListPlugins(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range listed {
		if p.Name == "escapee" {
			t.Fatalf("ListPlugins includes escaping symlink: %+v", listed)
		}
	}
}

func TestRunHookEmptyEventRejected(t *testing.T) {
	home := t.TempDir()
	if err := RunHook(context.Background(), "", nil, home); err == nil {
		t.Fatal("RunHook with empty event = nil, want error")
	}
	if _, err := RunHookResults(context.Background(), "  ", nil, home); err == nil {
		t.Fatal("RunHookResults with blank event = nil, want error")
	}
}
