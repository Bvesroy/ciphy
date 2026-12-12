// Package plugins implements Ciphy's external plugin hooks (spec Part 4.3).
//
// A plugin is a user-installed executable file directly inside
// <home>/plugins/. Plugins are NOT scripts interpreted by Ciphy and are
// never run through a shell: each one is started with exec.CommandContext
// using its resolved path as argv[0] and no arguments. The plugin receives
// exactly one JSON line on stdin:
//
//	{"event":"...","data":...,"timestamp":"RFC3339"}\n
//
// and may reply with lines on stdout. A non-zero exit is collected as that
// plugin's error; remaining plugins still run.
//
// Security model: this is hygiene, not a sandbox. A plugin is code the
// user chose to place in their own home directory and therefore runs with
// the user's privileges. What this package guarantees is narrower:
//   - only regular files physically inside <home>/plugins (symlinks
//     resolving outside are skipped) are ever executed;
//   - execution is direct argv exec, never via a shell interpreter;
//   - the child environment is minimal (PATH, CIPHY_HOME, HOME only), so
//     Ciphy's own secrets in the parent environment are not leaked;
//   - each plugin is bounded by a timeout and its captured output is
//     capped, so a hung or flooding plugin cannot stall or OOM Ciphy.
package plugins

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// MaxOutputBytes caps the stdout captured from a single plugin (1 MiB).
// Output beyond the cap is drained and discarded, not stored.
const MaxOutputBytes = 1 << 20

// DefaultHookTimeout bounds a single plugin invocation.
const DefaultHookTimeout = 10 * time.Second

// maxStderrBytes caps captured stderr per plugin (used in error text).
const maxStderrBytes = 64 << 10

// hookTimeout is the per-plugin budget. It is a variable (not a const) so
// package-internal tests can shorten it; production code never changes it.
var hookTimeout = DefaultHookTimeout

// outputDrainTimeout bounds how long runPlugin waits, after the plugin
// process exits or is killed, for pipe readers to reach EOF. A plugin
// that spawned a child inheriting stdout would otherwise block readers
// (and cmd.Wait) until that child exits; after this grace the read ends
// are closed, which also SIGPIPEs any lingering writer.
var outputDrainTimeout = time.Second

// HookPayload is the single JSON line delivered to a plugin on stdin.
type HookPayload struct {
	Event     string    `json:"event"`
	Data      any       `json:"data"`
	Timestamp time.Time `json:"timestamp"`
}

// Plugin is a discovered executable plugin.
type Plugin struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// PluginInfo describes one entry in <home>/plugins for CLI listing,
// including non-executable files (Executable reports why Discover/RunHook
// would skip it).
type PluginInfo struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Executable bool   `json:"executable"`
}

// PluginResult is the outcome of running one plugin for an event.
type PluginResult struct {
	Name   string `json:"name"`
	Output string `json:"output"`
	Err    error  `json:"-"`
}

// resolveHomeDir returns the absolute Ciphy home directory: the explicit
// argument if given, else $CIPHY_HOME, else ~/.ciphy.
func resolveHomeDir(homeDir string) (string, error) {
	h := strings.TrimSpace(homeDir)
	if h == "" {
		h = strings.TrimSpace(os.Getenv("CIPHY_HOME"))
	}
	if h == "" {
		uh, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("plugins: resolve home directory: %w", err)
		}
		if uh == "" {
			return "", errors.New("plugins: resolve home directory: empty user home")
		}
		h = filepath.Join(uh, ".ciphy")
	}
	abs, err := filepath.Abs(filepath.Clean(h))
	if err != nil {
		return "", fmt.Errorf("plugins: resolve home directory %q: %w", h, err)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	return abs, nil
}

// resolvePath returns the absolute, symlink-resolved form of path when it
// exists, falling back to the cleaned absolute form otherwise.
func resolvePath(path string) string {
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return filepath.Clean(path)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved
	}
	return abs
}

// resolveInside returns path's resolved form, verifying it lies strictly
// inside dir (both already resolved). Symlinks escaping dir are rejected.
func resolveInside(dir, path string) (string, error) {
	resolved := resolvePath(path)
	rel, err := filepath.Rel(dir, resolved)
	if err != nil {
		return "", fmt.Errorf("plugins: plugin path %q: %w", path, err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("plugins: plugin path %q escapes plugins directory %q", path, dir)
	}
	return resolved, nil
}

func isExecutable(path string, info os.FileInfo) bool {
	if runtime.GOOS == "windows" {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".exe", ".com":
			return true
		default:
			return false
		}
	}
	return info.Mode()&0o111 != 0
}

type scannedPlugin struct {
	plugin     Plugin
	executable bool
}

// scanPlugins lists regular files directly inside <home>/plugins whose
// resolved path stays inside that directory, sorted by name. A missing
// plugins directory yields no entries and no error.
func scanPlugins(homeAbs string) ([]scannedPlugin, error) {
	dir := filepath.Join(homeAbs, "plugins")
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("plugins: stat %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("plugins: %q is not a directory", dir)
	}
	resolvedDir := resolvePath(dir)

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("plugins: read %q: %w", dir, err)
	}
	out := make([]scannedPlugin, 0, len(entries))
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		fi, err := os.Stat(path) // follows symlinks; broken links are skipped
		if err != nil || fi.IsDir() || !fi.Mode().IsRegular() {
			continue
		}
		resolved, err := resolveInside(resolvedDir, path)
		if err != nil {
			continue // symlink escaping <home>/plugins: never run or list it
		}
		out = append(out, scannedPlugin{
			plugin:     Plugin{Name: e.Name(), Path: resolved},
			executable: isExecutable(path, fi),
		})
	}
	return out, nil
}

// Discover returns the executable plugins in <homeDir>/plugins, sorted by
// name. Non-executable files and directories are skipped. A missing
// plugins directory returns an empty slice and no error.
func Discover(homeDir string) ([]Plugin, error) {
	homeAbs, err := resolveHomeDir(homeDir)
	if err != nil {
		return nil, err
	}
	scanned, err := scanPlugins(homeAbs)
	if err != nil {
		return nil, err
	}
	out := make([]Plugin, 0, len(scanned))
	for _, s := range scanned {
		if s.executable {
			out = append(out, s.plugin)
		}
	}
	return out, nil
}

// ListPlugins returns every regular file in <homeDir>/plugins (sorted by
// name) with its executable bit, for CLI display. Directories and entries
// resolving outside <homeDir>/plugins are omitted.
func ListPlugins(homeDir string) ([]PluginInfo, error) {
	homeAbs, err := resolveHomeDir(homeDir)
	if err != nil {
		return nil, err
	}
	scanned, err := scanPlugins(homeAbs)
	if err != nil {
		return nil, err
	}
	out := make([]PluginInfo, 0, len(scanned))
	for _, s := range scanned {
		out = append(out, PluginInfo{
			Name:       s.plugin.Name,
			Path:       s.plugin.Path,
			Executable: s.executable,
		})
	}
	return out, nil
}

// cappedBuffer stores at most limit bytes while always reporting the full
// write length, so a flooding plugin is drained (never blocks on a full
// pipe) without unbounded memory growth.
type cappedBuffer struct {
	mu        sync.Mutex
	limit     int
	buf       bytes.Buffer
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if remaining := b.limit - b.buf.Len(); remaining > 0 {
		if len(p) <= remaining {
			b.buf.Write(p)
		} else {
			b.buf.Write(p[:remaining])
			b.truncated = true
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// pluginEnv is the minimal child environment: PATH (inherited, or a sane
// default when unset), CIPHY_HOME (the resolved home), and HOME. Nothing
// else from the parent environment is leaked to the plugin.
func pluginEnv(homeAbs string) []string {
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		if runtime.GOOS == "windows" {
			pathVal = `C:\Windows\System32;C:\Windows`
		} else {
			pathVal = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
		}
	}
	homeEnv, err := os.UserHomeDir()
	if err != nil || homeEnv == "" {
		homeEnv = filepath.Dir(homeAbs)
	}
	return []string{
		"PATH=" + pathVal,
		"CIPHY_HOME=" + homeAbs,
		"HOME=" + homeEnv,
	}
}

// runPlugin executes one already-discovered plugin directly (argv exec, no
// shell, no arguments), re-validating that its resolved path is still
// inside <homeAbs>/plugins.
func runPlugin(ctx context.Context, homeAbs string, p Plugin, line []byte) PluginResult {
	resolvedDir := resolvePath(filepath.Join(homeAbs, "plugins"))
	resolved, err := resolveInside(resolvedDir, p.Path)
	if err != nil {
		return PluginResult{Name: p.Name, Err: fmt.Errorf("plugin %q: %w", p.Name, err)}
	}

	runCtx, cancel := context.WithTimeout(ctx, hookTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, resolved) // #nosec G204 -- plugin path validated inside the plugins dir; argv-only exec, never a shell
	cmd.Env = pluginEnv(homeAbs)
	cmd.Stdin = bytes.NewReader(line)

	// Hand the child real pipe files and copy them ourselves. If stdout
	// were a plain writer, exec.Cmd.Wait would wait for pipe EOF even
	// after killing the plugin on timeout — and a grandchild inheriting
	// stdout (e.g. a shell's `sleep`) would stall Wait until it exits.
	// With *os.File writers Wait returns when the plugin dies; we then
	// drain briefly and close our read ends so lingering writers get
	// SIGPIPE instead of hanging us.
	rOut, wOut, err := os.Pipe()
	if err != nil {
		return PluginResult{Name: p.Name, Err: fmt.Errorf("plugin %q: stdout pipe: %w", p.Name, err)}
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		_ = rOut.Close()
		_ = wOut.Close()
		return PluginResult{Name: p.Name, Err: fmt.Errorf("plugin %q: stderr pipe: %w", p.Name, err)}
	}
	defer func() { _ = rErr.Close() }()
	defer func() { _ = wOut.Close() }()
	defer func() { _ = wErr.Close() }()
	cmd.Stdout = wOut
	cmd.Stderr = wErr

	var stdout cappedBuffer
	stdout.limit = MaxOutputBytes
	var stderr cappedBuffer
	stderr.limit = maxStderrBytes

	if err := cmd.Start(); err != nil {
		return PluginResult{Name: p.Name, Err: fmt.Errorf("plugin %q: %w", p.Name, err)}
	}
	_ = wOut.Close()
	_ = wErr.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(&stdout, rOut) }()
	go func() { defer wg.Done(); _, _ = io.Copy(&stderr, rErr) }()
	drained := make(chan struct{})
	go func() { wg.Wait(); close(drained) }()

	runErr := cmd.Wait()
	select {
	case <-drained:
	case <-time.After(outputDrainTimeout):
		_ = rOut.Close()
		_ = rErr.Close()
		select {
		case <-drained:
		case <-time.After(outputDrainTimeout):
		}
	}
	_ = rOut.Close()

	result := PluginResult{
		Name:   p.Name,
		Output: strings.TrimRight(stdout.String(), "\r\n"),
	}
	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			result.Err = fmt.Errorf("plugin %q: timed out after %s: %w", p.Name, hookTimeout, context.DeadlineExceeded)
		} else {
			result.Err = fmt.Errorf("plugin %q: %w", p.Name, runErr)
		}
		if s := strings.TrimSpace(stderr.String()); s != "" {
			result.Err = fmt.Errorf("%w (stderr: %s)", result.Err, s)
		}
	}
	return result
}

// RunHookResults runs every discovered plugin for event, delivering one
// JSON line {event, data, timestamp} on stdin, and returns one result per
// plugin in name order. A failing plugin never prevents later plugins
// from running; its failure is that result's Err. The returned error is
// non-nil only for setup failures (home resolution, directory scan, or an
// unmarshalable payload) that prevent any plugin from running.
func RunHookResults(ctx context.Context, event string, payload any, homeDir string) ([]PluginResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(event) == "" {
		return nil, errors.New("plugins: event is required")
	}
	homeAbs, err := resolveHomeDir(homeDir)
	if err != nil {
		return nil, err
	}
	scanned, err := scanPlugins(homeAbs)
	if err != nil {
		return nil, err
	}
	// Marshal once so every plugin sees byte-identical input.
	line, err := json.Marshal(HookPayload{
		Event:     event,
		Data:      payload,
		Timestamp: time.Now().UTC(),
	})
	if err != nil {
		return nil, fmt.Errorf("plugins: marshal hook payload: %w", err)
	}
	line = append(line, '\n')

	results := make([]PluginResult, 0, len(scanned))
	for _, s := range scanned {
		if !s.executable {
			continue
		}
		results = append(results, runPlugin(ctx, homeAbs, s.plugin, line))
	}
	return results, nil
}

// RunHook runs every discovered plugin for event and joins all per-plugin
// failures with errors.Join (nil when every plugin succeeded or none are
// installed). Use RunHookResults when per-plugin output is needed.
func RunHook(ctx context.Context, event string, payload any, homeDir string) error {
	results, err := RunHookResults(ctx, event, payload, homeDir)
	if err != nil {
		return err
	}
	errs := make([]error, 0, len(results))
	for _, r := range results {
		if r.Err != nil {
			errs = append(errs, r.Err)
		}
	}
	return errors.Join(errs...)
}
