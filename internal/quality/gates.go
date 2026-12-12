package quality

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// runner carries per-Run state shared by the gate functions.
type runner struct {
	root      string
	opts      Options
	cfg       qualityConfig
	artifacts map[string][]byte
	module    string
}

// --- mode helpers -----------------------------------------------------------

// securityEnabled gates the external-tool security/static checks. They run
// in full and security modes, and also in a bare default run (no flags),
// where a missing tool yields NOT VERIFIED rather than silence. An explicit
// Quick run without Security skips them (SKIPPED).
func (r *runner) securityEnabled() bool {
	return r.opts.Full || r.opts.Security || (!r.opts.Quick && !r.opts.Platforms)
}

// platformsEnabled gates cross-platform builds: --full or --platforms only.
func (r *runner) platformsEnabled() bool {
	return r.opts.Full || r.opts.Platforms
}

// testScope is ./internal/... for quick runs, ./... otherwise.
func (r *runner) testScope() string {
	if r.opts.Quick {
		return "./internal/..."
	}
	return "./..."
}

// coverageThreshold returns the enforced percent for this run's mode.
func (r *runner) coverageThreshold() float64 {
	if r.opts.Full {
		return r.cfg.FullPercent
	}
	return r.cfg.OverallPercent
}

func result(name string, status Status, detail, remediation string) GateResult {
	return GateResult{Name: name, Status: status, Detail: detail, Remediation: remediation}
}

func (r *runner) skipped(name, detail string) GateResult {
	return result(name, StatusSkipped, detail, "rerun with --full (and --security/--platforms as needed) to execute this gate")
}

func (r *runner) notVerifiedNoGo(name, gate string) GateResult {
	return result(name, StatusNotVerified,
		fmt.Sprintf("%s gate not verified: go tool not found on PATH", gate),
		"install Go (see go.mod go directive) and rerun; a missing toolchain is NOT VERIFIED, never a pass")
}

// runCommand executes name+args in dir with a timeout and optional extra
// environment ("KEY=value", overriding inherited values), returning combined
// stdout+stderr bounded by maxCapturedOutput (tail kept).
func runCommand(ctx context.Context, dir string, timeout time.Duration, extraEnv []string, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...) // #nosec G204 -- gate runner: name/args come only from internal gate definitions (fixed tool names, no user input), never a shell
	cmd.Dir = dir
	if len(extraEnv) > 0 {
		cmd.Env = mergeEnv(os.Environ(), extraEnv)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	out := buf.String()
	if len(out) > maxCapturedOutput {
		out = tailTrunc(out, maxCapturedOutput)
	}
	if err != nil {
		if cctx.Err() == context.DeadlineExceeded {
			err = fmt.Errorf("%w (timed out after %s)", err, timeout)
		}
		return out, err
	}
	return out, nil
}

func mergeEnv(base, extra []string) []string {
	env := make([]string, 0, len(base)+len(extra))
	overridden := make(map[string]bool, len(extra))
	for _, kv := range extra {
		if k, _, ok := strings.Cut(kv, "="); ok {
			overridden[k] = true
		}
	}
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok && overridden[k] {
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

// --- core gates -------------------------------------------------------------

func (r *runner) gateFormatting(ctx context.Context) GateResult {
	name := GateFormatting
	if !goAvailable() {
		return r.notVerifiedNoGo(name, "formatting")
	}
	dirs := existingDirs(r.root, "internal", "cmd")
	if len(dirs) == 0 {
		return result(name, StatusNotVerified, "formatting not verified: neither internal/ nor cmd/ exists under root", "rerun from the repository root")
	}
	out, err := runCommand(ctx, r.root, cmdTimeout, nil, "gofmt", append([]string{"-l"}, dirs...)...)
	if err != nil {
		return result(name, StatusFail, "gofmt failed: "+oneLine(out, 400), "run `gofmt -w internal cmd` and fix any parse errors")
	}
	files := nonEmptyLines(out)
	if len(files) == 0 {
		return result(name, StatusPass, fmt.Sprintf("gofmt -l %s: no unformatted files", strings.Join(dirs, " ")), "")
	}
	detail := fmt.Sprintf("%d unformatted file(s): %s", len(files), strings.Join(firstN(files, 20), ", "))
	if len(files) > 20 {
		detail += fmt.Sprintf(" (+%d more)", len(files)-20)
	}
	return result(name, StatusFail, detail, "run `gofmt -w internal cmd`")
}

func (r *runner) gateVet(ctx context.Context) GateResult {
	name := GateVet
	if !goAvailable() {
		return r.notVerifiedNoGo(name, "vet")
	}
	out, err := runCommand(ctx, r.root, cmdTimeout, nil, "go", "vet", "./...")
	if err != nil {
		return result(name, StatusFail, "go vet ./... failed: "+oneLine(out, 600), "fix the reported vet diagnostics")
	}
	return result(name, StatusPass, "go vet ./...: clean", "")
}

func (r *runner) gateUnitTests(ctx context.Context) GateResult {
	name := GateUnitTests
	if !goAvailable() {
		return r.notVerifiedNoGo(name, "unit tests")
	}
	scope := r.testScope()
	out, err := runCommand(ctx, r.root, testTimeout, nil, "go", "test", scope)
	if err != nil {
		return result(name, StatusFail,
			fmt.Sprintf("go test %s failed: %s", scope, oneLine(out, 800)),
			"fix the failing tests (output above); rerun `go test "+scope+"`")
	}
	return result(name, StatusPass, fmt.Sprintf("go test %s: ok", scope), "")
}

func (r *runner) gateRaceTests(ctx context.Context) GateResult {
	name := GateRaceTests
	if !r.opts.Full {
		return r.skipped(name, "race tests run only in --full mode (go test -race ./internal/...)")
	}
	if !goAvailable() {
		return r.notVerifiedNoGo(name, "race tests")
	}
	out, err := runCommand(ctx, r.root, testTimeout, []string{"CGO_ENABLED=1"}, "go", "test", "-race", "./internal/...")
	if err != nil {
		return result(name, StatusFail,
			"go test -race ./internal/... failed: "+oneLine(out, 800),
			"fix data races/failing tests; note -race requires cgo and a C toolchain")
	}
	return result(name, StatusPass, "go test -race ./internal/...: ok", "")
}

// --- coverage ---------------------------------------------------------------

var coverageLineRe = regexp.MustCompile(`coverage:\s*([0-9]+(?:\.[0-9]+)?)% of statements`)

// parseCoverProfile totals a go cover profile: statements executed / total.
func parseCoverProfile(path string) (pct float64, covered, total int, err error) {
	f, err := os.Open(path) // #nosec G304 -- local dev-tool path under the operator's repo root
	if err != nil {
		return 0, 0, 0, err
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "mode:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		stmts, err1 := strconv.Atoi(fields[1])
		count, err2 := strconv.Atoi(fields[2])
		if err1 != nil || err2 != nil {
			continue
		}
		total += stmts
		if count > 0 {
			covered += stmts
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, 0, err
	}
	if total == 0 {
		return 0, 0, 0, nil
	}
	return float64(covered) / float64(total) * 100, covered, total, nil
}

func (r *runner) gateCoverage(ctx context.Context) GateResult {
	name := GateCoverage
	if !goAvailable() {
		return r.notVerifiedNoGo(name, "coverage")
	}
	threshold := r.coverageThreshold()
	tmp, err := os.MkdirTemp("", "ciphy-coverage-*")
	if err != nil {
		return result(name, StatusNotVerified, "coverage not verified: cannot create temp dir: "+err.Error(), "check TMPDIR is writable and rerun")
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	profile := filepath.Join(tmp, "coverage.out")
	scope := r.testScope()
	out, runErr := runCommand(ctx, r.root, testTimeout, nil, "go", "test", "-coverprofile="+profile, scope)

	pct, covered, total, perr := parseCoverProfile(profile)
	profileMeasured := perr == nil && total > 0
	if !profileMeasured {
		if m := coverageLineRe.FindStringSubmatch(out); m != nil {
			if v, ferr := strconv.ParseFloat(m[1], 64); ferr == nil {
				pct, profileMeasured = v, true
			}
		}
	}
	src := r.cfg.Source
	modeNote := "quick/default mode: below-threshold coverage is WARN"
	if r.opts.Full {
		modeNote = "full mode: below-threshold coverage is FAIL"
	}
	base := fmt.Sprintf("coverage %.1f%% of statements (%d/%d statements measured, %s, threshold %.0f%%, %s)",
		pct, covered, total, src, threshold, modeNote)

	if runErr != nil {
		return result(name, StatusFail, base+"; test run failed: "+oneLine(out, 400),
			"fix the failing tests first, then raise coverage to at least the threshold")
	}
	if !profileMeasured {
		// No statements measured (typically: no tests yet). 0% is below any
		// positive threshold, so this is FAIL in full mode and WARN otherwise
		// — never a silent pass, and honestly labelled NOT VERIFIED only when
		// the measurement itself was impossible for another reason.
		if perr != nil && !os.IsNotExist(perr) {
			return result(name, StatusNotVerified,
				fmt.Sprintf("coverage not verified: cannot read cover profile (%v); config source %s, threshold %.0f%%", perr, src, threshold),
				"rerun `go test -coverprofile` manually to inspect the failure")
		}
		zero := fmt.Sprintf("coverage 0.0%% of statements (no statements measured by `go test -coverprofile=%s %s` — no tests found?; config source %s, threshold %.0f%%, %s)",
			profile, scope, src, threshold, modeNote)
		if r.opts.Full {
			return result(name, StatusFail, zero, "add tests and raise overall coverage to at least the threshold")
		}
		return result(name, StatusWarn, zero, "add tests and raise overall coverage to at least the threshold (WARN in quick mode, FAIL in --full)")
	}
	if pct < threshold {
		if r.opts.Full {
			return result(name, StatusFail, base, "add tests covering the uncovered statements until coverage reaches the threshold")
		}
		return result(name, StatusWarn, base, "add tests to reach the threshold (WARN in quick/default mode; FAIL under --full)")
	}
	return result(name, StatusPass, base, "")
}

// --- external tool gates ----------------------------------------------------

func (r *runner) toolGate(ctx context.Context, name, tool string, args ...string) GateResult {
	if !r.securityEnabled() {
		return r.skipped(name, fmt.Sprintf("%s runs only in --full/--security mode (or a default run)", tool))
	}
	path, err := exec.LookPath(tool)
	if err != nil {
		return result(name, StatusNotVerified,
			fmt.Sprintf("%s not found on PATH; gate not verified", tool),
			fmt.Sprintf("install %s and rerun (see quality/security/README.md); until then this gate is NOT VERIFIED, never a pass", tool))
	}
	_ = path
	out, err := runCommand(ctx, r.root, cmdTimeout, nil, tool, args...)
	if err != nil {
		detail := oneLine(out, 800)
		if detail == "" {
			detail = err.Error()
		}
		return result(name, StatusFail,
			fmt.Sprintf("%s %s reported findings/errors: %s", tool, strings.Join(args, " "), detail),
			fmt.Sprintf("fix the %s findings above and rerun", tool))
	}
	return result(name, StatusPass, fmt.Sprintf("%s %s: clean", tool, strings.Join(args, " ")), "")
}

func (r *runner) gateLint(ctx context.Context) GateResult {
	return r.toolGate(ctx, GateLint, "golangci-lint", "run", "./...")
}

func (r *runner) gateStaticcheck(ctx context.Context) GateResult {
	return r.toolGate(ctx, GateStaticcheck, "staticcheck", "./...")
}

func (r *runner) gateGovulncheck(ctx context.Context) GateResult {
	return r.toolGate(ctx, GateGovulncheck, "govulncheck", "./...")
}

func (r *runner) gateGosec(ctx context.Context) GateResult {
	return r.toolGate(ctx, GateGosec, "gosec", "./...")
}

// --- secret scan ------------------------------------------------------------

type secretPattern struct {
	label string
	re    *regexp.Regexp
}

// builtinSecretPatterns are deliberately narrow "obvious secret" shapes.
// The builtin scanner is a WARN-only fallback when gitleaks is unavailable —
// it is not a replacement for gitleaks and its clean result must be read as
// "no obvious patterns matched", not "no secrets exist".
var builtinSecretPatterns = []secretPattern{
	{"aws-access-key-id", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"private-key-block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"github-fine-grained-token", regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`)},
	{"github-token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`)},
	{"slack-token", regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)},
	{"openai-style-key", regexp.MustCompile(`sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}`)},
	{"quoted-credential-assignment", regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['"][^'"]{8,}['"]`)},
}

var placeholderHints = []string{"example", "placeholder", "xxxx", "changeme", "your_", "your-", "<", "${", "todo"}

func isPlaceholderValue(line string) bool {
	lower := strings.ToLower(line)
	for _, hint := range placeholderHints {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}

// trackedFiles lists git-tracked files in root; on any git failure it falls
// back to a bounded walk of likely scannable files.
func (r *runner) trackedFiles(ctx context.Context) []string {
	if toolAvailable("git") {
		out, err := runCommand(ctx, r.root, gitTimeout, nil, "git", "ls-files")
		if err == nil {
			lines := nonEmptyLines(out)
			files := make([]string, 0, len(lines))
			for _, f := range lines {
				files = append(files, filepath.Join(r.root, f))
			}
			if len(files) > 0 {
				return files
			}
		}
	}
	var files []string
	exts := map[string]bool{".go": true, ".sh": true, ".ps1": true, ".yaml": true, ".yml": true, ".json": true, ".toml": true, ".md": true, ".env": true}
	skipDirs := map[string]bool{".git": true, "vendor": true, "node_modules": true}
	_ = filepath.Walk(r.root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if skipDirs[info.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		base := filepath.Base(path)
		if exts[strings.ToLower(filepath.Ext(base))] || strings.HasPrefix(base, ".env") {
			files = append(files, path)
		}
		return nil
	})
	return files
}

func (r *runner) gateSecretScan(ctx context.Context) GateResult {
	name := GateSecretScan
	if !r.securityEnabled() {
		return r.skipped(name, "secret_scan runs only in --full/--security mode (or a default run)")
	}
	if toolAvailable("gitleaks") {
		tmp, err := os.MkdirTemp("", "ciphy-gitleaks-*")
		if err != nil {
			return result(name, StatusNotVerified, "gitleaks present but temp dir creation failed: "+err.Error(), "check TMPDIR is writable and rerun")
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		reportPath := filepath.Join(tmp, "gitleaks.json")
		out, err := runCommand(ctx, r.root, cmdTimeout, nil, "gitleaks", "detect", "--no-git", "--source", ".", "--report-format", "json", "--report-path", reportPath)
		if err != nil {
			findings := "findings present (see gitleaks JSON report from a manual run for locations; secret values are never copied into this report)"
			if data, rerr := os.ReadFile(reportPath); rerr == nil && len(data) > 0 { // #nosec G304 -- local dev-tool path under the operator's repo root
				findings = fmt.Sprintf("%d bytes of gitleaks JSON findings (locations only in the tool's own report; values redacted here)", len(data))
			}
			return result(name, StatusFail, "gitleaks detect failed: "+findings+"; output: "+oneLine(out, 300),
				"rotate/remove the leaked secret, purge it from history, and rerun")
		}
		return result(name, StatusPass, "gitleaks detect --no-git --source .: no leaks found", "")
	}

	// Builtin fallback (WARN-only): regex scan of tracked files for obvious
	// secret shapes. Findings never fail this gate (they WARN) because a
	// shape match alone cannot prove a live secret — but they are never
	// silently passed either.
	files := r.trackedFiles(ctx)
	if len(files) == 0 {
		return result(name, StatusNotVerified,
			"secret_scan not verified: gitleaks unavailable and no tracked files found to scan with the builtin fallback",
			"install gitleaks (quality/security/README.md) and rerun; builtin fallback needs git ls-files or scannable files")
	}
	var findings []string
	scanned := 0
	for _, path := range files {
		if scanned >= 5000 {
			break
		}
		rel, err := filepath.Rel(r.root, path)
		if err != nil {
			rel = path
		}
		if strings.HasPrefix(rel, ".git"+string(filepath.Separator)) || strings.HasPrefix(rel, filepath.Join("quality", "reports")) {
			continue
		}
		info, err := os.Stat(path)
		if err != nil || info.Size() > 1024*1024 {
			continue
		}
		data, err := os.ReadFile(path) // #nosec G304 -- local dev-tool path under the operator's repo root
		if err != nil || bytes.IndexByte(data[:min(len(data), 4096)], 0) >= 0 {
			continue // unreadable or binary
		}
		scanned++
		for i, line := range strings.Split(string(data), "\n") {
			for _, pat := range builtinSecretPatterns {
				if pat.re.MatchString(line) && !isPlaceholderValue(line) {
					findings = append(findings, fmt.Sprintf("%s:%d (%s)", rel, i+1, pat.label))
					break
				}
			}
		}
	}
	detail := fmt.Sprintf("builtin regex fallback (gitleaks not on PATH): scanned %d tracked file(s) for obvious secret shapes; secret values are never printed", scanned)
	if len(findings) == 0 {
		return result(name, StatusPass, detail+"; no obvious secret patterns matched (WARN-only fallback — install gitleaks for a real scan)", "")
	}
	sort.Strings(findings)
	listed := strings.Join(firstN(findings, 20), "; ")
	if len(findings) > 20 {
		listed += fmt.Sprintf("; (+%d more)", len(findings)-20)
	}
	return result(name, StatusWarn,
		detail+fmt.Sprintf("; %d potential secret(s) matched (WARN-only builtin fallback — confirm/rotate, then install gitleaks): %s", len(findings), listed),
		"confirm each location is not a live secret; rotate anything real, purge from history, install gitleaks and rerun for a FAIL-capable scan")
}

// --- architecture -----------------------------------------------------------

type archRule struct {
	subject   string // human label
	relPkg    string // e.g. internal/transport
	forbidden []string
	allowSelf bool // the subject package itself is exempt (internal/core rule)
	rule      string
}

func (r *runner) archRules() []archRule {
	return []archRule{
		{
			subject:   "internal/transport",
			relPkg:    "internal/transport",
			forbidden: []string{"internal/server", "internal/cli", "internal/tui", "internal/client"},
			rule:      "internal/transport must not import internal/{server,cli,tui,client}",
		},
		{
			subject:   "internal/core",
			relPkg:    "internal/core",
			forbidden: []string{"internal/"},
			allowSelf: true,
			rule:      "internal/core must import no other internal/* package",
		},
		{
			subject:   "internal/messaging",
			relPkg:    "internal/messaging",
			forbidden: []string{"internal/tui", "internal/cli"},
			rule:      "internal/messaging must not import internal/{tui,cli}",
		},
	}
}

// dependencyImports returns the transitive import paths of ./<relPkg>.
func (r *runner) dependencyImports(ctx context.Context, relPkg string) ([]string, string, error) {
	out, err := runCommand(ctx, r.root, cmdTimeout, nil, "go", "list", "-deps", "./"+relPkg)
	if err != nil {
		return nil, out, err
	}
	return nonEmptyLines(out), out, nil
}

func (r *runner) gateArchitecture(ctx context.Context) GateResult {
	name := GateArchitecture
	if !goAvailable() {
		return r.notVerifiedNoGo(name, "architecture")
	}
	if r.module == "" {
		return result(name, StatusNotVerified, "architecture not verified: cannot determine module path from go.mod", "ensure go.mod exists at the repository root with a module line")
	}
	var checked, missing, violations []string
	for _, rule := range r.archRules() {
		if _, err := os.Stat(filepath.Join(r.root, filepath.FromSlash(rule.relPkg))); err != nil {
			missing = append(missing, rule.subject+" (package not present yet)")
			continue
		}
		imports, out, err := r.dependencyImports(ctx, rule.relPkg)
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: go list -deps failed: %s", rule.subject, oneLine(out, 300)))
			continue
		}
		checked = append(checked, rule.subject)
		for _, imp := range imports {
			for _, prefix := range rule.forbidden {
				bad := r.module + "/" + prefix
				if imp == bad || strings.HasPrefix(imp, bad+"/") {
					if rule.allowSelf && imp == r.module+"/"+rule.relPkg {
						continue
					}
					violations = append(violations, fmt.Sprintf("%s must not import %s (rule: %s)", rule.subject, imp, rule.rule))
				}
			}
		}
	}
	if len(checked) == 0 && len(missing) > 0 {
		return result(name, StatusNotVerified,
			"architecture not verified: no checked packages present yet ("+strings.Join(missing, "; ")+")",
			"rerun once internal/{transport,core,messaging} exist; rules are documented in quality/architecture/README.md")
	}
	if len(violations) > 0 {
		detail := fmt.Sprintf("architecture violations (%d): %s", len(violations), strings.Join(firstN(violations, 10), "; "))
		if len(missing) > 0 {
			detail += "; not yet checked: " + strings.Join(missing, "; ")
		}
		return result(name, StatusFail, detail, "remove the forbidden imports (move shared types to internal/core or depend on the narrower interface)")
	}
	detail := "checked via `go list -deps`: " + strings.Join(checked, ", ")
	if len(missing) > 0 {
		detail += "; sub-checks skipped (package not present yet): " + strings.Join(missing, "; ")
	}
	return result(name, StatusPass, detail, "")
}

// --- build gates ------------------------------------------------------------

func (r *runner) gateBuildCheck(ctx context.Context) GateResult {
	name := GateBuildCheck
	if !goAvailable() {
		return r.notVerifiedNoGo(name, "build")
	}
	out, err := runCommand(ctx, r.root, testTimeout, nil, "go", "build", "./...")
	if err != nil {
		return result(name, StatusFail, "go build ./... failed: "+oneLine(out, 800), "fix the compile errors above")
	}
	return result(name, StatusPass, "go build ./...: ok", "")
}

// crossTargets is the platform matrix (GOOS/GOARCH). linux/arm64 is also the
// Termux/Android build target; runtime is NOT VERIFIED on every target —
// these builds prove compilation only (CGO_ENABLED=0, pure-Go SQLite).
var crossTargets = []string{
	"darwin/arm64", "darwin/amd64",
	"linux/amd64", "linux/arm64", "linux/arm",
	"windows/amd64",
}

func (r *runner) gateCrossPlatform(ctx context.Context) GateResult {
	name := GateCrossPlatform
	note := "build-only verification; runtime on each target platform is NOT VERIFIED (termux = linux/arm64 build target)"
	if !r.platformsEnabled() {
		return r.skipped(name, "cross-platform builds run only in --full/--platforms mode; "+note)
	}
	if !goAvailable() {
		return result(name, StatusNotVerified, "cross-platform not verified: go tool not found on PATH; "+note, "install Go and rerun")
	}
	pkgs := existingDirs(r.root, "cmd/ciphy", "cmd/ciphy-server")
	if len(pkgs) == 0 {
		return result(name, StatusNotVerified,
			"cross-platform not verified: no cmd/ciphy or cmd/ciphy-server entrypoints present yet; "+note,
			"rerun once the cmd/ entrypoints land (owned by the CLI/server lanes)")
	}
	tmp, err := os.MkdirTemp("", "ciphy-cross-*")
	if err != nil {
		return result(name, StatusNotVerified, "cross-platform not verified: cannot create temp dir: "+err.Error(), "check TMPDIR is writable and rerun")
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	var failures []string
	builds := 0
	for _, target := range crossTargets {
		goos, goarch, _ := strings.Cut(target, "/")
		for _, pkg := range pkgs {
			builds++
			outName := filepath.Join(tmp, goos+"-"+goarch+"-"+filepath.Base(pkg))
			if goos == "windows" {
				outName += ".exe"
			}
			env := []string{"GOOS=" + goos, "GOARCH=" + goarch, "CGO_ENABLED=0"}
			out, err := runCommand(ctx, r.root, crossBuildTimeout, env, "go", "build", "-o", outName, "./"+pkg)
			if err != nil {
				failures = append(failures, fmt.Sprintf("%s %s: %s", target, pkg, oneLine(out, 200)))
			}
		}
	}
	if len(failures) > 0 {
		return result(name, StatusFail,
			fmt.Sprintf("cross-platform builds failed (%d of %d): %s; %s", len(failures), builds, strings.Join(failures, "; "), note),
			"fix platform-specific compile errors (pure-Go deps only; CGO must stay disabled for cross builds)")
	}
	return result(name, StatusPass,
		fmt.Sprintf("cross-platform builds ok: %d builds (%s) for %s; %s", builds, strings.Join(crossTargets, ", "), strings.Join(pkgs, ", "), note), "")
}

// --- dependencies / SBOM ----------------------------------------------------

func (r *runner) gateDependencyScan(ctx context.Context) GateResult {
	name := GateDependencyScan
	if !goAvailable() {
		return r.notVerifiedNoGo(name, "dependency scan")
	}
	out, err := runCommand(ctx, r.root, cmdTimeout, nil, "go", "list", "-m", "all")
	if err != nil {
		return result(name, StatusFail, "go list -m all failed: "+oneLine(out, 600), "fix go.mod/go.sum (run `go mod tidy`) and rerun")
	}
	modules := nonEmptyLines(out)
	licenses := licenseFilesAtRoot(r.root)
	detail := fmt.Sprintf("go list -m all: %d module(s) resolved; %d license file(s) at repo root (%s)",
		len(modules), len(licenses), strings.Join(orNone(licenses), ", "))
	return result(name, StatusPass, detail, "")
}

func licenseFilesAtRoot(root string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		upper := strings.ToUpper(e.Name())
		if upper == "LICENSE" || strings.HasPrefix(upper, "LICENSE") || strings.HasPrefix(upper, "COPYING") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	return files
}

func (r *runner) gateSBOM(ctx context.Context) GateResult {
	name := GateSBOM
	if !goAvailable() {
		return r.notVerifiedNoGo(name, "sbom")
	}
	// Compact text format: the runner merges stderr and caps captured
	// output, which makes the -json stream fragile (truncation). One
	// "path|version|main" line per module is robust and complete.
	out, err := runCommand(ctx, r.root, cmdTimeout, nil, "go", "list", "-m", "-f", "{{.Path}}|{{.Version}}|{{.Main}}", "all")
	if err != nil {
		return result(name, StatusFail, "sbom generation failed (go list -m): "+oneLine(out, 600),
			"fix go.mod/go.sum and rerun; dependency-report.json will carry the error note")
	}
	components := sbomComponentsFromText(out)
	bom := buildSBOM(r, components)
	if data, merr := json.MarshalIndent(bom, "", "  "); merr == nil {
		r.artifacts["sbom"] = append(data, '\n')
	}
	return result(name, StatusPass,
		fmt.Sprintf("CycloneDX-style SBOM generated from `go list -m all`: %d component(s) (see dependency-report.json)", len(components)), "")
}

func sbomComponentsFromText(out string) []map[string]any {
	var components []map[string]any
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(strings.TrimSpace(line), "|")
		if len(parts) != 3 || parts[0] == "" || parts[2] == "true" {
			continue
		}
		components = append(components, map[string]any{
			"type":    "library",
			"bom-ref": parts[0] + "@" + parts[1],
			"name":    parts[0],
			"version": parts[1],
			"purl":    "pkg:golang/" + parts[0] + "@" + parts[1],
		})
	}
	if components == nil {
		components = []map[string]any{}
	}
	sort.Slice(components, func(i, j int) bool {
		return fmt.Sprintf("%v", components[i]["bom-ref"]) < fmt.Sprintf("%v", components[j]["bom-ref"])
	})
	return components
}

// buildSBOM assembles the CycloneDX-ish document stored in
// dependency-report.json. "CycloneDX-ish" because v1 emits the subset above
// (no license resolution, no hashes) — the document says so itself.
func buildSBOM(r *runner, components []map[string]any) map[string]any {
	return map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"metadata": map[string]any{
			"generator": "ciphy internal/quality (go list -m -json all)",
			"note":      "Subset SBOM: components only; licenses/hashes not resolved in v1. NOT a complete CycloneDX document.",
			"module":    r.module,
		},
		"components": components,
	}
}

// --- installer / shell ------------------------------------------------------

func (r *runner) gateInstallationCheck(ctx context.Context) GateResult {
	name := GateInstallationCheck
	script := filepath.Join(r.root, "install.sh")
	if _, err := os.Stat(script); err != nil {
		return result(name, StatusNotVerified,
			"installation_check not verified: install.sh not present at the repository root (owned by another lane)",
			"once install.sh lands this gate runs `bash -n install.sh`; treat the installer as unverified until then")
	}
	if !toolAvailable("bash") {
		return result(name, StatusNotVerified, "installation_check not verified: bash not found on PATH", "install/run under bash and rerun")
	}
	out, err := runCommand(ctx, r.root, cmdTimeout, nil, "bash", "-n", "install.sh")
	if err != nil {
		return result(name, StatusFail, "bash -n install.sh failed: "+oneLine(out, 400), "fix the shell syntax errors in install.sh")
	}
	return result(name, StatusPass, "bash -n install.sh: syntax ok (syntax check only — the installer was not executed)", "")
}

func (r *runner) gateShellcheck(ctx context.Context) GateResult {
	name := GateShellcheck
	if !r.securityEnabled() {
		return r.skipped(name, "shellcheck runs only in --full/--security mode (or a default run)")
	}
	if !toolAvailable("shellcheck") {
		return result(name, StatusNotVerified, "shellcheck not found on PATH; gate not verified",
			"install shellcheck (quality/security/README.md) and rerun")
	}
	var scripts []string
	for _, rel := range []string{"install.sh", filepath.Join("quality", "check-all.sh")} {
		if _, err := os.Stat(filepath.Join(r.root, rel)); err == nil {
			scripts = append(scripts, rel)
		}
	}
	scriptsDir := filepath.Join(r.root, "scripts")
	_ = filepath.Walk(scriptsDir, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(path, ".sh") {
			if rel, rerr := filepath.Rel(r.root, path); rerr == nil {
				scripts = append(scripts, rel)
			}
		}
		return nil
	})
	if len(scripts) == 0 {
		return result(name, StatusNotVerified, "shellcheck not verified: no shell scripts found (install.sh, quality/check-all.sh, scripts/*.sh)", "rerun once shell scripts exist")
	}
	sort.Strings(scripts)
	out, err := runCommand(ctx, r.root, cmdTimeout, nil, "shellcheck", scripts...)
	if err != nil {
		return result(name, StatusFail, fmt.Sprintf("shellcheck reported findings on %s: %s", strings.Join(scripts, ", "), oneLine(out, 800)),
			"fix the shellcheck findings above")
	}
	return result(name, StatusPass, fmt.Sprintf("shellcheck clean on %s", strings.Join(scripts, ", ")), "")
}

// --- small helpers ----------------------------------------------------------

func nonEmptyLines(s string) []string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			lines = append(lines, t)
		}
	}
	return lines
}

func firstN(items []string, n int) []string {
	if len(items) <= n {
		return items
	}
	return items[:n]
}

func orNone(items []string) []string {
	if len(items) == 0 {
		return []string{"none found"}
	}
	return items
}

// oneLine collapses tool output to a single bounded line for Detail fields.
func oneLine(s string, limit int) string {
	s = strings.Join(nonEmptyLines(s), " | ")
	if s == "" {
		return "(no output)"
	}
	if len(s) > limit {
		s = s[:limit] + "...[truncated]"
	}
	return s
}
