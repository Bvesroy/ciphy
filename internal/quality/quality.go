// Package quality runs Ciphy's deterministic quality gates and writes
// machine- and human-readable reports (see docs/architecture/interface-contract.md,
// "Quality contract", and quality/README.md).
//
// Status vocabulary is deliberately strict: PASS / FAIL / WARN / SKIPPED /
// NOT VERIFIED. A gate that did not run is SKIPPED or NOT VERIFIED — it is
// never counted as a pass. The Report.Overall aggregate is FAIL if any gate
// failed, PASS_WITH_WARNINGS if any gate is WARN, SKIPPED or NOT VERIFIED,
// and PASS only when every gate passed. The CLI is expected to exit non-zero
// only on Overall == FAIL.
//
// Configuration: the embedded defaults in this file mirror
// quality/quality-config.yaml and quality/quality-gates.yaml. There is no
// YAML library dependency in v1 (go.mod must not grow one for this package);
// instead a tiny line parser reads only the documented keys from
// quality/quality-config.yaml when the file is present (mode,
// overall_percent, full_percent) and silently falls back to the embedded
// defaults otherwise. See parseQualityConfig and quality/README.md.
package quality

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// Status is the verdict of a single gate.
type Status string

const (
	StatusPass        Status = "PASS"
	StatusFail        Status = "FAIL"
	StatusWarn        Status = "WARN"
	StatusSkipped     Status = "SKIPPED"
	StatusNotVerified Status = "NOT VERIFIED"
)

// Overall verdicts stored in Report.Overall.
const (
	OverallPass             = "PASS"
	OverallPassWithWarnings = "PASS_WITH_WARNINGS"
	OverallFail             = "FAIL"
)

// Options selects which gates Run executes. The zero value is a standard
// (non-full) run: core gates plus the security/static tools when they are
// installed on PATH, with a WARN (not FAIL) below-threshold coverage verdict.
//
//   - Quick:      test scope is ./internal/... and coverage below threshold
//     is WARN. Race tests and cross-platform builds are SKIPPED.
//   - Full:       test scope is ./..., race tests run, coverage below
//     threshold is FAIL, cross-platform builds run, all tool gates enabled.
//   - Security:   enables the external security/static gates (lint,
//     staticcheck, govulncheck, gosec, secret scan, shellcheck) even in
//     quick mode.
//   - Platforms:  enables cross-platform build checks even in quick mode.
//   - Root:       repository root the gate commands run in (default ".").
//   - ReportDir:  accepted for CLI convenience; Run itself does not write
//     reports. Callers pass the destination to Report.WriteReports.
type Options struct {
	Quick     bool
	Full      bool
	Security  bool
	Platforms bool
	Root      string
	ReportDir string
}

// GateResult is the outcome of one gate. Detail is a concise, evidence-
// bearing summary (never a bare claim); Remediation says what to do when the
// status is not PASS.
type GateResult struct {
	Name        string        `json:"name"`
	Status      Status        `json:"status"`
	Detail      string        `json:"detail"`
	Remediation string        `json:"remediation,omitempty"`
	Duration    time.Duration `json:"duration_ns"`
}

// Report is the aggregate result of a Run. The unexported artifacts cache
// holds generated payloads (the SBOM JSON) produced during Run so that
// WriteReports can emit dependency-report.json without re-running tools; it
// is never required — WriteReports falls back to deriving every file from
// Results alone, so a hand-built Report still writes valid reports.
type Report struct {
	StartedAt  time.Time    `json:"started_at"`
	FinishedAt time.Time    `json:"finished_at"`
	Commit     string       `json:"commit"`
	Version    string       `json:"version"`
	Results    []GateResult `json:"results"`
	Overall    string       `json:"overall"`

	artifacts map[string][]byte
}

// Embedded defaults mirroring quality/quality-config.yaml. Keep the two in
// sync; the YAML files are the human/release registry, these constants are
// what v1 actually enforces.
const (
	defaultMode            = "strict"
	defaultCoveragePercent = 35.0 // overall_percent (ADR-0006 interim ratchet; spec target 80)
	defaultFullCoveragePct = 35.0 // full_percent (ADR-0006 interim ratchet; spec target 80)
	coverageConfigSource   = "embedded defaults"
	coverageConfigFile     = "quality/quality-config.yaml"
	cmdTimeout             = 300 * time.Second // cold-cache scanner runs (govulncheck DB fetch) need headroom
	testTimeout            = 300 * time.Second
	crossBuildTimeout      = 180 * time.Second
	gitTimeout             = 15 * time.Second
	maxCapturedOutput      = 12000
)

// qualityConfig is the subset of quality/quality-config.yaml that v1 reads.
// Only the keys documented in quality/README.md are honoured; everything
// else in the YAML (threshold targets such as new_code_percent, release
// requirements, gate registry entries) is documentation for release tooling
// and is intentionally not enforced by this package yet.
type qualityConfig struct {
	Mode           string
	OverallPercent float64
	FullPercent    float64
	Source         string // "embedded defaults" or a file path
}

// Run executes every applicable gate sequentially (deterministic order) in
// opts.Root and returns the aggregate Report. Gate failures are reported in
// the Report, not as an error: a non-nil error means the run itself could
// not be performed (e.g. Root does not exist).
func Run(ctx context.Context, opts Options) (*Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	root := opts.Root
	if root == "" {
		root = "."
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		if err != nil {
			return nil, fmt.Errorf("quality: root %q: %w", root, err)
		}
		return nil, fmt.Errorf("quality: root %q is not a directory", root)
	}

	r := &runner{
		root:      root,
		opts:      opts,
		cfg:       parseQualityConfig(root),
		artifacts: make(map[string][]byte),
		module:    modulePath(root),
	}

	report := &Report{
		StartedAt: time.Now().UTC(),
		Commit:    commitHash(ctx, root),
		Version:   reportVersion(),
		artifacts: r.artifacts,
	}

	type gateFunc func(context.Context) GateResult
	gates := []gateFunc{
		r.gateFormatting,
		r.gateVet,
		r.gateUnitTests,
		r.gateRaceTests,
		r.gateCoverage,
		r.gateLint,
		r.gateStaticcheck,
		r.gateGovulncheck,
		r.gateGosec,
		r.gateSecretScan,
		r.gateArchitecture,
		r.gateBuildCheck,
		r.gateCrossPlatform,
		r.gateDependencyScan,
		r.gateSBOM,
		r.gateInstallationCheck,
		r.gateShellcheck,
	}
	for _, gate := range gates {
		start := time.Now()
		result := gate(ctx)
		result.Duration = time.Since(start).Round(time.Millisecond)
		report.Results = append(report.Results, result)
	}

	report.FinishedAt = time.Now().UTC()
	report.Overall = overallOf(report.Results)
	return report, nil
}

// overallOf applies the aggregate rule: FAIL beats everything; any
// WARN/SKIPPED/NOT VERIFIED yields PASS_WITH_WARNINGS (a skipped gate is
// never a pass); PASS only when every gate passed. An empty result set is
// PASS_WITH_WARNINGS, never a silent PASS.
func overallOf(results []GateResult) string {
	if len(results) == 0 {
		return OverallPassWithWarnings
	}
	overall := OverallPass
	for _, res := range results {
		switch res.Status {
		case StatusFail:
			return OverallFail
		case StatusPass:
		default: // WARN, SKIPPED, NOT VERIFIED, or anything unexpected
			overall = OverallPassWithWarnings
		}
	}
	return overall
}

// Gate names, in deterministic run order. Kept as constants so report.go and
// the YAML registry share one spelling.
const (
	GateFormatting        = "formatting"
	GateVet               = "vet"
	GateUnitTests         = "unit_tests"
	GateRaceTests         = "race_tests"
	GateCoverage          = "coverage"
	GateLint              = "lint"
	GateStaticcheck       = "staticcheck"
	GateGovulncheck       = "govulncheck"
	GateGosec             = "gosec"
	GateSecretScan        = "secret_scan"
	GateArchitecture      = "architecture"
	GateBuildCheck        = "build_check"
	GateCrossPlatform     = "cross_platform"
	GateDependencyScan    = "dependency_scan"
	GateSBOM              = "sbom"
	GateInstallationCheck = "installation_check"
	GateShellcheck        = "shellcheck"
)

// parseQualityConfig reads the documented subset of
// <root>/quality/quality-config.yaml, if present:
//
//	mode:            (string, recorded; v1 does not change thresholds by mode)
//	overall_percent: (float, coverage threshold for non-full runs)
//	full_percent:    (float, coverage threshold for --full runs)
//
// All other keys (new_code_percent, per_package_percent, security block
// severities, release requirements) are documentation-only in v1 and are
// ignored here. Missing file or malformed values fall back to the embedded
// defaults; parsing never fails a run.
func parseQualityConfig(root string) qualityConfig {
	cfg := qualityConfig{
		Mode:           defaultMode,
		OverallPercent: defaultCoveragePercent,
		FullPercent:    defaultFullCoveragePct,
		Source:         coverageConfigSource,
	}
	path := filepath.Join(root, "quality", "quality-config.yaml")
	data, err := os.ReadFile(path) // #nosec G304 -- local dev-tool path under the operator's repo root
	if err != nil {
		return cfg
	}
	cfg.Source = coverageConfigFile
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if i := strings.Index(value, " #"); i >= 0 { // strip trailing comment
			value = strings.TrimSpace(value[:i])
		}
		switch key {
		case "mode":
			if value != "" {
				cfg.Mode = strings.Trim(value, `"'`)
			}
		case "overall_percent":
			if v, err := strconv.ParseFloat(value, 64); err == nil && v > 0 && v <= 100 {
				cfg.OverallPercent = v
			}
		case "full_percent":
			if v, err := strconv.ParseFloat(value, 64); err == nil && v > 0 && v <= 100 {
				cfg.FullPercent = v
			}
		}
	}
	return cfg
}

// modulePath extracts the module path from go.mod ("module <path>" line) so
// the architecture gate can recognise this module's own internal packages.
// Falls back to "" when unreadable; callers then report NOT VERIFIED.
func modulePath(root string) string {
	data, err := os.ReadFile(filepath.Join(root, "go.mod")) // #nosec G304 -- local dev-tool path under the operator's repo root
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "module" {
			return fields[1]
		}
	}
	return ""
}

// commitHash returns the full HEAD commit hash in root, or "unknown" when
// git is unavailable or the tree is not a repository.
func commitHash(ctx context.Context, root string) string {
	if _, err := exec.LookPath("git"); err != nil {
		return "unknown"
	}
	out, err := runCommand(ctx, root, gitTimeout, nil, "git", "rev-parse", "HEAD")
	if err != nil {
		return "unknown"
	}
	if hash := strings.TrimSpace(out); hash != "" {
		return hash
	}
	return "unknown"
}

// reportVersion reports the build version: $CIPHY_VERSION if set, else the
// main module version from build info, else "dev".
func reportVersion() string {
	if v := strings.TrimSpace(os.Getenv("CIPHY_VERSION")); v != "" {
		return v
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

// goAvailable reports whether the go tool is on PATH.
func goAvailable() bool {
	_, err := exec.LookPath("go")
	return err == nil
}

// toolAvailable is exec.LookPath by another name, for readable gates.
func toolAvailable(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// existingDirs returns the subset of root-relative dirs that exist, so gates
// never pass a not-yet-created path (e.g. cmd/) to a tool and misreport the
// resulting lstat error as a code failure.
func existingDirs(root string, rels ...string) []string {
	var dirs []string
	for _, rel := range rels {
		if info, err := os.Stat(filepath.Join(root, rel)); err == nil && info.IsDir() {
			dirs = append(dirs, rel)
		}
	}
	return dirs
}

// tailTrunc bounds captured tool output kept in a Detail. The tail is kept
// because go compilers/tools print the actionable summary last.
func tailTrunc(s string, limit int) string {
	s = strings.TrimSpace(s)
	if len(s) <= limit {
		return s
	}
	return "...[truncated]...\n" + s[len(s)-limit:]
}
