package quality

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultReportDir is where reports go when WriteReports is given "" —
// quality/reports/latest relative to the working directory (normally the
// repository root when the CLI runs).
const DefaultReportDir = "quality/reports/latest"

// String renders a human-readable summary: overall verdict, commit/version,
// timing, per-gate status lines, and a counts line. SKIPPED and
// NOT VERIFIED gates are listed as themselves — never folded into PASS.
func (r *Report) String() string {
	if r == nil {
		return "quality: no report"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Ciphy quality — OVERALL: %s\n", r.Overall)
	fmt.Fprintf(&b, "commit %s · version %s · started %s · finished %s (%.3fs)\n",
		orUnknown(r.Commit), orUnknown(r.Version),
		r.StartedAt.Format(time.RFC3339), r.FinishedAt.Format(time.RFC3339),
		r.FinishedAt.Sub(r.StartedAt).Seconds())
	counts := map[Status]int{}
	for _, res := range r.Results {
		counts[res.Status]++
		fmt.Fprintf(&b, "  %-20s %-12s %8s  %s\n", res.Name, string(res.Status), res.Duration.Round(time.Millisecond), oneLine(res.Detail, 220))
		if res.Remediation != "" && res.Status != StatusPass {
			fmt.Fprintf(&b, "  %-20s %-12s %8s  remediation: %s\n", "", "", "", oneLine(res.Remediation, 220))
		}
	}
	fmt.Fprintf(&b, "gates: %d PASS, %d FAIL, %d WARN, %d SKIPPED, %d NOT VERIFIED (skipped/not-verified are never passes)\n",
		counts[StatusPass], counts[StatusFail], counts[StatusWarn], counts[StatusSkipped], counts[StatusNotVerified])
	return b.String()
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unknown"
	}
	return s
}

// WriteReports writes the full report set into dir (default
// DefaultReportDir when empty):
//
//	summary.md                 human summary (same content class as String())
//	summary.json               the Report as JSON
//	lint-report.txt            formatting/vet/lint/staticcheck gate lines
//	coverage-report.txt        coverage gate line + threshold note
//	security-report.json       govulncheck/gosec/secret_scan/staticcheck gates
//	architecture-report.json   architecture gate + the enforced rules
//	platform-report.json       cross_platform gate + target matrix/notes
//	dependency-report.json     CycloneDX-ish SBOM (from `go list -m -json all`
//	                           when this Report came from Run; otherwise a
//	                           valid minimal SBOM derived from the results)
//	test-results/placeholder.txt  placeholder noting go test JSON is not
//	                           emitted in v1 (gate outputs live in summary.*)
func (r *Report) WriteReports(dir string) error {
	if r == nil {
		return fmt.Errorf("quality: WriteReports on nil Report")
	}
	if dir == "" {
		dir = DefaultReportDir
	}
	if err := os.MkdirAll(filepath.Join(dir, "test-results"), 0o750); err != nil {
		return fmt.Errorf("quality: create report dir: %w", err)
	}
	write := func(name string, data []byte) error {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return fmt.Errorf("quality: write %s: %w", name, err)
		}
		return nil
	}

	summaryJSON, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("quality: marshal summary.json: %w", err)
	}
	files := []struct {
		name string
		data []byte
	}{
		{"summary.md", []byte(r.markdown())},
		{"summary.json", append(summaryJSON, '\n')},
		{"lint-report.txt", []byte(r.lintReport())},
		{"coverage-report.txt", []byte(r.coverageReport())},
		{"security-report.json", r.securityReport()},
		{"architecture-report.json", r.architectureReport()},
		{"platform-report.json", r.platformReport()},
		{"dependency-report.json", r.dependencyReport()},
		{filepath.Join("test-results", "placeholder.txt"), []byte("No per-test JSON/XML is emitted in v1.\nUnit/race test outcomes are gates in ../summary.md and ../summary.json\n(unit_tests, race_tests); run `go test -json ./...` manually for raw events.\nThis placeholder exists so consumers can rely on test-results/ being present.\n")},
	}
	for _, f := range files {
		if err := write(f.name, f.data); err != nil {
			return err
		}
	}
	return nil
}

func (r *Report) markdown() string {
	var b strings.Builder
	b.WriteString("# Ciphy quality report\n\n")
	fmt.Fprintf(&b, "- **Overall:** %s\n", r.Overall)
	fmt.Fprintf(&b, "- **Commit:** `%s`\n", orUnknown(r.Commit))
	fmt.Fprintf(&b, "- **Version:** `%s`\n", orUnknown(r.Version))
	fmt.Fprintf(&b, "- **Started:** %s\n", r.StartedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Finished:** %s\n\n", r.FinishedAt.Format(time.RFC3339))
	b.WriteString("Statuses are PASS / FAIL / WARN / SKIPPED / NOT VERIFIED. SKIPPED and NOT VERIFIED are never passes; the overall verdict is PASS only when every gate passed.\n\n")
	b.WriteString("| Gate | Status | Duration | Detail | Remediation |\n")
	b.WriteString("|---|---|---:|---|---|\n")
	for _, res := range r.Results {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			mdCell(res.Name), mdCell(string(res.Status)), mdCell(res.Duration.Round(time.Millisecond).String()),
			mdCell(res.Detail), mdCell(res.Remediation))
	}
	if len(r.Results) == 0 {
		b.WriteString("| _(no gates run)_ | NOT VERIFIED | | report contains no gate results | rerun `ciphy quality` |\n")
	}
	b.WriteString("\nGenerated by `ciphy quality` (internal/quality). See quality/README.md.\n")
	return b.String()
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(s)
	return strings.TrimSpace(s)
}

func (r *Report) gate(name string) (GateResult, bool) {
	for _, res := range r.Results {
		if res.Name == name {
			return res, true
		}
	}
	return GateResult{}, false
}

func (r *Report) gatesNamed(names ...string) []GateResult {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	var out []GateResult
	for _, res := range r.Results {
		if want[res.Name] {
			out = append(out, res)
		}
	}
	if out == nil {
		out = []GateResult{}
	}
	return out
}

func gateLine(res GateResult, present bool, absentNote string) string {
	if !present {
		return fmt.Sprintf("%-20s NOT VERIFIED  %s\n", "?", absentNote)
	}
	line := fmt.Sprintf("%-20s %-12s %-10s %s\n", res.Name, string(res.Status), res.Duration.Round(time.Millisecond), res.Detail)
	if res.Remediation != "" && res.Status != StatusPass {
		line += fmt.Sprintf("%-20s %-12s %-10s remediation: %s\n", "", "", "", res.Remediation)
	}
	return line
}

func (r *Report) lintReport() string {
	var b strings.Builder
	b.WriteString("Ciphy lint report (formatting, vet, golangci-lint, staticcheck)\n")
	b.WriteString("A tool that is not installed is NOT VERIFIED here — never a pass.\n\n")
	found := false
	for _, name := range []string{GateFormatting, GateVet, GateLint, GateStaticcheck} {
		res, ok := r.gate(name)
		if ok {
			found = true
		}
		b.WriteString(gateLine(res, ok, name+" gate not present in this report"))
	}
	if !found {
		b.WriteString("\n(no lint gates present in this report)\n")
	}
	return b.String()
}

func (r *Report) coverageReport() string {
	var b strings.Builder
	b.WriteString("Ciphy coverage report\n")
	b.WriteString("Threshold: 35% overall interim (ADR-0006 ratchet toward the 80% spec target; embedded default; quality/quality-config.yaml overall_percent/full_percent override when readable by the tiny v1 parser). Below threshold is FAIL in --full mode and WARN otherwise. new_code_percent/per_package_percent (90) are documented targets in quality-config.yaml but are NOT enforced in v1.\n\n")
	res, ok := r.gate(GateCoverage)
	b.WriteString(gateLine(res, ok, "coverage gate not present in this report"))
	return b.String()
}

func mustJSON(v any) []byte {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		data = []byte("{\"error\": \"failed to marshal report section\"}\n")
		return data
	}
	return append(data, '\n')
}

func (r *Report) securityReport() []byte {
	gates := r.gatesNamed(GateGovulncheck, GateGosec, GateSecretScan, GateStaticcheck)
	return mustJSON(map[string]any{
		"generated_at": r.FinishedAt.Format(time.RFC3339),
		"commit":       orUnknown(r.Commit),
		"overall":      r.Overall,
		"note":         "NOT VERIFIED gates mean the tool was unavailable or the gate did not run — never a pass. Builtin secret_scan findings are WARN-only by design (see gate detail text); secret values are never copied into reports.",
		"gates":        gates,
	})
}

func architectureRulesText() []string {
	return []string{
		"internal/transport must not import internal/{server,cli,tui,client}",
		"internal/core must import no other internal/* package",
		"internal/messaging must not import internal/{tui,cli}",
	}
}

func (r *Report) architectureReport() []byte {
	gates := r.gatesNamed(GateArchitecture)
	return mustJSON(map[string]any{
		"generated_at": r.FinishedAt.Format(time.RFC3339),
		"commit":       orUnknown(r.Commit),
		"overall":      r.Overall,
		"method":       "go list -deps per subject package; packages not yet present are reported as unchecked sub-checks, never as passes",
		"rules":        architectureRulesText(),
		"gates":        gates,
	})
}

func (r *Report) platformReport() []byte {
	gates := r.gatesNamed(GateCrossPlatform)
	return mustJSON(map[string]any{
		"generated_at":         r.FinishedAt.Format(time.RFC3339),
		"commit":               orUnknown(r.Commit),
		"overall":              r.Overall,
		"platforms":            crossTargets,
		"entrypoints":          []string{"./cmd/ciphy", "./cmd/ciphy-server"},
		"termux_note":          "linux/arm64 is the Termux/Android build target",
		"runtime_verification": "NOT VERIFIED on every target: cross-platform gate proves compilation only (CGO_ENABLED=0)",
		"gates":                gates,
	})
}

// dependencyReport returns the SBOM captured during Run when available;
// otherwise it derives a valid minimal CycloneDX-ish document from the
// dependency_scan/sbom gate results so hand-built Reports still produce a
// parseable dependency-report.json.
func (r *Report) dependencyReport() []byte {
	if len(r.artifacts["sbom"]) > 0 {
		return r.artifacts["sbom"]
	}
	note := "SBOM not generated in this report (dependency-report.json derived from gate results; run `ciphy quality` for the real SBOM)"
	if res, ok := r.gate(GateSBOM); ok {
		note += "; sbom gate: " + oneLine(res.Detail, 300)
	}
	if res, ok := r.gate(GateDependencyScan); ok {
		note += "; dependency_scan gate: " + oneLine(res.Detail, 300)
	}
	return mustJSON(map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.5",
		"version":     1,
		"metadata": map[string]any{
			"generator": "ciphy internal/quality (fallback; no SBOM artifact)",
			"note":      note,
		},
		"components": []any{},
	})
}
