# Ciphy quality

Deterministic quality gates for the Ciphy Go codebase. Everything here runs
real commands and reports evidence; nothing is scored by an LLM and nothing
is silently treated as passed.

## Run it

```sh
ciphy quality                  # default run (core + security tools if installed)
ciphy quality --quick          # fast: ./internal/... tests, WARN-level coverage
ciphy quality --full           # everything: ./... tests, -race, strict coverage, cross-platform
ciphy quality --security       # core + external security/static tools
ciphy quality --platforms      # core + cross-platform builds
```

Without the built binary, or via the wrapper scripts (both propagate
failure — no `|| true` masking anywhere):

```sh
./quality/check-all.sh         # go run ./cmd/ciphy quality --full (fallback: go test ./... only while cmd/ciphy is absent)
pwsh ./quality/check-all.ps1   # PowerShell equivalent
make verify   # make quality / test / security / release-check  (Makefile owned by another lane)
```

Reports land in `quality/reports/latest/` (override with the CLI/config
report dir where supported).

## Statuses — skipped is never a pass

| Status | Meaning |
|---|---|
| `PASS` | The gate ran and its check succeeded. |
| `FAIL` | The gate ran and its check failed. |
| `WARN` | The gate ran; a non-failing problem was found (e.g. quick-mode coverage below threshold, builtin-fallback secret matches). |
| `SKIPPED` | The gate does not run in this mode (e.g. race tests outside `--full`). |
| `NOT VERIFIED` | The gate should run but could not: tool missing from PATH, file/package/entrypoint not present yet, measurement impossible. |

**Overall verdict:** `FAIL` if any gate FAILs; otherwise
`PASS_WITH_WARNINGS` if any gate is WARN, SKIPPED or NOT VERIFIED;
`PASS` only when *every* gate passed. The CLI exits non-zero only on
`FAIL`. A quick run therefore normally ends `PASS_WITH_WARNINGS` — that is
the honest signal that `--full` verification has not happened.

## Gates (run order)

| Gate | Command / check | Notes |
|---|---|---|
| `formatting` | `gofmt -l internal cmd` | FAIL lists unformatted files. |
| `vet` | `go vet ./...` | |
| `unit_tests` | `go test ./...` (quick: `./internal/...`) | |
| `race_tests` | `go test -race ./internal/...` | `--full` only; otherwise SKIPPED. |
| `coverage` | `go test -coverprofile=<tmp>`, profile parsed | 80% overall; FAIL below in `--full`, WARN below otherwise. No statements measured = 0% (FAIL full / WARN otherwise). |
| `lint` | `golangci-lint run ./...` | NOT VERIFIED if not on PATH. |
| `staticcheck` | `staticcheck ./...` | NOT VERIFIED if not on PATH. |
| `govulncheck` | `govulncheck ./...` | NOT VERIFIED if not on PATH. |
| `gosec` | `gosec ./...` | NOT VERIFIED if not on PATH. |
| `secret_scan` | `gitleaks detect --no-git --source .` | If gitleaks is absent: builtin regex fallback over git-tracked files, **WARN-only**, labelled builtin. Secret values are never printed. |
| `architecture` | `go list -deps` import rules | See [architecture/README.md](architecture/README.md). |
| `build_check` | `go build ./...` | |
| `cross_platform` | GOOS/GOARCH builds ×6 targets × entrypoints | Build-only; runtime NOT VERIFIED. `--full`/`--platforms` only. See [compatibility/README.md](compatibility/README.md). |
| `dependency_scan` | `go list -m all` | Reports module count + root license files. |
| `sbom` | `go list -m -json all` → CycloneDX-ish JSON | PASS iff generated. See [release/README.md](release/README.md). |
| `installation_check` | `bash -n install.sh` | NOT VERIFIED while `install.sh` is absent. Syntax only; installer is never executed. |
| `shellcheck` | `shellcheck` on repo shell scripts | NOT VERIFIED if not on PATH. |

Per-gate timeouts bound every command (tests/race 300s, cross builds 180s
each, most others 120s). Gates run sequentially in the order above.

## Reports (`quality/reports/latest/`)

| File | Contents |
|---|---|
| `summary.md` | Human summary: overall verdict, commit, version, timestamps, gate table. |
| `summary.json` | The full `Report` as JSON. |
| `lint-report.txt` | formatting / vet / lint / staticcheck lines. |
| `coverage-report.txt` | coverage line + threshold note. |
| `security-report.json` | govulncheck, gosec, secret_scan, staticcheck gates. |
| `architecture-report.json` | architecture gate + enforced rules. |
| `platform-report.json` | cross_platform gate + target matrix + notes. |
| `dependency-report.json` | CycloneDX-ish SBOM from `go list -m -json all`. |
| `test-results/placeholder.txt` | Placeholder: v1 emits no per-test JSON/XML; test outcomes are the `unit_tests`/`race_tests` gates in `summary.*`. |

## YAML files: what v1 actually enforces

`quality/quality-config.yaml` and `quality/quality-gates.yaml` are the
human/release registry (Spec Part 10: `mode: strict`, 80/90 thresholds,
security block on critical/high, release requires sbom/checksum/signature/
cross-platform). **v1 has no YAML library dependency** (go.mod must not grow
one for this package). Instead:

- the **embedded defaults** in `internal/quality/quality.go` mirror the YAML
  files and are what actually runs;
- a **tiny line parser** reads only three documented keys from
  `quality/quality-config.yaml` if present — `mode`, `overall_percent`,
  `full_percent` — and falls back to the embedded defaults otherwise
  (missing file or malformed values never fail a run);
- everything else in the YAML (90% new-code/per-package targets, severity
  lists, release requirements, the gate registry flags) is documented
  contract for release tooling and future enforcement, **not** enforced by
  the v1 quality command. Where YAML and code disagree, the code is
  authoritative for verdicts — fix the YAML.

## Sub-guides

- [architecture/README.md](architecture/README.md) — import rules.
- [security/README.md](security/README.md) — scanners, builtin fallback limits.
- [compatibility/README.md](compatibility/README.md) — platform matrix, Termux.
- [testing/README.md](testing/README.md) — test scopes, race, coverage.
- [release/README.md](release/README.md) — SBOM and release checklist honesty.
