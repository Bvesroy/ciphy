# Testing gates

## Scopes by mode

| Gate | Quick | Default / security / platforms | Full |
|---|---|---|---|
| `unit_tests` | `go test ./internal/...` | `go test ./...` | `go test ./...` |
| `race_tests` | SKIPPED | SKIPPED | `go test -race ./internal/...` |
| `coverage` | WARN below 80% | WARN below 80% | FAIL below 80% |

## Coverage mechanics

`go test -coverprofile=<temp file>` runs with the mode's scope; the profile
is parsed directly (executed statements ÷ total statements) and the
percentage lands in the gate detail with the threshold and config source.
If the test run fails, the coverage gate also FAILs (it does not hide
behind a partial percentage). If **no statements are measured** (typically
no tests exist yet), coverage is reported as 0.0% — FAIL in `--full`, WARN
otherwise — never NOT VERIFIED-by-stealth and never a pass.

Threshold source: `overall_percent` / `full_percent` from
`quality/quality-config.yaml` when the tiny v1 parser can read them,
otherwise the embedded 80% defaults (see `../README.md`). The 90%
`new_code_percent` / `per_package_percent` values in that file are
documented targets for future enforcement; v1 does not compute them.

## Race tests

`go test -race` needs cgo and a C toolchain; the gate forces
`CGO_ENABLED=1`. A missing C toolchain surfaces as a FAIL with the compiler
error in the detail — install a C toolchain rather than treating it as
environmental noise. Race tests cover `./internal/...` only (matching the
spec); binaries under `cmd/` are exercised by the normal test scope in
full/default modes.

## Test-result artifacts

v1 does not emit per-test JUnit/JSON files. `test-results/placeholder.txt`
in the report directory exists so consumers can rely on the directory being
present; authoritative outcomes are the `unit_tests`/`race_tests` gates in
`summary.md`/`summary.json`. For raw events run `go test -json ./...`
yourself.
