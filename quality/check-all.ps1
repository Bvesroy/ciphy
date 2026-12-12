# Ciphy full quality check (PowerShell equivalent of check-all.sh).
#
# Runs the real quality command when the CLI entrypoint exists:
#   go run ./cmd/ciphy quality --full
# and falls back to the Go test suite only while cmd/ciphy has not landed
# yet (parallel-lane development):
#   go test ./...
#
# Failure is never masked: $ErrorActionPreference = "Stop" and native-command
# exit codes are checked explicitly (PowerShell does not stop on them by
# default). The fallback triggers ONLY on a missing entrypoint, never on a
# failing gate.
$ErrorActionPreference = "Stop"

if ($PSScriptRoot) {
    $Root = Split-Path -Parent $PSScriptRoot
} else {
    $Root = (Get-Location).Path
}
Set-Location -LiteralPath $Root

if (Test-Path -LiteralPath ".\cmd\ciphy" -PathType Container) {
    go run ./cmd/ciphy quality --full
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
    exit 0
}

Write-Host "check-all: cmd/ciphy not present yet; falling back to: go test ./..." -ForegroundColor Yellow
go test ./...
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
exit 0
