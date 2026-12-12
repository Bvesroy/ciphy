#!/usr/bin/env bash
# Ciphy full quality check (POSIX-ish bash; shellcheck-clean).
#
# Runs the real quality command when the CLI entrypoint exists:
#   go run ./cmd/ciphy quality --full
# and falls back to the Go test suite only while cmd/ciphy has not landed
# yet (parallel-lane development):
#   go test ./...
#
# Failure is never masked: set -euo pipefail, no `|| true`, and the quality
# command's exit status is this script's exit status. The fallback triggers
# ONLY on a missing entrypoint, never on a failing gate.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT}"

if [ -d "cmd/ciphy" ]; then
  exec go run ./cmd/ciphy quality --full
fi

echo "check-all: cmd/ciphy not present yet; falling back to: go test ./..." >&2
exec go test ./...
