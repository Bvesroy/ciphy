#!/bin/sh
# Generate a software bill of materials (SBOM) for the Ciphy Go module.
#
# Usage:
#   sh scripts/generate-sbom.sh [output]     (default: dist/sbom.cdx.json)
#
# Source of truth: `go list -m -json all` (module graph from go.mod/go.sum).
# Output is CycloneDX JSON (spec 1.5) when python3 (stdlib only) or jq is
# available. If neither is available, a plain-text fallback is written to
# "<output without .json>.txt" (dist/sbom.txt by default) using
# `go list -m all`, with a clear header noting it is NOT CycloneDX JSON.
# scripts/release-check.sh treats that fallback as a missing SBOM, because
# a release must ship real CycloneDX JSON.
#
# No component licenses are emitted: `go list -m -json` does not report
# license information, and this script does not invent it.

set -eu

OUTPUT="${1:-dist/sbom.cdx.json}"
if [ $# -gt 1 ]; then
    printf 'error: usage: sh scripts/generate-sbom.sh [output]\n' >&2
    exit 2
fi

command -v go >/dev/null 2>&1 || { printf 'error: go not found on PATH; cannot generate SBOM.\n' >&2; exit 1; }

out_dir="$(dirname "$OUTPUT")"
mkdir -p "$out_dir"

TMPDIR_WORK="$(mktemp -d "${TMPDIR:-/tmp}/ciphy-sbom.XXXXXX")"
cleanup() {
    if [ -n "$TMPDIR_WORK" ] && [ -d "$TMPDIR_WORK" ]; then
        rm -rf "$TMPDIR_WORK"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

MODULES_JSON="$TMPDIR_WORK/modules.json"
go list -m -json all > "$MODULES_JSON"
[ -s "$MODULES_JSON" ] || { printf 'error: go list -m -json all produced no output.\n' >&2; exit 1; }

timestamp="$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf 'unknown')"

if command -v python3 >/dev/null 2>&1; then
    # python3 stdlib only: parse the stream of concatenated JSON objects
    # emitted by `go list -m -json all`.
    MODULES_JSON="$MODULES_JSON" OUTPUT="$OUTPUT" TIMESTAMP="$timestamp" python3 - <<'PYEOF'
import json
import os
import uuid
from datetime import datetime, timezone

modules_path = os.environ["MODULES_JSON"]
output_path = os.environ["OUTPUT"]

with open(modules_path, "r", encoding="utf-8") as fh:
    text = fh.read()

decoder = json.JSONDecoder()
modules = []
idx = 0
while idx < len(text):
    while idx < len(text) and text[idx].isspace():
        idx += 1
    if idx >= len(text):
        break
    obj, idx = decoder.raw_decode(text, idx)
    modules.append(obj)

if not modules:
    raise SystemExit("no modules found in go list output")

components = []
for mod in modules:
    path = mod.get("Path") or ""
    if not path:
        continue
    version = mod.get("Version") or ""
    is_main = bool(mod.get("Main"))
    comp = {
        "type": "application" if is_main else "library",
        "name": path,
        "bom-ref": ("pkg:golang/" + path + "@" + version) if version else ("pkg:golang/" + path),
    }
    if version:
        comp["version"] = version
        comp["purl"] = "pkg:golang/" + path + "@" + version
    components.append(comp)

stamp = os.environ.get("TIMESTAMP") or ""
if not stamp or stamp == "unknown":
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

bom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
    "version": 1,
    "metadata": {
        "timestamp": stamp,
        "tools": [
            {"vendor": "golang.org", "name": "go list -m -json all", "version": "module graph"}
        ],
    },
    "components": components,
}

with open(output_path, "w", encoding="utf-8") as fh:
    json.dump(bom, fh, indent=2)
    fh.write("\n")
print("wrote %s (%d components, CycloneDX JSON via python3)" % (output_path, len(components)))
PYEOF
elif command -v jq >/dev/null 2>&1; then
    # jq -s slurps the concatenated JSON objects into one array.
    jq -s --arg ts "$timestamp" '
    {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      version: 1,
      metadata: {
        timestamp: $ts,
        tools: [{vendor: "golang.org", name: "go list -m -json all", version: "module graph"}]
      },
      components: [
        .[]
        | select(.Path != null and .Path != "")
        | {
            type: (if .Main then "application" else "library" end),
            name: .Path,
            "bom-ref": ("pkg:golang/" + .Path + (if (.Version // "") != "" then "@" + .Version else "" end))
          }
          + (if (.Version // "") != "" then {version: .Version, purl: ("pkg:golang/" + .Path + "@" + .Version)} else {} end)
      ]
    }' "$MODULES_JSON" > "$TMPDIR_WORK/sbom.cdx.json"
    mv "$TMPDIR_WORK/sbom.cdx.json" "$OUTPUT"
    printf 'wrote %s (CycloneDX JSON via jq)\n' "$OUTPUT"
else
    # Fallback: plain-text module list. NOT CycloneDX JSON -- say so loudly.
    case "$OUTPUT" in
        *.json) fallback="${OUTPUT%.json}.txt" ;;
        *)      fallback="$OUTPUT.txt" ;;
    esac
    {
        printf '# Ciphy SBOM FALLBACK (plain text, NOT CycloneDX JSON)\n'
        printf '# Reason: neither python3 nor jq found on PATH; install one and re-run for CycloneDX JSON.\n'
        printf '# Source: go list -m all, generated %s\n' "$timestamp"
        go list -m all
    } > "$fallback"
    printf 'warning: wrote text fallback %s (python3/jq unavailable; NOT CycloneDX JSON)\n' "$fallback" >&2
fi
