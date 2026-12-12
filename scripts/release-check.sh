#!/bin/sh
# Release readiness check for Ciphy: git tag, cross-build matrix,
# checksums, and SBOM. Fails (non-zero) listing every missing piece;
# prints success ONLY when every check below actually passed.
#
# Usage:
#   sh scripts/release-check.sh [version]    e.g. scripts/release-check.sh v1.2.3
#   CIPHY_VERSION=v1.2.3 sh scripts/release-check.sh
#   RELEASE_TAG=v1.2.3 sh scripts/release-check.sh
#
# Environment:
#   CIPHY_VERSION / RELEASE_TAG   Tag to verify (a leading "v" is added if
#                                 missing). If unset, HEAD is checked for an
#                                 exact-match tag and then for the latest
#                                 reachable tag; absence is a warning only in
#                                 that implicit mode -- the release workflow
#                                 must pass an explicit tag, which is a hard
#                                 requirement below.
#   CIPHY_DIST_DIR                Output dir for artifacts (default: dist)
#
# Asset contract (shared with install.sh / install.ps1 -- the release
# workflow must publish exactly these names):
#   ciphy-<os>-<arch>          for darwin/linux arm64+amd64 (plain binaries)
#   ciphy-windows-<arch>.exe   for windows arm64+amd64
#   checksums.txt              sha256sum format, one "<sha256>  <file>" line each
#   sbom.cdx.json              CycloneDX JSON (see scripts/generate-sbom.sh)
#
# This script deliberately does NOT run the quality gates; `make verify`
# (ciphy quality --full) is a separate prerequisite for a release.

set -u

DIST_DIR="${CIPHY_DIST_DIR:-dist}"
TAG_INPUT="${1:-${RELEASE_TAG:-${CIPHY_VERSION:-}}}"

FAILURES=""
WARNINGS=""
failure_count=0
warn_count=0

fail() {
    failure_count=$((failure_count + 1))
    FAILURES="${FAILURES}  - $1
"
    printf 'FAIL: %s\n' "$1" >&2
}

warn() {
    warn_count=$((warn_count + 1))
    WARNINGS="${WARNINGS}  - $1
"
    printf 'WARN: %s\n' "$1" >&2
}

info() {
    printf '%s\n' "$*"
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        printf ''
    fi
}

lower() {
    printf '%s' "$1" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'
}

info "ciphy release-check: dist=$DIST_DIR"

# ---- 1. git tag check -------------------------------------------------------
tag=""
explicit_tag=0
if [ -n "$TAG_INPUT" ] && [ "$TAG_INPUT" != "latest" ]; then
    explicit_tag=1
    case "$TAG_INPUT" in
        v*) tag="$TAG_INPUT" ;;
        *)  tag="v$TAG_INPUT" ;;
    esac
fi

if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    if [ "$explicit_tag" -eq 1 ]; then
        if git rev-parse -q --verify "refs/tags/$tag" >/dev/null 2>&1; then
            info "git tag: found tag $tag"
        else
            fail "git tag $tag not found (expected tag refs/tags/$tag in this repository)"
        fi
    else
        exact_tag="$(git describe --tags --exact-match 2>/dev/null || printf '')"
        if [ -n "$exact_tag" ]; then
            info "git tag: HEAD is tagged $exact_tag"
        else
            latest_tag="$(git describe --tags --abbrev=0 2>/dev/null || printf '')"
            if [ -n "$latest_tag" ]; then
                warn "HEAD is not tagged; latest reachable tag is $latest_tag. Pass an explicit version (argument or CIPHY_VERSION) for a release build."
            else
                warn "no git tag found in this repository. Pass an explicit version (argument or CIPHY_VERSION) for a release build."
            fi
        fi
    fi
else
    if [ "$explicit_tag" -eq 1 ]; then
        fail "git repository not available, cannot verify tag $tag"
    else
        warn "not inside a git work tree; skipping git tag check (pass an explicit version for a release build)"
    fi
fi

# ---- 2. cross-build matrix (6 platforms) ------------------------------------
mkdir -p "$DIST_DIR"
ASSETS="ciphy-darwin-arm64 ciphy-darwin-amd64 ciphy-linux-arm64 ciphy-linux-amd64 ciphy-windows-arm64.exe ciphy-windows-amd64.exe"

if [ ! -d "cmd/ciphy" ]; then
    fail "cmd/ciphy not found; CLI entrypoint missing, cannot cross-build release assets"
else
    if ! command -v go >/dev/null 2>&1; then
        fail "go toolchain not found on PATH; cannot cross-build"
    else
        for target in "darwin arm64" "darwin amd64" "linux arm64" "linux amd64" "windows arm64" "windows amd64"; do
            # intentional word splitting: "<goos> <goarch>"
            # shellcheck disable=SC2086
            set -- $target
            goos="$1"
            goarch="$2"
            asset="ciphy-$goos-$goarch"
            if [ "$goos" = "windows" ]; then
                asset="$asset.exe"
            fi
            info "building $asset (GOOS=$goos GOARCH=$goarch)"
            if CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath -ldflags "-s -w" -o "$DIST_DIR/$asset" ./cmd/ciphy; then
                if [ -s "$DIST_DIR/$asset" ]; then
                    info "built $DIST_DIR/$asset"
                else
                    fail "build for $asset produced no output file"
                fi
            else
                fail "cross-build failed for $asset (GOOS=$goos GOARCH=$goarch)"
                rm -f "$DIST_DIR/$asset"
            fi
        done
    fi
fi

# Count built assets; every missing asset is a named failure.
built_count=0
for asset in $ASSETS; do
    if [ -s "$DIST_DIR/$asset" ]; then
        built_count=$((built_count + 1))
    else
        fail "missing release asset $DIST_DIR/$asset"
    fi
done
info "assets built: $built_count/6"

# ---- 3. checksums ------------------------------------------------------------
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    fail "neither sha256sum nor shasum found; cannot generate checksums.txt"
else
    : > "$DIST_DIR/checksums.txt.tmp"
    for asset in $ASSETS; do
        if [ -s "$DIST_DIR/$asset" ]; then
            printf '%s  %s\n' "$(sha256_of "$DIST_DIR/$asset")" "$asset" >> "$DIST_DIR/checksums.txt.tmp"
        fi
    done
    mv "$DIST_DIR/checksums.txt.tmp" "$DIST_DIR/checksums.txt"
    # Verify each built asset's digest round-trips through checksums.txt.
    for asset in $ASSETS; do
        if [ -s "$DIST_DIR/$asset" ]; then
            expected="$(awk -v a="$asset" '{ n=$2; sub(/^\*/, "", n); if (n == a) print $1 }' "$DIST_DIR/checksums.txt")"
            if [ -z "$expected" ]; then
                fail "checksums.txt has no entry for $asset"
            elif [ "$(lower "$expected")" != "$(lower "$(sha256_of "$DIST_DIR/$asset")")" ]; then
                fail "checksums.txt entry for $asset does not match the built file"
            fi
        fi
    done
    if [ "$built_count" -eq 6 ]; then
        info "wrote $DIST_DIR/checksums.txt (6 entries)"
    else
        fail "checksums.txt is incomplete: only $built_count/6 assets present (expected 6 entries)"
    fi
fi

# ---- 4. SBOM ------------------------------------------------------------------
if [ -f "scripts/generate-sbom.sh" ]; then
    if sh scripts/generate-sbom.sh "$DIST_DIR/sbom.cdx.json"; then
        :
    else
        fail "SBOM generation failed (scripts/generate-sbom.sh exited non-zero)"
    fi
else
    fail "scripts/generate-sbom.sh not found; cannot generate SBOM"
fi

if [ -s "$DIST_DIR/sbom.cdx.json" ]; then
    # Must be real CycloneDX JSON, not the plain-text fallback.
    if command -v python3 >/dev/null 2>&1; then
        if python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d.get("bomFormat")=="CycloneDX", "not CycloneDX"' "$DIST_DIR/sbom.cdx.json" 2>/dev/null; then
            info "SBOM: $DIST_DIR/sbom.cdx.json is valid CycloneDX JSON"
        else
            fail "$DIST_DIR/sbom.cdx.json is not valid CycloneDX JSON"
        fi
    elif grep -q '"bomFormat"' "$DIST_DIR/sbom.cdx.json" 2>/dev/null; then
        info "SBOM: $DIST_DIR/sbom.cdx.json present and looks like CycloneDX JSON"
    else
        fail "$DIST_DIR/sbom.cdx.json present but does not look like CycloneDX JSON"
    fi
else
    fail "missing SBOM $DIST_DIR/sbom.cdx.json (generator may have written only the text fallback; install python3 or jq and re-run)"
fi

# ---- summary ------------------------------------------------------------------
if [ "$warn_count" -gt 0 ]; then
    printf '\nWarnings (%s):\n%s' "$warn_count" "$WARNINGS" >&2
fi

if [ "$failure_count" -gt 0 ]; then
    printf '\nrelease-check FAILED: %s missing piece(s):\n%s' "$failure_count" "$FAILURES" >&2
    printf 'Artifacts (partial) are in %s/\n' "$DIST_DIR" >&2
    exit 1
fi

info "release-check PASS: tag check, 6/6 assets built in $DIST_DIR/, checksums.txt verified, SBOM present."
