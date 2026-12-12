#!/bin/sh
# Ciphy: install the versioned git hooks from scripts/git-hooks/.
#
# What it does (idempotent — safe to re-run, e.g. after moving the clone):
#   1. chmod +x scripts/git-hooks/pre-commit and .../pre-push
#   2. git config core.hooksPath scripts/git-hooks
#   3. verifies the config value and that both hooks exist and are executable
#
# This is the manual equivalent of `ciphy dev setup` (which, when the CLI
# lands, performs these same steps). See docs/git-workflow.md.
set -eu

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
root=$(cd -- "${script_dir}/../.." && pwd)
cd "$root"

if ! command -v git >/dev/null 2>&1; then
    echo "ERROR: git not found on PATH. Install git, then re-run this script." >&2
    exit 1
fi

if [ "$(git rev-parse --is-inside-work-tree 2>/dev/null || echo false)" != "true" ]; then
    echo "ERROR: ${root} is not inside a git work tree. Run this from a Ciphy clone." >&2
    exit 1
fi

hooks_dir="scripts/git-hooks"
for hook in pre-commit pre-push; do
    if [ ! -f "${hooks_dir}/${hook}" ]; then
        echo "ERROR: missing hook file: ${hooks_dir}/${hook}" >&2
        exit 1
    fi
    chmod +x "${hooks_dir}/${hook}"
    # Best effort: make sure a future commit records the executable bit.
    # (If the file is untracked this is a no-op for the index entry; harmless.)
    git update-index --chmod=+x "${hooks_dir}/${hook}" 2>/dev/null || true
done
chmod +x scripts/git/setup-hooks.sh 2>/dev/null || true

git config core.hooksPath "$hooks_dir"

# --- Verify -------------------------------------------------------------------
configured=$(git config --get core.hooksPath || true)
if [ "$configured" != "$hooks_dir" ]; then
    echo "ERROR: core.hooksPath verification failed (got '${configured}', expected '${hooks_dir}')." >&2
    exit 1
fi
for hook in pre-commit pre-push; do
    if [ ! -x "${hooks_dir}/${hook}" ]; then
        echo "ERROR: hook is not executable after setup: ${hooks_dir}/${hook}" >&2
        exit 1
    fi
done

echo "Ciphy git hooks installed:"
echo "  core.hooksPath = ${hooks_dir}"
echo "  executable: ${hooks_dir}/pre-commit, ${hooks_dir}/pre-push"
echo "Hooks are client-side only (per-clone git config, not pushed). Re-run this script after moving the clone."
echo "Emergency bypass (documented, logged): CIPHY_SKIP_HOOKS=1 — see docs/git-workflow.md"
