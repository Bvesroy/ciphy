#!/bin/sh
# Ciphy CLI uninstaller (POSIX sh -- no bashisms).
#
# Usage:
#   sh uninstall.sh [--with-config] [--help]
#   CIPHY_UNINSTALL_CONFIG=1 sh uninstall.sh
#
# Removes the ciphy binary (and ciphy-server/cipherserver if a `make install`
# placed them alongside it) from the install dir. The config dir is kept
# unless CIPHY_UNINSTALL_CONFIG=1 or --with-config is passed explicitly.
#
# Environment:
#   CIPHY_INSTALL_DIR        Directory the binary was installed to
#                            (default: $HOME/.local/bin)
#   CIPHY_HOME               Config dir (default: $HOME/.ciphy, per the
#                            interface contract: $CIPHY_HOME or ~/.ciphy)
#   CIPHY_UNINSTALL_CONFIG   Set to "1" to also remove the config dir
#
# NOTE: install.sh --uninstall contains an inline mirror of this logic so
# that `curl ... | sh install.sh --uninstall` works without a sibling file.
# Keep the two in sync.

set -eu

INSTALL_DIR="${CIPHY_INSTALL_DIR:-}"
WITH_CONFIG=0

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

info() {
    printf '%s\n' "$*"
}

usage() {
    cat <<'EOF'
Usage: sh uninstall.sh [--with-config] [--help]

  --with-config   Also remove the config dir (same as CIPHY_UNINSTALL_CONFIG=1)
  --help          Show this help

Environment: CIPHY_INSTALL_DIR (default $HOME/.local/bin),
CIPHY_HOME (default $HOME/.ciphy), CIPHY_UNINSTALL_CONFIG=1.
EOF
}

for arg in "$@"; do
    case "$arg" in
        --with-config) WITH_CONFIG=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $arg (try --help)" ;;
    esac
done
[ "${CIPHY_UNINSTALL_CONFIG:-}" = "1" ] && WITH_CONFIG=1

if [ -z "$INSTALL_DIR" ]; then
    [ -n "${HOME:-}" ] || die "HOME is not set; set CIPHY_INSTALL_DIR explicitly."
    INSTALL_DIR="$HOME/.local/bin"
fi
case "$INSTALL_DIR" in
    ""|"/"|"$HOME") die "refusing to remove binaries from unsafe CIPHY_INSTALL_DIR: $INSTALL_DIR" ;;
esac

removed=0
for name in ciphy ciphy-server cipherserver; do
    target="$INSTALL_DIR/$name"
    if [ -e "$target" ]; then
        rm -f "$target"
        info "removed $target"
        removed=1
    fi
done
if [ "$removed" -eq 0 ]; then
    info "no ciphy binary found in $INSTALL_DIR (nothing to remove)"
fi

config_dir="${CIPHY_HOME:-}"
if [ -z "$config_dir" ]; then
    [ -n "${HOME:-}" ] || die "HOME is not set; set CIPHY_HOME explicitly to remove config."
    config_dir="$HOME/.ciphy"
fi

if [ "$WITH_CONFIG" -eq 1 ]; then
    case "$config_dir" in
        ""|"/"|"$HOME") die "refusing to remove unsafe config dir: $config_dir" ;;
    esac
    if [ -e "$config_dir" ]; then
        rm -rf "$config_dir"
        info "removed config dir $config_dir"
    else
        info "config dir $config_dir not found (nothing to remove)"
    fi
else
    info "kept config dir $config_dir (set CIPHY_UNINSTALL_CONFIG=1 or pass --with-config to remove it)"
fi

info "uninstall complete."
