#!/bin/sh
# Ciphy CLI installer (POSIX sh -- no bashisms).
#
# Install:
#   curl -fsSL https://raw.githubusercontent.com/Bvesroy/ciphy/main/install.sh | sh
#   # pinned version:
#   CIPHY_VERSION=v1.2.3 sh install.sh
#
# Uninstall (inline copy of uninstall.sh logic, so `curl | sh` works standalone):
#   sh install.sh --uninstall
#   CIPHY_UNINSTALL_CONFIG=1 sh install.sh --uninstall   # also removes config dir
#
# Environment:
#   CIPHY_VERSION            Release tag to install ("latest" by default;
#                            a leading "v" is added if missing, e.g. 1.2.3 -> v1.2.3)
#   CIPHY_INSTALL_DIR        Install directory (default: $HOME/.local/bin)
#   CIPHY_HOME               Config dir for uninstall (default: $HOME/.ciphy)
#   CIPHY_UNINSTALL_CONFIG   Set to "1" to also remove the config dir on uninstall
#   CIPHY_MINISIGN_PUBKEY    Minisign public key; enables checksums.txt signature
#                            verification when a checksums.txt.sig asset is published
#   CIPHY_COSIGN_PUBKEY      Cosign public key file; enables cosign blob
#                            verification of checksums.txt when checksums.txt.sig
#                            is published in cosign signature format
#
# Release assets (shared contract with scripts/release-check.sh and the
# release workflow): plain binaries named
#   ciphy-darwin-arm64  ciphy-darwin-amd64
#   ciphy-linux-arm64   ciphy-linux-amd64
# plus checksums.txt in sha256sum format ("<sha256>  <filename>" per line).
# Windows users: use install.ps1 (ciphy-windows-<arch>.exe assets).
#
# Safety: downloads go to a temp dir (trap-cleaned), the SHA-256 in
# checksums.txt is verified before anything is installed, and the binary
# is staged inside the install dir then renamed into place -- a failed
# download or checksum never leaves a partial install behind.

set -eu

REPO="Bvesroy/ciphy"
VERSION="${CIPHY_VERSION:-latest}"
INSTALL_DIR="${CIPHY_INSTALL_DIR:-}"
TMPDIR_WORK=""
TMP_DEST=""

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

warn() {
    printf 'warning: %s\n' "$*" >&2
}

info() {
    printf '%s\n' "$*"
}

usage() {
    cat <<'EOF'
Usage: sh install.sh [--uninstall] [--help]

  (no args)     Download the Ciphy CLI release binary, verify its SHA-256
                against checksums.txt, and install it.
  --uninstall   Remove the installed ciphy binary (inline uninstall.sh logic).
                Also remove the config dir only if
                CIPHY_UNINSTALL_CONFIG=1.
  --help        Show this help.

Environment: CIPHY_VERSION (default "latest"), CIPHY_INSTALL_DIR
(default $HOME/.local/bin), CIPHY_HOME (default $HOME/.ciphy),
CIPHY_UNINSTALL_CONFIG=1, CIPHY_MINISIGN_PUBKEY, CIPHY_COSIGN_PUBKEY.
EOF
}

cleanup() {
    if [ -n "$TMPDIR_WORK" ] && [ -d "$TMPDIR_WORK" ]; then
        rm -rf "$TMPDIR_WORK"
    fi
    if [ -n "$TMP_DEST" ] && [ -f "$TMP_DEST" ]; then
        rm -f "$TMP_DEST"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

resolve_install_dir() {
    if [ -z "$INSTALL_DIR" ]; then
        [ -n "${HOME:-}" ] || die "HOME is not set; set CIPHY_INSTALL_DIR explicitly."
        INSTALL_DIR="$HOME/.local/bin"
    fi
    case "$INSTALL_DIR" in
        ""|"/"|"$HOME") die "refusing to use unsafe CIPHY_INSTALL_DIR: $INSTALL_DIR" ;;
    esac
}

# Inline mirror of uninstall.sh -- keep the two in sync.
do_uninstall() {
    resolve_install_dir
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
    if [ "${CIPHY_UNINSTALL_CONFIG:-}" = "1" ]; then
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
        info "kept config dir $config_dir (set CIPHY_UNINSTALL_CONFIG=1 to remove it)"
    fi
}

download() {
    # download <url> <dest>
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 2 -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$dest" "$url"
    else
        die "neither curl nor wget found; cannot download $url"
    fi
}

sha256_of() {
    # sha256_of <file> -- prints lowercase hex digest
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        die "neither sha256sum nor shasum found; cannot verify checksum."
    fi
}

lower() {
    printf '%s' "$1" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'
}

# ---- argument parsing -------------------------------------------------------
UNINSTALL=0
for arg in "$@"; do
    case "$arg" in
        --uninstall) UNINSTALL=1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $arg (try --help)" ;;
    esac
done

if [ "$UNINSTALL" -eq 1 ]; then
    do_uninstall
    exit 0
fi

resolve_install_dir

# ---- platform detection -----------------------------------------------------
os_raw="$(uname -s)"
case "$os_raw" in
    Darwin) os="darwin" ;;
    Linux)  os="linux" ;;
    CYGWIN*|MINGW*|MSYS*)
        die "Windows detected ($os_raw): use install.ps1 instead (irm https://raw.githubusercontent.com/Bvesroy/ciphy/main/install.ps1 | iex)" ;;
    *) die "unsupported OS: $os_raw (only Darwin and Linux are supported by install.sh)" ;;
esac

arch_raw="$(uname -m)"
case "$arch_raw" in
    arm64|aarch64) arch="arm64" ;;
    x86_64|amd64)  arch="amd64" ;;
    *) die "unsupported architecture: $arch_raw (only arm64/aarch64 and x86_64/amd64 are supported)" ;;
esac

# Termux on Android: uname -s reports Linux, but desktop Linux binaries are
# non-PIE (ET_EXEC) and Android's linker rejects them from interactive
# Termux shells ("unexpected e_type"). Use the GOOS=android assets there
# (PIE, interpreter /system/bin/linker64).
if [ "$(uname -o 2>/dev/null)" = "Android" ] || [ -n "${TERMUX_VERSION:-}" ]; then
    os="android"
fi

asset="ciphy-$os-$arch"

# Normalize version to a release tag.
case "$VERSION" in
    latest) tag="" ;;
    v*)     tag="$VERSION" ;;
    *)      tag="v$VERSION" ;;
esac

if [ -n "$tag" ]; then
    base_url="https://github.com/$REPO/releases/download/$tag"
else
    base_url="https://github.com/$REPO/releases/latest/download"
fi
asset_url="$base_url/$asset"
checksums_url="$base_url/checksums.txt"

info "ciphy installer: os=$os arch=$arch asset=$asset"
info "downloading $asset_url"

# Temp dir resolution: Android/Termux has no /tmp (and minimal adb/run-as
# environments may lack $TMPDIR). Prefer $TMPDIR, then /tmp, then the
# Termux prefix tmp ($PREFIX/tmp), then a ciphy-owned dir under $HOME.
find_tmp_dir() {
    for _d in "${TMPDIR:-}" "/tmp" "${PREFIX:-}/tmp" "${HOME:-}/.ciphy-install-tmp"; do
        [ -n "$_d" ] || continue
        if [ -d "$_d" ]; then printf '%s' "$_d"; return 0; fi
    done
    _d="${HOME:-.}/.ciphy-install-tmp"
    mkdir -p "$_d" 2>/dev/null || return 1
    printf '%s' "$_d"
}
TMPDIR_WORK="$(mktemp -d "$(find_tmp_dir)/ciphy-install.XXXXXX")"
download "$asset_url" "$TMPDIR_WORK/$asset"
download "$checksums_url" "$TMPDIR_WORK/checksums.txt"

[ -s "$TMPDIR_WORK/$asset" ] || die "downloaded asset is missing or empty: $asset"
[ -s "$TMPDIR_WORK/checksums.txt" ] || die "downloaded checksums.txt is missing or empty"

# ---- checksum verification (required; abort before installing on mismatch) --
expected="$(awk -v a="$asset" '{ n=$2; sub(/^\*/, "", n); if (n == a) print $1 }' "$TMPDIR_WORK/checksums.txt")"
[ -n "$expected" ] || die "no checksum entry for $asset in checksums.txt; refusing to install unverified binary."
actual="$(sha256_of "$TMPDIR_WORK/$asset")"
if [ "$(lower "$expected")" != "$(lower "$actual")" ]; then
    die "SHA-256 mismatch for $asset (expected $expected, got $actual); refusing to install."
fi
info "SHA-256 verified for $asset"

# ---- optional signature verification ---------------------------------------
# checksums.txt.sig is an optional release asset. If a verifier and its
# public key are configured AND the signature asset was published, a failed
# verification aborts the install. In every other case the signature is
# reported as NOT verified -- this script never claims otherwise.
sig_status="not-verified"
sig_file="$TMPDIR_WORK/checksums.txt.sig"
if download "$checksums_url.sig" "$sig_file" 2>/dev/null && [ -s "$sig_file" ]; then
    if command -v minisign >/dev/null 2>&1 && [ -n "${CIPHY_MINISIGN_PUBKEY:-}" ]; then
        minisign -V -P "$CIPHY_MINISIGN_PUBKEY" -m "$TMPDIR_WORK/checksums.txt" -x "$sig_file" \
            || die "minisign signature verification of checksums.txt FAILED; refusing to install."
        sig_status="verified (minisign)"
    elif command -v cosign >/dev/null 2>&1 && [ -n "${CIPHY_COSIGN_PUBKEY:-}" ]; then
        cosign verify-blob --key "$CIPHY_COSIGN_PUBKEY" --signature "$sig_file" "$TMPDIR_WORK/checksums.txt" >/dev/null \
            || die "cosign signature verification of checksums.txt FAILED; refusing to install."
        sig_status="verified (cosign)"
    else
        warn "checksums.txt.sig is published but no verifier is configured (need minisign+CIPHY_MINISIGN_PUBKEY or cosign+CIPHY_COSIGN_PUBKEY)."
    fi
else
    rm -f "$sig_file"
fi
if [ "$sig_status" = "verified (minisign)" ] || [ "$sig_status" = "verified (cosign)" ]; then
    info "signature: $sig_status"
else
    warn "signature: NOT verified (SHA-256 checksum only). Install cosign/minisign and set CIPHY_COSIGN_PUBKEY/CIPHY_MINISIGN_PUBKEY to enable signature verification."
fi

# ---- install (staged rename: never a partial binary at the final path) -----
mkdir -p "$INSTALL_DIR"
TMP_DEST="$INSTALL_DIR/.ciphy.tmp.$$"
cp "$TMPDIR_WORK/$asset" "$TMP_DEST"
chmod 0755 "$TMP_DEST"
mv -f "$TMP_DEST" "$INSTALL_DIR/ciphy"
TMP_DEST=""
info "installed $INSTALL_DIR/ciphy"

# ---- server binary (same release; CLI install above already succeeded) ----
server_asset="ciphy-server-$os-$arch"
info "downloading $base_url/$server_asset"
if download "$base_url/$server_asset" "$TMPDIR_WORK/$server_asset" 2>/dev/null && [ -s "$TMPDIR_WORK/$server_asset" ]; then
    expected_srv="$(awk -v a="$server_asset" '{ n=$2; sub(/^\*/, "", n); if (n == a) print $1 }' "$TMPDIR_WORK/checksums.txt")"
    if [ -z "$expected_srv" ]; then
        warn "no checksum entry for $server_asset in checksums.txt; skipping server install (refusing unverified binary)."
    elif [ "$(lower "$expected_srv")" != "$(lower "$(sha256_of "$TMPDIR_WORK/$server_asset")")" ]; then
        die "SHA-256 mismatch for $server_asset; refusing to install server."
    else
        TMP_DEST_SRV="$INSTALL_DIR/.ciphy-server.tmp.$$"
        cp "$TMPDIR_WORK/$server_asset" "$TMP_DEST_SRV"
        chmod 0755 "$TMP_DEST_SRV"
        mv -f "$TMP_DEST_SRV" "$INSTALL_DIR/ciphy-server"
        info "installed $INSTALL_DIR/ciphy-server"
    fi
else
    warn "server binary $server_asset not available in this release; skipping (client only). Run a server with: ciphy-server -addr :8080 -data ./ciphy-data"
fi

# ---- PATH + completion hints (print only; never edit shell rc files) -------
case ":${PATH}:" in
    *":$INSTALL_DIR:"*) ;;
    *)
        shell_name="$(basename "${SHELL:-sh}")"
        case "$shell_name" in
            zsh) rc_hint="$HOME/.zshrc" ;;
            bash) rc_hint="$HOME/.bashrc" ;;
            *)   rc_hint="your shell startup file" ;;
        esac
        info "note: $INSTALL_DIR is not on your PATH. Add it (e.g. in $rc_hint):"
        info "  export PATH=\"$INSTALL_DIR:\$PATH\""
        ;;
esac

help_out="$("$INSTALL_DIR/ciphy" --help 2>&1 || true)"
if printf '%s\n' "$help_out" | grep -qi 'completion'; then
    info "shell completion: a 'completion' command was detected. Run 'ciphy completion --help' to see how to install completions for your shell."
else
    info "shell completion: no 'completion' command detected in 'ciphy --help'; skipping completion setup."
fi

info "done. Run 'ciphy' to start (add $INSTALL_DIR to PATH first if needed)."
