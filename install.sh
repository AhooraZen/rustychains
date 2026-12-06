#!/usr/bin/env bash
set -euo pipefail

REPO="AhooraZen/rustychains"
VERSION="${RUSTYCHAINS_VERSION:-}"
FORCE_BINARY=0
INSTALL_DIR=""
ASSUME_YES=0

# Arch makepkg-style colors (disabled automatically when not a tty or NO_COLOR is set)
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  ALL_OFF=$'\e[0m'
  BOLD=$'\e[1m'
  BLUE=$'\e[1;34m'
  GREEN=$'\e[1;32m'
  YELLOW=$'\e[1;33m'
  RED=$'\e[1;31m'
else
  ALL_OFF="" BOLD="" BLUE="" GREEN="" YELLOW="" RED=""
fi

msg()     { printf '%s==>%s %s%s%s\n' "$GREEN"  "$ALL_OFF" "$BOLD" "$*" "$ALL_OFF"; }
msg2()    { printf '  %s->%s %s%s%s\n' "$BLUE"   "$ALL_OFF" "$BOLD" "$*" "$ALL_OFF"; }
warning() { printf '%s==> WARNING:%s %s%s%s\n' "$YELLOW" "$ALL_OFF" "$BOLD" "$*" "$ALL_OFF" >&2; }
error()   { printf '%s==> ERROR:%s %s%s%s\n'   "$RED"    "$ALL_OFF" "$BOLD" "$*" "$ALL_OFF" >&2; }
die()     { error "$*"; exit 1; }

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Installs the latest release of rustychains from GitHub.
Uses pacman (.pkg.tar.zst) on Arch x86_64, apt (.deb) on Debian/Ubuntu,
the prebuilt Android binary into $PREFIX/bin on Termux, or the standalone
binary elsewhere.

Options:
  -v, --version <tag>   Install a specific release tag (example: v0.4.0)
  -b, --binary          Install the standalone binary instead of a distro package
  -d, --dir <path>      Install binary into a custom directory (implies --binary)
  -y, --yes             Skip confirmation prompts in package managers
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -v|--version) [[ $# -ge 2 ]] || die "missing argument for $1"; VERSION="$2"; shift 2 ;;
    -b|--binary)  FORCE_BINARY=1; shift ;;
    -d|--dir)     [[ $# -ge 2 ]] || die "missing argument for $1"; INSTALL_DIR="$2"; FORCE_BINARY=1; shift 2 ;;
    -y|--yes)     ASSUME_YES=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    *)            die "unknown option: $1 (try --help)" ;;
  esac
done

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

need_cmd curl
need_cmd uname
need_cmd mktemp

fetch() {
  local url="$1"
  local out="$2"
  local ua="${RUSTYCHAINS_UA:-rustychains-installer}"
  curl -fsSL -A "$ua" "$url" -o "$out"
}

has_tty() {
  (exec </dev/tty) 2>/dev/null
}

run_root() {
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    if [[ ! -t 0 ]] && has_tty; then
      "$@" < /dev/tty
    else
      "$@"
    fi
  elif command -v sudo >/dev/null 2>&1; then
    if [[ ! -t 0 ]] && has_tty; then
      sudo "$@" < /dev/tty
    else
      sudo "$@"
    fi
  else
    die "need root privileges (install sudo or pass --dir ~/.local/bin)"
  fi
}

IS_TERMUX=0
if [[ -n "${TERMUX_VERSION:-}" || "${PREFIX:-}" == *"com.termux"* ]]; then
  IS_TERMUX=1
fi

OS="$(uname -s)"
[[ "$OS" == "Linux" ]] || die "rustychains targets Linux/Android (detected: $OS)"

ARCH="$(uname -m)"
if [[ "$IS_TERMUX" -eq 1 ]]; then
  case "$ARCH" in
    aarch64|arm64) ARCH="aarch64"; TARGET="aarch64-linux-android" ;;
    *)             die "unsupported Termux architecture: $ARCH (prebuilt binary is aarch64)" ;;
  esac
else
  case "$ARCH" in
    x86_64|amd64)  ARCH="x86_64";  DEB_ARCH="amd64"; TARGET="x86_64-unknown-linux-gnu" ;;
    aarch64|arm64) ARCH="aarch64"; DEB_ARCH="arm64"; TARGET="aarch64-unknown-linux-gnu" ;;
    *)             die "unsupported architecture: $ARCH (supported: x86_64, aarch64)" ;;
  esac
fi

# Resolve latest release tag if not specified
if [[ -z "$VERSION" ]]; then
  msg "Checking latest rustychains release..."
  API_JSON="$(curl -fsSL -A "${RUSTYCHAINS_UA:-rustychains-installer}" "https://api.github.com/repos/${REPO}/releases/latest")" \
    || die "failed to query GitHub releases API"
  VERSION="$(printf '%s\n' "$API_JSON" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  [[ -n "$VERSION" ]] || die "could not parse tag_name from GitHub API"
fi

# Normalize leading 'v' and validate semver
VERSION="v${VERSION#v}"
if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$ ]]; then
  die "invalid version tag: '$VERSION' (expected vX.Y.Z)"
fi

VER_NUM="${VERSION#v}"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

# Pick install method
METHOD="binary"
if [[ "$IS_TERMUX" -eq 1 ]]; then
  METHOD="termux"
elif [[ "$FORCE_BINARY" -eq 0 ]]; then
  if command -v pacman >/dev/null 2>&1 && [[ "$ARCH" == "x86_64" ]]; then
    METHOD="arch"
  elif command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    METHOD="deb"
  fi
fi

case "$METHOD" in
  arch)   ASSET="rustychains-${VER_NUM}-1-${ARCH}.pkg.tar.zst" ;;
  deb)    ASSET="rustychains_${VER_NUM}_${DEB_ARCH}.deb" ;;
  termux) ASSET="rustychains-aarch64-linux-android" ;;
  binary) ASSET="rustychains-${TARGET}" ;;
esac

# Create temp dir (use $PREFIX/tmp on Termux where /tmp may not exist)
if [[ "$IS_TERMUX" -eq 1 && -n "${PREFIX:-}" ]]; then
  mkdir -p "${PREFIX}/tmp"
  TMP_DIR="$(mktemp -d "${PREFIX}/tmp/rustychains.XXXXXX")"
else
  TMP_DIR="$(mktemp -d)"
fi
trap 'rm -rf "$TMP_DIR"' EXIT

# Make temp dir world-traversable so apt's _apt sandbox user never hits Permission Denied
if [[ "$METHOD" == "deb" ]]; then
  chmod 0755 "$TMP_DIR"
fi

msg "Installing rustychains ${VERSION} (${ARCH}, method: ${METHOD})"
msg2 "Downloading ${ASSET}..."
fetch "${BASE_URL}/${ASSET}" "${TMP_DIR}/${ASSET}" || die "download failed: ${BASE_URL}/${ASSET}"
chmod 0644 "${TMP_DIR}/${ASSET}"

# Verify SHA-256 checksum (fail closed)
if command -v sha256sum >/dev/null 2>&1; then
  SHA_CMD=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  SHA_CMD=(shasum -a 256)
else
  die "neither sha256sum nor shasum found; cannot verify SHA-256 checksum"
fi

msg2 "Verifying SHA-256 checksum..."
fetch "${BASE_URL}/SHA256SUMS" "${TMP_DIR}/SHA256SUMS" || die "failed to download SHA256SUMS"
EXPECTED="$(ASSET="$ASSET" awk 'BEGIN { f = ENVIRON["ASSET"] } $2 == f || $2 == ("*" f) { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
[[ -n "$EXPECTED" ]] || die "no checksum entry for ${ASSET} in SHA256SUMS"
if [[ ! "$EXPECTED" =~ ^[0-9a-fA-F]{64}$ ]]; then
  die "invalid SHA-256 checksum format for ${ASSET}: ${EXPECTED}"
fi
ACTUAL="$("${SHA_CMD[@]}" "${TMP_DIR}/${ASSET}" | awk '{ print $1 }')"
if [[ "${ACTUAL,,}" != "${EXPECTED,,}" ]]; then
  die "checksum mismatch for ${ASSET} (expected ${EXPECTED}, got ${ACTUAL})"
fi
msg2 "Checksum OK (${ACTUAL:0:12}...)"

# Install
case "$METHOD" in
  arch)
    msg "Running pacman -U..."
    if [[ "$ASSUME_YES" -eq 1 ]] || { [[ ! -t 0 ]] && ! has_tty; }; then
      run_root pacman -U --noconfirm "${TMP_DIR}/${ASSET}"
    else
      run_root pacman -U "${TMP_DIR}/${ASSET}"
    fi
    INSTALLED_BIN="$(command -v rustychains || echo /usr/bin/rustychains)"
    ;;
  deb)
    msg "Installing Debian package..."
    if [[ "$ASSUME_YES" -eq 1 ]] || { [[ ! -t 0 ]] && ! has_tty; }; then
      run_root apt-get install -y "${TMP_DIR}/${ASSET}"
    else
      run_root apt-get install "${TMP_DIR}/${ASSET}"
    fi
    INSTALLED_BIN="$(command -v rustychains || echo /usr/bin/rustychains)"
    ;;
  termux)
    DEST_DIR="${INSTALL_DIR:-${PREFIX}/bin}"
    INSTALLED_BIN="${DEST_DIR}/rustychains"
    msg "Installing Termux binary to ${INSTALLED_BIN}..."
    mkdir -p "$DEST_DIR"
    install -m 0755 "${TMP_DIR}/${ASSET}" "$INSTALLED_BIN"
    ;;
  binary)
    DEST_DIR="${INSTALL_DIR:-/usr/local/bin}"
    INSTALLED_BIN="${DEST_DIR}/rustychains"
    msg "Installing binary to ${INSTALLED_BIN}..."
    chmod 0755 "${TMP_DIR}/${ASSET}"
    if [[ -n "$INSTALL_DIR" ]]; then
      mkdir -p "$DEST_DIR"
      install -m 0755 "${TMP_DIR}/${ASSET}" "$INSTALLED_BIN"
    else
      run_root mkdir -p "$DEST_DIR"
      run_root install -m 0755 "${TMP_DIR}/${ASSET}" "$INSTALLED_BIN"
    fi
    ;;
esac

msg "Finished installing rustychains ${VERSION}"
if [[ -x "$INSTALLED_BIN" ]]; then
  VER_OUT="$("$INSTALLED_BIN" --version 2>/dev/null || true)"
  if [[ -n "$VER_OUT" ]]; then
    msg2 "Installed: ${VER_OUT}"
  else
    msg2 "Installed: ${INSTALLED_BIN}"
  fi
fi
msg2 "Run 'rustychains --doctor' to check which engines your kernel supports."
