#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT_DIR/Cargo.toml" | head -n 1)"
[[ -n "$VERSION" ]] || { echo "Error: failed to parse version from $ROOT_DIR/Cargo.toml" >&2; exit 1; }
BINARY=""
ARCH=""
OUT_DIR="$ROOT_DIR/dist"

usage() {
  cat >&2 <<EOF
Usage: $0 --binary <path> --arch <amd64|arm64> [--version <ver>] [--out-dir <dir>]

Options:
  --binary <path>    Path to prebuilt rustychains binary (required)
  --arch <arch>      Debian architecture: amd64 or arm64 (required)
  --version <ver>    Package version (default: $VERSION from Cargo.toml; leading 'v' stripped)
  --out-dir <dir>    Output directory for .deb file (default: $ROOT_DIR/dist)
  -h, --help         Show this help message
EOF
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary)  [[ $# -ge 2 ]] || usage; BINARY="$2"; shift 2 ;;
    --arch)    [[ $# -ge 2 ]] || usage; ARCH="$2"; shift 2 ;;
    --version) [[ $# -ge 2 ]] || usage; VERSION="${2#v}"; shift 2 ;;
    --out-dir) [[ $# -ge 2 ]] || usage; OUT_DIR="$2"; shift 2 ;;
    -h|--help) usage ;;
    *)         echo "Unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$BINARY" ]] || { echo "Error: --binary is required" >&2; usage; }
[[ -f "$BINARY" ]] || { echo "Error: binary not found: $BINARY" >&2; exit 1; }

case "$ARCH" in
  amd64|arm64) ;;
  *) echo "Error: --arch must be 'amd64' or 'arm64' (got '${ARCH:-<empty>}')" >&2; usage ;;
esac

if command -v readelf >/dev/null 2>&1; then
  ELF_MACHINE="$(readelf -h "$BINARY" | sed -n 's/^[[:space:]]*Machine:[[:space:]]*//p')"
  case "$ARCH" in
    amd64) EXPECTED_MACHINE="X86-64" ;;
    arm64) EXPECTED_MACHINE="AArch64" ;;
  esac
  if [[ "$ELF_MACHINE" != *"$EXPECTED_MACHINE"* ]]; then
    echo "Error: binary ELF Machine '$ELF_MACHINE' does not match --arch '$ARCH' (expected '$EXPECTED_MACHINE')" >&2
    exit 1
  fi
fi

command -v dpkg-deb >/dev/null 2>&1 || { echo "Error: dpkg-deb not found in PATH" >&2; exit 1; }

CONFIG_SRC="$ROOT_DIR/examples/rustychains.toml"
README_SRC="$ROOT_DIR/README.md"
LICENSE_SRC="$ROOT_DIR/LICENSE"

for f in "$CONFIG_SRC" "$README_SRC" "$LICENSE_SRC"; do
  [[ -f "$f" ]] || { echo "Error: required source file not found: $f" >&2; exit 1; }
done

# Deterministic timestamp for reproducible builds
if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
  if command -v git >/dev/null 2>&1 && git -C "$ROOT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH="$(git -C "$ROOT_DIR" log -1 --format=%ct 2>/dev/null || date +%s)"
  else
    SOURCE_DATE_EPOCH="$(date +%s)"
  fi
fi
export SOURCE_DATE_EPOCH

TMP_BASE="${TMPDIR:-/tmp}"
mkdir -p "$TMP_BASE"
WORK_DIR="$(mktemp -d "$TMP_BASE/rustychains-deb.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

PKG_ROOT="$WORK_DIR/rustychains_${VERSION}_${ARCH}"

# Create standard directory hierarchy with explicit 0755 permissions
install -d -m 0755 \
  "$PKG_ROOT/DEBIAN" \
  "$PKG_ROOT/usr/bin" \
  "$PKG_ROOT/usr/share/doc/rustychains/examples"

# Install payload files (keep example config out of /etc so existing /etc/proxychains.conf is never shadowed)
install -m 0755 "$BINARY" "$PKG_ROOT/usr/bin/rustychains"
install -m 0644 "$CONFIG_SRC" "$PKG_ROOT/usr/share/doc/rustychains/examples/rustychains.toml"
install -m 0644 "$README_SRC" "$PKG_ROOT/usr/share/doc/rustychains/README.md"
install -m 0644 "$LICENSE_SRC" "$PKG_ROOT/usr/share/doc/rustychains/copyright"

# Compute accurate Installed-Size (KiB, excluding DEBIAN metadata)
INSTALLED_SIZE="$(du -sk --exclude=DEBIAN "$PKG_ROOT" | awk '{print $1}')"

# Write Debian control metadata
cat > "$PKG_ROOT/DEBIAN/control" <<EOF
Package: rustychains
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: AhooraZen <AhooraZen@users.noreply.github.com>
Depends: libc6 (>= 2.34), libgcc-s1
Installed-Size: ${INSTALLED_SIZE}
Homepage: https://github.com/AhooraZen/rustychains
Description: Zero-leak Rust proxychainer with hybrid 3-engine interception
 RustyChains is a modern Rust successor to proxychains-ng that routes TCP, UDP,
 and DNS traffic of unmodified Linux binaries through SOCKS5, SOCKS4/4a, HTTP,
 and HTTPS proxy chains without DNS leaks.
 .
 It features an automatic Hybrid 3-Engine architecture (unprivileged user+net
 namespace with slirp/TUN, seccomp-BPF+ptrace syscall interception, and
 embedded LD_PRELOAD shim) with fake-IP DNS, CIDR/domain bypass rules, and
 dynamic/failover/round-robin/random chain modes.
EOF
chmod 0644 "$PKG_ROOT/DEBIAN/control"

# Normalize timestamps inside staging tree for reproducibility
find "$PKG_ROOT" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

mkdir -p "$OUT_DIR"
OUT_DEB="$OUT_DIR/rustychains_${VERSION}_${ARCH}.deb"

dpkg-deb --root-owner-group --build "$PKG_ROOT" "$OUT_DEB"

echo "Built Debian package: $OUT_DEB"
sha256sum "$OUT_DEB"
