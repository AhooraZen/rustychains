#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOST_ARCH="$(uname -m)"
HOST_TARGET="$(rustc -vV | sed -n 's/^host: //p')"
TARGET="$HOST_TARGET"
OUT_DIR=""
VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT_DIR/Cargo.toml" | head -n 1)"
[[ -n "$VERSION" ]] || { echo "Error: failed to parse version from $ROOT_DIR/Cargo.toml" >&2; exit 1; }

usage() {
  echo "Usage: $0 [--target <x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu|aarch64-linux-android>] [--out-dir <dir>]" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)  [[ $# -ge 2 ]] || usage; TARGET="$2"; shift 2 ;;
    --out-dir) [[ $# -ge 2 ]] || usage; OUT_DIR="$2"; shift 2 ;;
    -h|--help) usage ;;
    *)         echo "Unknown argument: $1" >&2; usage ;;
  esac
done

case "$TARGET" in
  x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu|aarch64-linux-android) ;;
  *) echo "Unsupported target: $TARGET" >&2; exit 1 ;;
esac

case "$TARGET" in
  aarch64-unknown-linux-gnu)
    if [[ "$HOST_ARCH" != "aarch64" ]]; then
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-aarch64-linux-gnu-gcc}"
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER:-qemu-aarch64 -L /usr/aarch64-linux-gnu}"
      export CC_aarch64_unknown_linux_gnu="${CC_aarch64_unknown_linux_gnu:-aarch64-linux-gnu-gcc}"
      export AR_aarch64_unknown_linux_gnu="${AR_aarch64_unknown_linux_gnu:-aarch64-linux-gnu-ar}"
      command -v "$CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER" >/dev/null 2>&1 \
        || { echo "Missing cross-linker: $CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER" >&2; exit 1; }
    fi
    ;;
  aarch64-linux-android)
    if [[ "$TARGET" != "$HOST_TARGET" ]]; then
      : "${CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER:?Set CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER to Android NDK clang, or build natively inside Termux}"
    fi
    ;;
esac

cd "$ROOT_DIR"

# Stage 1: Build preload cdylib for target
cargo build --release --locked --target "$TARGET" -p rustychains-preload
PRELOAD_SO="$ROOT_DIR/target/$TARGET/release/librustychains_preload.so"
[[ -f "$PRELOAD_SO" ]] || { echo "Expected preload library not found: $PRELOAD_SO" >&2; exit 1; }

# Stage 2: Build main binary with embedded target-matching preload .so
export RUSTYCHAINS_PRELOAD_SO="$PRELOAD_SO"
cargo build --release --locked --target "$TARGET" -p rustychains
BIN="$ROOT_DIR/target/$TARGET/release/rustychains"
[[ -f "$BIN" ]] || { echo "Expected binary not found: $BIN" >&2; exit 1; }

if [[ -n "$OUT_DIR" ]]; then
  mkdir -p "$OUT_DIR"
  cp "$BIN" "$OUT_DIR/rustychains-$TARGET"
  BIN="$OUT_DIR/rustychains-$TARGET"
fi

echo "Built rustychains v$VERSION ($TARGET): $BIN"
command -v file >/dev/null 2>&1 && file "$BIN"
command -v sha256sum >/dev/null 2>&1 && sha256sum "$BIN"
