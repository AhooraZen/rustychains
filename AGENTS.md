# AGENTS.md

Guidance for AI coding agents working in the `rustychains` repository.

## Project Overview

`rustychains` is a Rust (edition 2024, MSRV 1.85) workspace with two crates:
- `crates/rustychains`: Main CLI binary with three interception engines (`netns`, `ptrace`, `preload`), fake-IP DNS, proxy chain routing (SOCKS5, SOCKS4/4a, HTTP, HTTPS), and config parsing (`rustychains.toml` and legacy `proxychains.conf`).
- `crates/rustychains-preload`: `cdylib` (`librustychains_preload.so`) embedded into the main binary at build time via `RUSTYCHAINS_PRELOAD_SO` (see `crates/rustychains/build.rs`).

## Build & Test Commands

```bash
# Format, lint, and run unit/integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Build release binary with embedded target-matching preload .so
./scripts/build-release.sh --out-dir dist

# Lint shell scripts
shellcheck install.sh scripts/build-release.sh packaging/deb/build-deb.sh

# Run black-box E2E suite (requires Python 3.8+, curl, and unprivileged userns for netns tests)
RUSTYCHAINS_BIN="dist/rustychains-$(rustc -vV | sed -n 's/^host: //p')" python3 tests/e2e_blackbox.py
```

## Engineering Conventions

- **No panics in production/FFI**: Avoid `unwrap()` and `expect()` in non-test code; propagate errors with `Result`.
- **Two-stage preload embedding**: `rustychains-preload` must be built for the target before `rustychains` when producing release binaries (`./scripts/build-release.sh` handles this).
- **Portability**: Preserve `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, and `aarch64-linux-android` (Termux) compatibility.
- **Version parity**: Keep `Cargo.toml` (`workspace.package.version`), `packaging/arch/PKGBUILD` (`pkgver`), and `packaging/arch/.SRCINFO` (`pkgver`) in sync.
