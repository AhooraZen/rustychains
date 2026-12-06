# Contributing to `rustychains`

Contributions, bug reports, and platform compatibility fixes are welcome!

## Development Setup

```bash
# Format, lint, and run all unit & integration tests
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Build single-file release binary with embedded preload cdylib
./scripts/build-release.sh --out-dir dist

# Run full black-box E2E test suite (requires Python 3, curl, and unprivileged user namespaces)
RUSTYCHAINS_BIN="dist/rustychains-$(rustc -vV | sed -n 's/^host: //p')" python3 tests/e2e_blackbox.py
```

## Pull Request Checklist

- Code is formatted with `cargo fmt --all` and passes `cargo clippy --workspace --all-targets -- -D warnings`.
- No `unwrap()` / `expect()` in production or FFI paths.
- New bug fixes include a focused unit or E2E regression test.
- Changes preserve `x86_64`, `aarch64`, and Termux/Android (`aarch64-linux-android`) portability.
