# Plan 008: E2E & Cross-Engine Test Coverage Expansion

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- tests/e2e_blackbox.py crates/rustychains/tests/netns_and_stack.rs crates/rustychains/src/config.rs`

## Status
- **Priority**: P2
- **Effort**: M
- **Risk**: LOW
- **Depends on**: `plans/001-proxy-chain-and-protocols.md`, `plans/002-config-dns-bypass-cli-hardening.md`, `plans/004-preload-ffi-and-bridge-hardening.md`, `plans/005-netns-namespace-packet-stack-hardening.md`, `plans/006-ptrace-seccomp-hardening.md`
- **Category**: tests
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
1. `tests/e2e_blackbox.py` hits live `https://example.com` and `github.com` in `test_real_internet` (making PR CI depend on external internet), hardcodes `~/.tmp` instead of `TMPDIR`, assumes `gcc -static` without preflight, never tests `-e netns` explicitly (so CI could silently fall back to `ptrace`), and omits `--ca-cert` and `--dns-mode proxy` E2E cases.
2. `examples/rustychains.toml` and `examples/proxychains.conf` are not parsed by `cargo test` to prevent config-example drift.

## Current state
- `tests/e2e_blackbox.py` — `lines 58–59` (`~/.tmp`), `522–525` (`gcc -static`), `617, 753` (`("ptrace", "preload")`), `878–895` (`test_real_internet`).
- `crates/rustychains/tests/netns_and_stack.rs` — 6 integration tests.

## Commands you will need
| Purpose | Command | Expected on success |
|---|---|---|
| Rust tests | `cargo test --workspace` | all pass |
| Release build + E2E | `./scripts/build-release.sh --out-dir dist && RUSTYCHAINS_BIN=dist/rustychains-$(uname -m)-unknown-linux-gnu python3 tests/e2e_blackbox.py` | all offline E2E pass |

## Scope
**In scope**:
- `tests/e2e_blackbox.py`
- `crates/rustychains/tests/netns_and_stack.rs`
- `crates/rustychains/src/config.rs` (unit test parsing `examples/*` only)

**Out of scope**:
- Production runtime logic.

## Git workflow
- Branch: `advisor/008-e2e-and-cross-engine-tests`

## Steps
### Step 1: Harden `tests/e2e_blackbox.py`
1. Replace `~/.tmp` with `tempfile.TemporaryDirectory(prefix="rc_e2e_")` (honoring `TMPDIR`).
2. Gate `test_real_internet` behind `os.environ.get("RUSTYCHAINS_E2E_ONLINE") == "1"` (skip cleanly with a message when unset).
3. Add a preflight check for `gcc -static` (skip static binary test with a clear note if `libc.a` is unavailable locally; fail in `CI=true`).
4. Query `rustychains --doctor --json` to detect `netns_ok`; run explicit `-e netns` HTTP/DNS E2E tests when `netns_ok` (and assert `netns_ok == True` when `CI=true`).
5. Add offline E2E tests for `--ca-cert` (local TLS proxy + ephemeral cert) and `--dns-mode proxy` (local UDP/TCP DNS responder).

**Verify**: `python3 -m py_compile tests/e2e_blackbox.py` → exit 0.

### Step 2: Add example-config parse tests & netns isolation test
1. In `crates/rustychains/src/config.rs`, add a unit test loading `../../examples/rustychains.toml` and `../../examples/proxychains.conf` via `load_config_file` to guarantee examples always parse cleanly.
2. In `crates/rustychains/tests/netns_and_stack.rs`, add a rootless-fork test verifying `add_default_route_v4` / `add_default_route_v6` inside an isolated `CLONE_NEWUSER | CLONE_NEWNET` (skipping gracefully if userns is blocked).

**Verify**: `cargo test --workspace` → all pass.

## Done criteria
- [ ] `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` pass
- [ ] `python3 -m py_compile tests/e2e_blackbox.py` exits 0

## STOP conditions
- `e2e_blackbox.py` fails on existing offline tests after edits.
