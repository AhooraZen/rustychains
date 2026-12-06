# Plan 009: Structural Refactor, Deduplication & Module Decomposition

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- crates/rustychains/src/`

## Status
- **Priority**: P2
- **Effort**: M
- **Risk**: LOW
- **Depends on**: `plans/002-config-dns-bypass-cli-hardening.md`, `plans/004-preload-ffi-and-bridge-hardening.md`, `plans/005-netns-namespace-packet-stack-hardening.md`, `plans/006-ptrace-seccomp-hardening.md`
- **Category**: tech-debt
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
1. `DNS_DAEMON_SOCKETS` was duplicated between `netns/namespace.rs` and `ptrace/mod.rs` and already drifted.
2. `doctor.rs` re-implements `select_engine(EngineKind::Auto)` inline and has 22 stray spaces in two hint strings (`lines 270, 277`).
3. `config.rs` (1,059 LOC), `ptrace/mod.rs` (1,542 LOC), and `netns/stack.rs` (976 LOC, with two `#[allow(clippy::too_many_arguments)]` suppressions) are oversized; `config.rs` also hosts unrelated `quote_json()` and `is_termux()` helpers.
4. `netns/mod.rs` and `preload/mod.rs` duplicate the `SIGINT`/`SIGTERM`/`SIGWINCH` forwarding `select!` loop, and `rustychains-preload` duplicates `"RC01"` wire constants across crates.

## Current state
- `crates/rustychains/src/engine/mod.rs` (`lines 32–70`), `doctor.rs` (`lines 71–91, 270, 277`), `config.rs`, `engine/ptrace/mod.rs`, `engine/netns/stack.rs` (`lines 432, 750`), `engine/netns/mod.rs` (`lines 34–63`), `engine/preload/mod.rs` (`lines 167–197`).

## Commands you will need
| Purpose | Command | Expected on success |
|---|---|---|
| Format & Lint | `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings` | exit 0 |
| Tests | `cargo test --workspace` | all tests pass |

## Scope
**In scope**:
- `crates/rustychains/src/engine/mod.rs`
- `crates/rustychains/src/doctor.rs`
- `crates/rustychains/src/ui.rs`
- `crates/rustychains/src/config.rs` (split into `crates/rustychains/src/config/{mod.rs,uri.rs,toml.rs,legacy.rs}`)
- `crates/rustychains/src/engine/netns/namespace.rs`
- `crates/rustychains/src/engine/netns/mod.rs`
- `crates/rustychains/src/engine/netns/stack.rs`
- `crates/rustychains/src/engine/preload/mod.rs`
- `crates/rustychains/src/engine/ptrace/mod.rs` (split into `mod.rs`, `regs.rs`, `bridge.rs`, `socket_cache.rs`)
- `crates/rustychains/src/main.rs`, `crates/rustychains/src/stats.rs` (import path updates only)

**Out of scope**:
- Behavioral changes (pure structural refactor).

## Git workflow
- Branch: `advisor/009-structural-refactor-and-dedup`

## Steps
### Step 1: Unify `DNS_DAEMON_SOCKETS`, `resolve_auto_engine`, and fix `doctor.rs` hints
1. Remove duplicate socket arrays from `netns/namespace.rs` and `ptrace/mod.rs`; import `crate::dns::DNS_DAEMON_SOCKETS` in both.
2. Add `pub fn resolve_auto_engine(netns_ok: bool, ptrace_ok: bool, preload_ok: bool, is_android_or_termux: bool, is_non_root: bool) -> Option<(SelectedEngine, &'static str)>` in `engine/mod.rs` and call it from both `select_engine()` and `DoctorReport::collect()`.
3. Remove the 22-space wrapping artifact in `doctor.rs:270, 277`.

### Step 2: Extract `forward_child_signals` & `relay_tcp_stream` in `engine/mod.rs`
Share the `SIGINT`/`SIGTERM`/`SIGWINCH` forwarding loop used by `netns/mod.rs` and `preload/mod.rs`, and extract `relay_tcp_stream` shared by `preload/mod.rs` and `ptrace/mod.rs`.

### Step 3: Encapsulate `TunStack` in `netns/stack.rs`
Group `run_tun_stack` local state into `struct TunStack` with `&mut self` methods and remove both `#[allow(clippy::too_many_arguments)]` attributes.

### Step 4: Split `config.rs` and `ptrace/mod.rs`
1. Move `quote_json` to `ui.rs` and `is_termux` to `engine/mod.rs`; split `config.rs` into `config/{mod.rs, uri.rs, toml.rs, legacy.rs}` with re-exports preserving public API.
2. Split `engine/ptrace/mod.rs` into `engine/ptrace/{mod.rs, regs.rs, bridge.rs, socket_cache.rs}`.

**Verify**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.

## Done criteria
- [ ] Zero `#[allow(clippy::too_many_arguments)]` in `netns/stack.rs`
- [ ] `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` pass

## STOP conditions
- Any public symbol path used by `tests/netns_and_stack.rs` breaks without a clean re-export.
