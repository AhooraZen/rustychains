# Plan 007: Ptrace Scratch-Memory `sockaddr` Rewrite & Bridge Peer-UID Verification

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step. If anything in the "STOP conditions" section occurs, stop and
> report — do not improvise.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- crates/rustychains/src/engine/ptrace/mod.rs`

## Status
- **Priority**: P2
- **Effort**: M
- **Risk**: MED
- **Depends on**: `plans/006-ptrace-seccomp-hardening.md`
- **Category**: bug, security
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
1. `rewrite_sockaddr_for_target` overwrites the tracee's own `addr_ptr` buffer in place while sibling threads remain running, then restores `original_bytes` on syscall-exit. Multi-threaded tracees sharing a `sockaddr` (e.g., thread pools or shared DNS server `sockaddr_in`) can observe `127.0.0.1:<port>` or have real addresses overwritten with loopback on out-of-order exits, and a sibling thread can race the rewrite (TOCTOU).
2. `ptrace`'s `BridgeRegistry` binds unauthenticated loopback listeners (`127.0.0.1:0`, `[::1]:0`), allowing any local user on a multi-user host to connect to the discovered port and tunnel through the victim's proxy chain.

## Current state
- `crates/rustychains/src/engine/ptrace/mod.rs`: `rewrite_sockaddr_for_target` (`lines 1104–1140`), `get_or_spawn_tcp`/`udp` (`lines 336–487`), `read_syscall_regs` / `write_tracee_mem` (`lines 65–181`, `1370–1410`).

## Commands you will need
| Purpose | Command | Expected on success |
|---|---|---|
| Format & Lint | `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings` | exit 0 |
| Tests | `cargo test --workspace` | all tests pass |

## Scope
**In scope**:
- `crates/rustychains/src/engine/ptrace/mod.rs` (or `regs.rs` / `bridge.rs` if Plan 009 landed first)

**Out of scope**:
- All other files in `crates/`.

## Git workflow
- Branch: `advisor/007-ptrace-scratch-memory-and-peer-uid`

## Steps
### Step 1: Relocate rewritten `sockaddr` to per-thread stack scratch space
1. Instead of mutating the tracee's `addr_ptr` in place for `SYS_CONNECT` and `SYS_SENDTO`, write the rewritten `sockaddr` below the tracee thread's stack pointer (on `x86_64`: `sp - 128 - 128` to clear the 128-byte System V ABI red zone, 16-byte aligned; on `aarch64`: `(sp - 128) & !15`), and patch the `addr_ptr` syscall argument register (`regs.args[1]` for `SYS_CONNECT`, `regs.args[4]` for `SYS_SENDTO`) with `PTRACE_SETREGSET`, restoring the original register value on syscall-exit (`PendingExitAction::RestoreRegs`).
2. For `SYS_SENDMSG`/`SYS_SENDMMSG`, copy the `msghdr` + rewritten `sockaddr` into the scratch region when `addr_ptr` is read-only or shared, patching `msg_name` + `msghdr_ptr` register and restoring the register on syscall-exit (no in-place mutation of caller `sockaddr` buffers).

**Verify**: `cargo test --workspace --lib engine::ptrace` → pass.

### Step 2: Add peer-UID check on `ptrace` loopback bridges
1. Add a helper `verify_loopback_peer_uid(local_addr: SocketAddr, peer_addr: SocketAddr, expected_uid: u32) -> bool` using `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6` (or `NETLINK_SOCK_DIAG`), returning `true` if the inode's UID matches `expected_uid` or if `/proc/net` is unreadable in restricted containers.
2. Call it on accepted TCP connections and new UDP `client_addr` sessions, dropping mismatched-UID peers immediately.

**Verify**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.

## Test plan
- Unit tests for stack-scratch address alignment (`x86_64` 128B red-zone clearance, `aarch64` 16B alignment) and `/proc/net/tcp` UID parser.

## Done criteria
- [ ] `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` pass
- [ ] Only `ptrace` module files modified

## STOP conditions
- `PTRACE_SETREGSET` `NT_PRSTATUS` layout differs on `aarch64` vs `x86_64` in a way that fails compilation or tests.
