# Plan 006: Ptrace & Seccomp-BPF Hardening

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step. If anything in the "STOP conditions" section occurs, stop and
> report — do not improvise.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- crates/rustychains/src/engine/ptrace/seccomp.rs crates/rustychains/src/engine/ptrace/mod.rs`

## Status
- **Priority**: P1
- **Effort**: M
- **Risk**: LOW
- **Depends on**: none
- **Category**: security, bug
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
1. On `x86_64` kernels with `CONFIG_X86_X32_ABI=y`, x32 syscalls share `AUDIT_ARCH_X86_64` with bit 30 (`0x4000_0000`) set, bypassing all `seccomp-BPF` `JEQ` checks.
2. In `ptrace/mod.rs`, any failure in `read_tracee_mem`, `get_or_spawn_tcp`/`udp`, or `write_tracee_mem` returns `false` and resumes with `PTRACE_CONT` (silent fail-open proxy/DNS leak).
3. Intervening signals (`SIGURG`, `SIGALRM`, `SIGWINCH`) before syscall-exit enter the `else` branch and resume with `PTRACE_CONT` instead of `PTRACE_SYSCALL`, dropping `RestoreMemory`/`SetReturnValue`.
4. `BLOCKED_UNIX_DNS_SOCKETS` omits `/var/run/nscd/socket`, `/var/run/*` normalization, and `SYS_SENDTO`/`SYS_SENDMSG`/`SYS_SENDMMSG` checks; `MSG_FASTOPEN` is hardcoded as UDP; `pidfd_getfd` failures silently default to TCP without `/proc/{tgid}/fd` fallback; `waitpid` doesn't retry `EINTR`; post-`fork()` allocates; bridge accept loops break on transient errors; and `BridgeRegistry` eviction kills active listeners/UDP sessions.

## Current state
- `crates/rustychains/src/engine/ptrace/seccomp.rs`: `build_seccomp_filter` (`lines 69–94`), `probe_ptrace_available` (`lines 149–213`).
- `crates/rustychains/src/engine/ptrace/mod.rs`: `BLOCKED_UNIX_DNS_SOCKETS` (`lines 43–49`), `BridgeRegistry` (`lines 183–405`), `handle_tcp_dns_bridge` (`lines 519–542`), `run` (`lines 673–930`), `handle_seccomp_stop` (`lines 932–1078`), `probe_socket_dgram` (`lines 1159–1223`).

## Commands you will need
| Purpose | Command | Expected on success |
|---|---|---|
| Format check | `cargo fmt --all -- --check` | exit 0 |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | exit 0, 0 warnings |
| Tests | `cargo test --workspace` | all tests pass |

## Scope
**In scope**:
- `crates/rustychains/src/engine/ptrace/seccomp.rs`
- `crates/rustychains/src/engine/ptrace/mod.rs`

**Out of scope**:
- All other files in `crates/`.

## Git workflow
- Branch: `advisor/006-ptrace-seccomp-hardening` in your isolated workspace. Do NOT push or merge to `main`.

## Steps
### Step 1: Harden `seccomp.rs`
1. Under `#[cfg(target_arch = "x86_64")]` in `build_seccomp_filter`, insert a `BPF_JMP | BPF_JGE | BPF_K` check against `0x4000_0000` right after loading `OFFSET_NR` that jumps to `SECCOMP_RET_ENOSYS` (update filter array length & jump offsets accordingly).
2. In `probe_ptrace_available`, retry `waitpid` on `EINTR` and return `(false, ...)` if `waitpid < 0`.

**Verify**: `cargo test --workspace --lib engine::ptrace::seccomp` → pass.

### Step 2: Fix `ptrace/mod.rs` signal-resume race, fail-closed errors, `EINTR` & post-`fork()` safety
1. Pre-build `argv` (`CString`s) before `libc::fork()` in `ptrace::run`; replace post-`fork()` `eprintln!`/allocations in the child with async-signal-safe `libc::write(libc::STDERR_FILENO, ...)` and `_exit(126)`.
2. Retry `waitpid` on `EINTR` in the initial `child_pid` wait and verify `WIFSTOPPED(status)` before `PTRACE_SETOPTIONS`; log non-`ESRCH` errors from `ptrace(PTRACE_CONT/PTRACE_SYSCALL, ...)`.
3. In `run()`'s `PTRACE_EVENT_*`, `SIGSTOP`, and signal-delivery `else` branches, resume with `if pending_exits.contains_key(&tid) { libc::PTRACE_SYSCALL } else { libc::PTRACE_CONT }` so intervening signals never cancel a pending exit action.
4. Fail closed on interceptable targets: in `rewrite_sockaddr_for_target` / `handle_seccomp_stop`, if bridge spawn or `write_tracee_mem` fails (rolling back any partial `write_tracee_mem` if needed), call `skip_syscall(tid)` and insert `PendingExitAction::SetReturnValue(-i64::from(libc::ENETUNREACH))` (and return `true` so `PTRACE_SYSCALL` runs).

**Verify**: `cargo test --workspace --lib engine::ptrace::tests` → pass.

### Step 3: Unix DNS normalization, `MSG_FASTOPEN`, `pidfd_getfd` `/proc` fallback, and bridge hardening
1. Add `"/var/run/nscd/socket"` (and normalize `sun_path`: collapse repeated `/` and map `"/var/run/"` -> `"/run/"`) in `is_blocked_unix_dns_socket(sun_path: &str) -> bool`. Apply this check in `SYS_CONNECT`, `SYS_SENDTO`, `SYS_SENDMSG`, and `SYS_SENDMMSG` (reading `addr_len >= 3` for `AF_UNIX`).
2. In `SYS_SENDTO` / `SYS_SENDMSG` / `SYS_SENDMMSG`, check `flags & libc::MSG_FASTOPEN != 0` and pass `is_udp = false` when `MSG_FASTOPEN` is set.
3. In `probe_socket_dgram`, try `pidfd_open(tgid, 0)` first; when `pidfd_getfd` returns `Unsupported`, log a one-time `warn!` and fall back to inspecting `/proc/{tgid}/fd/{fd}` (`read_link` -> `socket:[inode]`) against `/proc/{tgid}/net/udp` & `/proc/{tgid}/net/udp6` to detect `SOCK_DGRAM`.
4. Harden `ptrace` bridge accept loops (recover on transient `accept()` errors with `continue` + brief sleep), add `tokio::time::timeout(Duration::from_secs(5), ...)` + `Semaphore` concurrency bound in `handle_tcp_dns_bridge`, and `break` (closing socket) if `dns::handle_dns_query` returns `Err`.
5. In `BridgeRegistry`, update `last_used` on inbound UDP replies too, and skip capacity eviction for entries touched within the last 5 seconds (or with active UDP sessions).

**Verify**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.

## Test plan
- `seccomp.rs`: test `x86_64` filter rejects `0x4000_0000 | SYS_CONNECT` with `SECCOMP_RET_ENOSYS`.
- `ptrace/mod.rs`: tests for `is_blocked_unix_dns_socket` (`/var/run/nscd/socket`, `//run/systemd/resolve/io.systemd.Resolve`, `/var/run/avahi-daemon/socket`), `BridgeRegistry` 5s grace-window protection.

## Done criteria
- [ ] `cargo fmt --all -- --check` exits 0
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` exits 0
- [ ] `cargo test --workspace` exits 0
- [ ] `git diff --stat` contains only the 2 in-scope files

## STOP conditions
- `seccomp.rs` BPF instruction count or jump offsets fail existing `seccomp::tests`.
- Verification fails twice.
