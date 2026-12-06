# Plan 004: Preload FFI Safety, Loopback DNS, TOCTOU & Bridge Resilience

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step. If anything in the "STOP conditions" section occurs, stop and
> report — do not improvise.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- crates/rustychains-preload/src/lib.rs crates/rustychains/src/engine/preload/mod.rs`

## Status
- **Priority**: P1
- **Effort**: M
- **Risk**: LOW
- **Depends on**: none
- **Category**: security, bug
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
`rustychains-preload` is an `LD_PRELOAD` `cdylib` loaded into arbitrary processes (and the default engine on non-root Termux):
1. `write_all_fd` uses `libc::write` instead of `send(..., MSG_NOSIGNAL)`, so a closed bridge/IPC socket kills the target with `SIGPIPE`.
2. `connect()` bypasses all loopback addresses including port 53 (`127.0.0.53:53`), leaking TCP DNS; and `handle_bridge_conn` does not route `dst.port() == 53` through `dns::handle_dns_query`.
3. `getaddrinfo`/`freeaddrinfo` skip `AI_CANONNAME`, return port `0` instead of `EAI_SERVICE`, fail on scoped IPv6 `%`, and risk heap-corruption UB if `OWN_ADDRINFOS` is poisoned; ~45 `unsafe` blocks lack `// SAFETY:` comments.
4. `choose_runtime_dir` and `materialize_preload_so` have symlink/permission TOCTOU races, `preload::run` leaks `rc-<pid>.sock` on early errors, `accept()` loops break permanently on transient errors, token/header `read_exact` has no timeout or concurrency cap, and `constant_time_eq_16` lacks an optimization barrier.

## Current state
- `crates/rustychains-preload/src/lib.rs`: `connect` (`lines 268–430`), `getaddrinfo` (`lines 438–506`), `freeaddrinfo` (`lines 511–534`), `alloc_addrinfo` (`lines 661–717`), `write_all_fd` (`lines 719–736`).
- `crates/rustychains/src/engine/preload/mod.rs`: `run` (`lines 70–215`), `handle_bridge_conn` (`lines 220–285`), `handle_ipc_conn` (`lines 287–338`), `constant_time_eq_16` (`lines 348–354`), `materialize_preload_so` (`lines 355–373`), `choose_runtime_dir` (`lines 375–415`).

## Commands you will need
| Purpose | Command | Expected on success |
|---|---|---|
| Format check | `cargo fmt --all -- --check` | exit 0 |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | exit 0, 0 warnings |
| Tests | `cargo test --workspace` | all tests pass |

## Scope
**In scope**:
- `crates/rustychains-preload/src/lib.rs`
- `crates/rustychains/src/engine/preload/mod.rs`

**Out of scope**:
- All other files in `crates/`.

## Git workflow
- Branch: `advisor/004-preload-ffi-and-bridge-hardening` in your isolated workspace. Do NOT push or merge to `main`.

## Steps
### Step 1: Harden `crates/rustychains-preload/src/lib.rs`
1. In `write_all_fd`, replace `libc::write(fd, ...)` with `libc::send(fd, data.as_ptr().cast(), data.len(), libc::MSG_NOSIGNAL)`.
2. Extract a pure helper `fn should_bypass_ip(ip_is_loopback: bool, ip_is_unspecified: bool, port: u16) -> bool` returning `(ip_is_loopback && port != 53) || ip_is_unspecified`, and use it in `connect` for IPv4, IPv6, and IPv4-mapped IPv6 so TCP port 53 (e.g. `127.0.0.53:53`) is NOT bypassed.
3. In `connect`:
   - If `real_connect_fn()` is `None`, set `*errno_ptr() = libc::ENOSYS;` before returning `-1`.
   - Set bounded `SO_RCVTIMEO` and `SO_SNDTIMEO` (e.g., 10s `libc::timeval`) on the bridge socket and on the IPC Unix socket in `query_ipc_fake_ip`.
   - Save/restore `errno` around `fcntl(sockfd, F_SETFL, orig_flags)` on error paths.
4. In `getaddrinfo` / `freeaddrinfo` / `alloc_addrinfo`:
   - Recover from poisoned `OWN_ADDRINFOS` via `.unwrap_or_else(|e| e.into_inner())` instead of `.ok()`.
   - If `node_str.contains('%')` (scoped IPv6 literal like `fe80::1%eth0`), pass through to `real_gai`.
   - Validate `want_family` is `AF_UNSPEC`, `AF_INET`, or `AF_INET6`; otherwise return `libc::EAI_FAMILY`.
   - Validate `service` via `try_resolve_service_port(service) -> std::result::Result<u16, libc::c_int>` returning `Err(libc::EAI_SERVICE)` on unknown non-numeric service strings.
   - If `!hints.is_null() && ((*hints).ai_flags & libc::AI_CANONNAME) != 0`, set `ai_canonname` via `libc::strdup` (with `CString::new`) and free `ai.ai_canonname` in `freeaddrinfo` via `libc::free`.
5. Add concise `// SAFETY:` comments to every `unsafe` block in `crates/rustychains-preload/src/lib.rs`.

**Verify**: `cargo test -p rustychains-preload` → all pass.

### Step 2: Harden `crates/rustychains/src/engine/preload/mod.rs`
1. `choose_runtime_dir`: inspect `fs::symlink_metadata(dir)` (`is_dir() && !m.file_type().is_symlink() && m.uid() == uid`) *before* calling `fs::set_permissions(dir, 0o700)`; fail candidate if `set_permissions` errors or `(fs::symlink_metadata(dir)?.mode() & 0o077) != 0`.
2. `materialize_preload_so`: write `.tmp` using `OpenOptions::new().write(true).create_new(true).mode(0o700)`; before reusing an existing `path`, verify `symlink_metadata` (`is_file() && !is_symlink() && uid() == uid && (mode & 0o077) == 0 && len() == EMBEDDED_PRELOAD_SO.len() as u64`) and `fs::read(&path).ok().as_deref() == Some(EMBEDDED_PRELOAD_SO)`.
3. In `run`: check `fs::set_permissions(&ipc_path, fs::Permissions::from_mode(0o600))?` (don't swallow errors) and wrap `ipc_path` in a small `struct SocketCleanup(PathBuf)` with `Drop` so early `?` returns always unlink `rc-<pid>.sock`.
4. In the 3 `accept()` loops (`v4`, `v6`, `ipc`), log transient errors (`debug!`) + `tokio::time::sleep(Duration::from_millis(10)).await; continue;` instead of `break;`.
5. Wrap token + header `read_exact` in `handle_bridge_conn` and `handle_ipc_conn` in `tokio::time::timeout(Duration::from_secs(5), ...)` and bound concurrent bridge/IPC tasks via `Arc<tokio::sync::Semaphore>` (e.g., 1024 permits).
6. In `handle_bridge_conn`, if `dst.port() == 53`, ack `[0x00]` and run a 2-byte length-prefixed TCP DNS loop calling `crate::dns::handle_dns_query(&query, &chain, &fake_ips).await` (matching `ptrace` TCP:53 handling).
7. In `constant_time_eq_16`, wrap the XOR accumulator in `std::hint::black_box(diff) == 0`.

**Verify**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.

## Test plan
- `rustychains-preload`: tests for `try_resolve_service_port` (`EAI_SERVICE` on unknown string), `should_bypass_ip` (`127.0.0.53:53` -> `false`, `127.0.0.1:8080` -> `true`), `AI_CANONNAME` allocation + `freeaddrinfo` cleanup.
- `preload/mod.rs`: tests for `SocketCleanup` drop guard, `handle_bridge_conn` timeout on stalled client, and `handle_bridge_conn` TCP:53 Fake-IP DNS response.

## Done criteria
- [ ] `cargo fmt --all -- --check` exits 0
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` exits 0
- [ ] `cargo test --workspace` exits 0
- [ ] Every `unsafe` block in `crates/rustychains-preload/src/lib.rs` has a `// SAFETY:` comment
- [ ] `git diff --stat` contains only the 2 in-scope files

## STOP conditions
- Any `unsafe` invariant cannot be proven sound.
- Verification fails twice.
