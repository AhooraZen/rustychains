# Plan 005: Netns Namespace, Netlink, Packet & Stack Hardening

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step. If anything in the "STOP conditions" section occurs, stop and
> report — do not improvise.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- crates/rustychains/src/engine/netns/namespace.rs crates/rustychains/src/engine/netns/netlink.rs crates/rustychains/src/engine/netns/packet.rs crates/rustychains/src/engine/netns/stack.rs crates/rustychains/tests/netns_and_stack.rs`

## Status
- **Priority**: P1
- **Effort**: M
- **Risk**: MED
- **Depends on**: none
- **Category**: security, bug, perf
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
1. `namespace.rs` silently ignores `libc::mount` failures when masking `DNS_DAEMON_SOCKETS`, omits `/run/systemd/resolve/io.systemd.Resolve.Monitor`, writes a predictable `/tmp/rustychains-resolv-{pid}.conf` with default umask (TOCTOU), and `probe_netns_available` discards `waitpid` errors (returning a false positive on `status = 0`).
2. `packet.rs` passes non-initial IPv4 fragments and truncated packets (clamped with `.min()`) to L4 demuxing, spawning phantom sockets/sessions.
3. `stack.rs` spins 100% CPU on TUN EOF (`Ok(0)`), lets `device.tx_queue` grow unbounded while `tun_write_blocked`, drops client bytes on closed `to_proxy` channels, lacks `smoltcp` TCP timeouts, leaves dead SOCKS5 UDP relays open forever, ignores UDP peer addresses on bypass/relay sockets, has no flow/session caps, and stalls uploads for 50ms under `to_proxy` backpressure.

## Current state
- `crates/rustychains/src/engine/netns/namespace.rs`: `DNS_DAEMON_SOCKETS` (`lines 25–31`), `probe_netns_available` (`lines 108–158`), `mount_virtual_resolv_conf` (`lines 416–495`).
- `crates/rustychains/src/engine/netns/netlink.rs`: `send_and_ack` (`lines 243–282`), bare `unsafe` (`line 106`).
- `crates/rustychains/src/engine/netns/packet.rs`: `parse_ipv4`/`parse_ipv6`/`parse_l4` (`lines 38–105`).
- `crates/rustychains/src/engine/netns/stack.rs`: `run_tun_stack` (`lines 330–410`), `pump_tcp_flows` (`lines 635–680`), `run_udp_session` (`lines 870–935`).
- `crates/rustychains/tests/netns_and_stack.rs`: existing netns/stack integration tests.

## Commands you will need
| Purpose | Command | Expected on success |
|---|---|---|
| Format check | `cargo fmt --all -- --check` | exit 0 |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | exit 0, 0 warnings |
| Tests | `cargo test --workspace` | all tests pass |

## Scope
**In scope**:
- `crates/rustychains/src/engine/netns/namespace.rs`
- `crates/rustychains/src/engine/netns/netlink.rs`
- `crates/rustychains/src/engine/netns/packet.rs`
- `crates/rustychains/src/engine/netns/stack.rs`
- `crates/rustychains/tests/netns_and_stack.rs`

**Out of scope**:
- All other files in `crates/`.

## Git workflow
- Branch: `advisor/005-netns-namespace-packet-stack-hardening` in your isolated workspace. Do NOT push or merge to `main`.

## Steps
### Step 1: Harden `namespace.rs` and `netlink.rs`
1. In `namespace.rs`:
   - Add `"/run/systemd/resolve/io.systemd.Resolve.Monitor"` to `DNS_DAEMON_SOCKETS`.
   - Check `libc::mount` return value for every existing socket in `DNS_DAEMON_SOCKETS`; if any fails, return `Err(RustyError::Namespace(...))` naming the socket and `errno`, and fail closed in `child_setup_and_exec` when `mount_virtual_resolv_conf()` fails (do not downgrade to `eprintln!` and `execvp`).
   - Replace predictable `rustychains-resolv-{pid}.conf` with an `O_CREAT | O_EXCL | O_NOFOLLOW` `0o600` file with a random suffix (retry on `EEXIST`), bind-mount it, and unlink immediately.
   - Add small `EINTR`-retrying helpers for `waitpid`, `read`, and `write`; in `probe_netns_available`, fail if `waitpid < 0` or if `uid_map`/`gid_map` writes fail; add `// SAFETY:` comments to bare `unsafe` blocks (`lines 109–116`, `260`).
2. In `netlink.rs`:
   - Retry `EINTR` on `send` and `recv` in `send_and_ack`, verify `nlmsg_seq` matches the sent request, and add `// SAFETY:` comment at `line 106`.

**Verify**: `cargo test --workspace --test netns_and_stack` → pass.

### Step 2: Fix `packet.rs` fragmentation and truncation
In `crates/rustychains/src/engine/netns/packet.rs`:
- In `parse_ipv4`: reject IPv4 fragments by returning `ParsedPacket::Other` when `(u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3FFF) != 0`.
- Reject truncated packets instead of `.min()` clamping: return `ParsedPacket::Other` when `total_len > pkt.len()`, `40 + payload_len > pkt.len()`, `udp_len > l4.len()`, or TCP `l4.len() < 20`.

**Verify**: `cargo test --workspace --lib engine::netns::packet` → pass.

### Step 3: Fix `stack.rs` TUN spin, backpressure, TCP teardown, UDP peer & caps
In `crates/rustychains/src/engine/netns/stack.rs`:
1. In `run_tun_stack`:
   - Break cleanly out of the event loop on TUN `Ok(0)` (EOF) or `async_tun.readable()` / `writable()` `Err` so the loop never spins 100% CPU.
   - Cap `device.tx_queue` backpressure: pause `raw_tun_rx.recv()` and `async_tun.readable()` when `tun_write_blocked || device.tx_queue.len() >= 1024`.
2. In `pump_tcp_flows`:
   - Handle `TrySendError::Closed(_)` by setting `flow.to_proxy = None`, `flow.client_eof_sent = true`, and `sock.abort()` instead of discarding bytes.
3. Configure `sock.set_timeout(Some(smoltcp::time::Duration::from_secs(120)))` and `sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)))` on admitted `smoltcp` TCP sockets; reap `Closed` / timed-out flows cleanly.
4. Add bounded caps on concurrent TCP flows (e.g., `MAX_TCP_FLOWS = 4096`), UDP sessions (`MAX_UDP_SESSIONS = 1024`), and in-flight DNS tasks (e.g., `Arc<tokio::sync::Semaphore>::new(256)`), and signal a shared `Arc<tokio::sync::Notify>` from `run_tcp_proxy_flow` when `to_proxy_rx` drains below half capacity so `run_tun_stack` wakes immediately without a 50ms upload stall.
5. In `run_udp_session`:
   - On the bypass path, resolve `target_str` once and `sock.connect(peer_addr).await` before the loop.
   - On the SOCKS5 path, use a persistent idle deadline (`tokio::time::sleep_until`) instead of resetting per packet only on recv, ignore transient `Err(RustyError::ProxyProtocol { .. })` datagrams without breaking the session, and exit on I/O errors.

**Verify**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.

## Test plan
- `packet.rs`: unit tests for IPv4 fragment (`MF` / non-zero offset), truncated IPv4/IPv6/UDP, and `<20B` TCP header returning `ParsedPacket::Other`.
- `tests/netns_and_stack.rs`: test TUN EOF clean exit, closed `to_proxy` aborting `smoltcp` socket without dropping bytes, and `DNS_DAEMON_SOCKETS` including `io.systemd.Resolve.Monitor`.

## Done criteria
- [ ] `cargo fmt --all -- --check` exits 0
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` exits 0
- [ ] `cargo test --workspace` exits 0
- [ ] `git diff --stat` contains only the 5 in-scope files

## STOP conditions
- `smoltcp` API differs from `0.14` expectations (`set_timeout`/`set_keep_alive`).
- Any test in `netns_and_stack.rs` fails twice.
