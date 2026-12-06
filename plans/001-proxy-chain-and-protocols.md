# Plan 001: Proxy Chain Circuit-Breaker, Protocol Hardening & Custom-CA TLS Cache

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step. If anything in the "STOP conditions" section occurs, stop and
> report — do not improvise.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- crates/rustychains/src/proxy/chain.rs crates/rustychains/src/proxy/http.rs crates/rustychains/src/proxy/socks4.rs crates/rustychains/src/proxy/socks5.rs`
> If any in-scope file changed since this plan was written, compare the
> "Current state" excerpts against the live code before proceeding; on a
> mismatch, treat it as a STOP condition.

## Status
- **Priority**: P1
- **Effort**: S
- **Risk**: LOW
- **Depends on**: none
- **Category**: security, bug, perf
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
Four distinct defects affect the proxy layer:
1. `dial_sequence` marks `next_idx` healthy *before* `next_idx` performs its own auth/TLS/CONNECT handshake, resetting `consecutive_failures` to `0` on every attempt so multi-hop circuit breakers with `dead_threshold >= 2` (default `3`) can never trip.
2. `dial_dynamic` aborts the whole connection on exit-hop failure instead of popping the broken exit hop and retrying through the surviving prefix; `dial_round_robin` and `dial_random` also retry the exact same failing healthy sequence repeatedly without falling back to cooled-down hops.
3. `http::get_tls_config` runs synchronous `std::fs::read` and rebuilds `rustls::RootCertStore` on every HTTPS CONNECT handshake when `--ca-cert` is set.
4. `socks4::handshake_connect` allows embedded NUL (`0x00`) bytes in `user_id` (prematurely terminating the NUL-delimited `USERID` field), and `socks5::Socks5UdpRelay::recv_from` ignores the UDP sender `SocketAddr` on an unconnected wildcard socket.

## Current state
- `crates/rustychains/src/proxy/chain.rs` — proxy chain dialing (`dial_dynamic`, `dial_random`, `dial_round_robin`, `dial_sequence`, health tracking).
  - Lines 338–353 (`dial_dynamic`):
    ```rust
    if let (Some(stream), Some(&last_idx)) = (active_stream, established_prefix.last()) {
        let last_hop = &self.config.proxies[last_idx];
        match self.tunnel_hop(stream, last_hop, target).await {
            Ok(final_stream) => {
                self.mark_success(last_idx);
                return Ok(final_stream);
            }
            Err(e) => {
                if should_penalize_hop(&e) {
                    self.mark_failure(last_idx);
                }
                self.stats.inc_proxy_error();
                return Err(e);
            }
        }
    }
    ```
  - Lines 501–506 (`dial_sequence`):
    ```rust
    match self.tunnel_hop(stream, cur_hop, &next_target).await {
        Ok(s) => {
            self.mark_success(cur_idx);
            self.mark_success(next_idx);
            stream = s;
        }
    ```
- `crates/rustychains/src/proxy/http.rs` — HTTP/HTTPS CONNECT client + `rustls` config builder (`lines 197–217` call `build_tls_config(false, Some(path))` uncached on every handshake).
- `crates/rustychains/src/proxy/socks4.rs` — SOCKS4/4a client (`lines 19–50` write `user_id` bytes without checking for `0x00`).
- `crates/rustychains/src/proxy/socks5.rs` — SOCKS5 TCP + UDP ASSOCIATE client (`lines 58–64` ignore sender `SocketAddr` in `recv_from`; `lines 112–116` bind `0.0.0.0:0` / `[::]:0` without `connect()`).
- **Repo conventions**: Errors use `RustyError` (`crate::error::{Result, RustyError}`); no `unwrap()`/`expect()`/`panic!` in production code; all code must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.

## Commands you will need
| Purpose | Command | Expected on success |
|---|---|---|
| Format check | `cargo fmt --all -- --check` | exit 0 |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | exit 0, 0 warnings |
| Tests | `cargo test --workspace` | all tests pass |

## Scope
**In scope** (the only files you should modify):
- `crates/rustychains/src/proxy/chain.rs`
- `crates/rustychains/src/proxy/http.rs`
- `crates/rustychains/src/proxy/socks4.rs`
- `crates/rustychains/src/proxy/socks5.rs`

**Out of scope** (do NOT touch):
- `crates/rustychains/src/config.rs`, `dns.rs`, `engine/**`, `main.rs`, `Cargo.toml`.

## Git workflow
- Branch: `advisor/001-proxy-chain-and-protocols` (create in your isolated workspace from HEAD `3a8fc7d`).
- Conventional commits; do NOT push or merge to `main`.

## Steps
### Step 1: Fix `ProxyChain` multi-hop circuit breaker, dynamic exit recovery, and RR/Random dedup
In `crates/rustychains/src/proxy/chain.rs`:
1. In `dial_sequence`, delete `self.mark_success(next_idx);` (line 504) after `self.tunnel_hop(stream, cur_hop, &next_target).await`. Each hop is marked healthy only after its own `tunnel_hop` succeeds.
2. In `dial_dynamic` (lines 338–353), wrap the final exit-hop `tunnel_hop` in a loop: when `tunnel_hop(stream, last_hop, target)` fails with `Err(e)`, if `should_penalize_hop(&e)` mark `last_idx` failed; if `established_prefix.len() > 1`, pop `last_idx`, rebuild the shortened prefix via `self.dial_prefix(&established_prefix).await` (updating `active_stream`), and retry `target`; otherwise return `Err(e)`.
3. In `dial_round_robin` and `dial_random`, track already-attempted `Vec<usize>` hop sequences within a single call (`HashSet<Vec<usize>>`), skip duplicates, and once all healthy candidates have been attempted, fall back to cooled-down hops (mirroring `dial_failover`) instead of repeating the same failing healthy sequence.

**Verify**: `cargo test --workspace --lib proxy::chain` → all existing + new tests pass.

### Step 2: Cache custom `--ca-cert` `rustls::ClientConfig` in `http.rs`
In `crates/rustychains/src/proxy/http.rs`:
- Replace the uncached `if let Some(path) = ca_cert { return build_tls_config(false, Some(path)); }` in `get_tls_config` with a process-wide cache `static TLS_CONFIG_CUSTOM_CA: OnceLock<parking_lot::Mutex<HashMap<PathBuf, Arc<ClientConfig>>>> = OnceLock::new();` (canonicalizing `path` or using `path.to_path_buf()` as key) so each distinct `--ca-cert` bundle is read from disk and parsed at most once.

**Verify**: `cargo test --workspace --lib proxy::chain::tests::dir01` → pass.

### Step 3: Reject NUL bytes in `socks4.rs` and validate UDP peer in `socks5.rs`
1. In `crates/rustychains/src/proxy/socks4.rs::handshake_connect`, check `if user_id.contains(&0)` and return `Err(RustyError::ProxyProtocol { hop: hop_name, message: "SOCKS4/4a username cannot contain NUL bytes".to_string() })`.
2. In `crates/rustychains/src/proxy/socks5.rs`:
   - In `handshake_udp_associate`, `self.udp_socket.connect(relay_addr).await?` (or in `Socks5UdpRelay::recv_from`, loop ignoring packets whose `from_addr != self.relay_addr` and ignoring malformed stray datagrams rather than failing the whole session on a single spoofed packet; connecting the UDP socket is simplest if `relay_addr` is exact — note `self.udp_socket.connect(relay_addr)` also lets the kernel filter unexpected peers).

**Verify**: `cargo test --workspace --lib proxy::` → all pass.

## Test plan
Add focused unit tests (using `tokio::io::duplex` / `TcpListener` / `UdpSocket` on loopback):
1. `chain.rs`:
   - Multi-hop `Strict` chain with `dead_threshold = 3`: hop 0 succeeds, hop 1 fails auth/TLS 3 times -> hop 1 becomes dead (`dead_until.is_some()`).
   - `dial_dynamic`: 2-hop chain where hop 1 fails exit `CONNECT` -> pops hop 1 and succeeds through hop 0.
   - `dial_round_robin` / `dial_random`: does not retry identical failing sequence, falls back to cooled-down hop.
2. `http.rs`:
   - Calling `get_tls_config(false, Some(path))` twice returns `Arc::ptr_eq(&cfg1, &cfg2)`.
3. `socks4.rs`:
   - Happy-path SOCKS4 + SOCKS4a handshake over `tokio::io::duplex`, NUL byte in `username` rejected, truncated reply rejected.
4. `socks5.rs`:
   - `handshake_connect` (no-auth + RFC 1929 user/pass + auth failure + `0x05` error reply) and `handshake_udp_associate` (`0.0.0.0` bound-addr fallback + stray-peer packet ignored) over `tokio::io::duplex` / loopback `UdpSocket`.

## Done criteria
- [ ] `cargo fmt --all -- --check` exits 0
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` exits 0
- [ ] `cargo test --workspace` exits 0 with all new tests passing
- [ ] `git diff --stat` contains only the 4 in-scope files

## STOP conditions
- Current state in `chain.rs`, `http.rs`, `socks4.rs`, or `socks5.rs` differs from the excerpts above.
- Any verification command fails twice after a fix attempt.
- A fix requires modifying files outside the 4 in-scope files.

## Maintenance notes
- Plan 009 or 013 may later store `Arc<ClientConfig>` directly on `ProxyChain`; caching in `OnceLock` in `http.rs` is compatible with both.
