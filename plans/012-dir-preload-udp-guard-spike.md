# Plan 012: [Direction / Spike] Preload UDP Leak Guard (`SOCK_DGRAM` Fail-Closed Option)

> **Executor instructions**: Follow this plan step by step. This is a design
> + minimal-prototype plan; do NOT build a full `LD_PRELOAD` UDP relay bridge.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- crates/rustychains-preload/src/lib.rs crates/rustychains/src/cli.rs crates/rustychains/src/engine/preload/mod.rs`

## Status
- **Priority**: P3
- **Effort**: M
- **Risk**: MED
- **Depends on**: `plans/004-preload-ffi-and-bridge-hardening.md`
- **Category**: direction
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
`preload` (the default engine on non-root Termux/Android) passes all `SOCK_DGRAM` sockets straight through unproxied, leaking QUIC/HTTP3 and direct UDP traffic. A full `LD_PRELOAD` UDP bridge (`sendto`/`sendmsg`/`recvfrom`) is high-risk, whereas an opt-in fail-closed `--block-udp` guard (`ENETUNREACH` on non-loopback `AF_INET`/`AF_INET6` `SOCK_DGRAM` `connect`/`sendto`/`sendmsg`) forces HTTP/3 clients cleanly onto proxied TCP/HTTP2.

## Scope
**In scope**:
- `crates/rustychains-preload/src/lib.rs`
- `crates/rustychains/src/engine/preload/mod.rs`
- `crates/rustychains/src/cli.rs`
- `crates/rustychains/src/config.rs`

## Steps
1. Add `--block-udp` CLI flag / `block_udp: bool` config option (forwarded via `RUSTYCHAINS_BLOCK_UDP=1` env var to `rustychains-preload`).
2. In `crates/rustychains-preload/src/lib.rs`, when `RUSTYCHAINS_BLOCK_UDP=1`, return `-1` with `errno = ENETUNREACH` on non-loopback `AF_INET`/`AF_INET6` `SOCK_DGRAM` `connect()` (while allowing `AF_UNIX`, `AF_NETLINK`, and loopback).
3. Add unit tests for the UDP-block predicate.

**Verify**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.

## Done criteria
- [ ] `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` pass

## STOP conditions
- Blocking `SOCK_DGRAM` `connect` breaks Termux DNS (`AF_UNIX` `/dev/socket/dnsproxyd` must remain unblocked!).
