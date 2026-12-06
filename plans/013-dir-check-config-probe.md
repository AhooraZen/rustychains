# Plan 013: [Direction] Live Proxy-Hop Probing (`--check-config --probe`)

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- crates/rustychains/src/proxy/chain.rs crates/rustychains/src/cli.rs crates/rustychains/src/main.rs`

## Status
- **Priority**: P3
- **Effort**: S
- **Risk**: LOW
- **Depends on**: `plans/001-proxy-chain-and-protocols.md`
- **Category**: direction
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
`rustychains --check-config` only validates syntax and `--ca-cert` file presence. Adding opt-in `--probe` tests reachability, TLS/custom-CA verification, and SOCKS5 auth per hop (using `ProxyChain`'s existing handshake code) and reports per-hop latency in text and `--json`.

## Scope
**In scope**:
- `crates/rustychains/src/proxy/chain.rs`
- `crates/rustychains/src/cli.rs`
- `crates/rustychains/src/main.rs`

## Steps
1. Add `pub struct HopProbeResult { pub index: usize, pub addr: String, pub ok: bool, pub latency_ms: u64, pub error: Option<String> }` and `pub async fn probe_hops(&self) -> Vec<HopProbeResult>` on `ProxyChain` (TCP connect + TLS handshake for HTTPS + SOCKS5 method/auth check).
2. Add `--probe` flag to `Cli` (only valid with `--check-config`); print colored `[OK]` / `[FAIL]` results in text mode and `"probes":[...]` in `--json` mode, exiting `1` if any hop fails.
3. Add unit test against a local loopback SOCKS5/TCP listener.

**Verify**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.

## Done criteria
- [ ] `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` pass

## STOP conditions
- Refactoring `socks5::authenticate` visibility breaks existing `proxy` tests.
