# Plan 010: [Direction] Wire `DnsMode::Proxy` & `bypass_domains` in `preload` IPC

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- crates/rustychains/src/engine/preload/mod.rs crates/rustychains/src/dns.rs`

## Status
- **Priority**: P3
- **Effort**: M
- **Risk**: MED
- **Depends on**: `plans/002-config-dns-bypass-cli-hardening.md`, `plans/004-preload-ffi-and-bridge-hardening.md`
- **Category**: direction
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
In `engine/preload/mod.rs::handle_ipc_conn`, `getaddrinfo` lookups unconditionally allocate Fake-IPs (`198.18.0.0/15`), ignoring `dns_mode = "proxy"` (for tools that require real resolved IPs instead of Fake-IPs) and `bypass_domains` rules.

## Current state
- `crates/rustychains/src/engine/preload/mod.rs`: `handle_ipc_conn` (`lines 287–338`).
- `crates/rustychains/src/dns.rs`: `handle_dns_query` (`lines 325–396`).

## Scope
**In scope**:
- `crates/rustychains/src/engine/preload/mod.rs`
- `crates/rustychains/src/dns.rs` (export helper to build a minimal A/AAAA DNS query and parse first A/AAAA answer IP)

**Out of scope**:
- `crates/rustychains-preload/src/lib.rs` (wire IPC protocol unchanged).

## Steps
1. In `dns.rs`, add `pub async fn resolve_host_via_proxy(host: &str, want_v6: bool, chain: &Arc<ProxyChain>) -> Result<Option<IpAddr>>` that builds a standard A or AAAA DNS query packet, forwards it through `forward_dns_over_proxy_tcp` / `forward_dns_over_socks5_udp`, and parses the first matching A/AAAA RR from the answer section.
2. In `preload/mod.rs::handle_ipc_conn`, when `chain.config().dns_mode == DnsMode::Proxy` (and not matched by `bypass_domains`), call `resolve_host_via_proxy` and return the real IPv4/IPv6 in the existing 6/18-byte IPC reply.
3. Add unit tests for `resolve_host_via_proxy` answer parsing and `handle_ipc_conn` under `DnsMode::Proxy`.

**Verify**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.

## Done criteria
- [ ] `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` pass

## STOP conditions
- Wire DNS answer parsing encounters compressed RRs that require full `parse_qname` skipping and fails tests twice.
