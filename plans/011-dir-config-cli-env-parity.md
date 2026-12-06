# Plan 011: [Direction] Close CLI / TOML / Env Configuration Asymmetries

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- crates/rustychains/src/cli.rs crates/rustychains/src/config.rs crates/rustychains/src/main.rs`

## Status
- **Priority**: P3
- **Effort**: S
- **Risk**: LOW
- **Depends on**: `plans/002-config-dns-bypass-cli-hardening.md`
- **Category**: direction
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
`no_local_bypass` is CLI-only, `dead_threshold`/`dead_cooldown_secs` are TOML-only, and `fake_ip_prefix_v4` is legacy-conf-only. Exposing all three consistently across TOML and CLI lets operators manage full-tunnel profiles in config files without repeating flags.

## Current state
- `crates/rustychains/src/cli.rs` (`lines 9–93`), `crates/rustychains/src/config.rs` (`lines 463–480`, `544–645`), `crates/rustychains/src/main.rs` (`lines 100–150`).

## Scope
**In scope**:
- `crates/rustychains/src/cli.rs`
- `crates/rustychains/src/config.rs`
- `crates/rustychains/src/main.rs`
- `examples/rustychains.toml`

## Steps
1. Add `pub no_local_bypass: Option<bool>` and `pub fake_ip_subnet: Option<u8>` (or CIDR/prefix) to `TomlConfig`, and apply them in `parse_toml_config`.
2. Add `--dead-threshold <N>`, `--dead-cooldown <SECS>`, and `--fake-ip-subnet <OCTET>` to `Cli`, and merge them in `load_and_merge_config`.
3. Add unit tests verifying TOML + CLI parity and precedence.

**Verify**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.

## Done criteria
- [ ] `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` pass

## STOP conditions
- `TomlConfig` `deny_unknown_fields` test fails due to mismatched field names.
