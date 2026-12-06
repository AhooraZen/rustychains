# Plan 002: Config, DNS, Bypass, UI & Build ELF Hardening

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step. If anything in the "STOP conditions" section occurs, stop and
> report — do not improvise.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- crates/rustychains/src/config.rs crates/rustychains/src/dns.rs crates/rustychains/src/bypass.rs crates/rustychains/src/ui.rs crates/rustychains/src/main.rs crates/rustychains/build.rs`

## Status
- **Priority**: P1
- **Effort**: M
- **Risk**: LOW
- **Depends on**: none
- **Category**: security, bug
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
1. `ProxyHop::parse_uri` interpolates raw unredacted proxy URIs (including `user:pass`) into `RustyError::Config`, leaking credentials to stderr and `--check-config --json`.
2. `discover_config_path` silently loads `./rustychains.toml` from untrusted CWDs without checking ownership/permissions.
3. `FakeIpTable::lookup` fails on IPv4-mapped IPv6 (`::ffff:198.18.x.y`), `parse_qname` accepts reserved RFC 1035 label types (`0x40..=0xBF`), header/forward compression pointers, and lossy non-UTF8 bytes, and `forward_dns_over_*` + `parse_upstream_dns` skip response `tx_id`/length and port/host validation.
4. `TomlConfig` silently ignores unknown keys, legacy `proxychains.conf` truncates `#` inside passwords and double-brackets IPv6 hosts, `direct://` displays as `direct://:0`, `BypassRules::add_domain_glob` keeps trailing dots, `Cidr::parse` accepts non-contiguous IPv4 masks, `run_check_config` returns exit 0 when no engine is available or timeouts are `0ms`, `ui::Palette` breaks `FORCE_COLOR=1` when piped and `NO_COLOR=""`, and `build.rs` does not check `ET_DYN` or endianness.

## Current state
- `crates/rustychains/src/config.rs` — URI parser (`lines 147–405`), `TomlConfig` (`lines 463–480`), `discover_config_path` (`lines 489–525`), `parse_legacy_proxychains_conf` (`lines 647–793`).
- `crates/rustychains/src/dns.rs` — `FakeIpTable::lookup` (`lines 160–175`), `parse_qname` (`lines 239–285`), `forward_dns_over_proxy_tcp` / `forward_dns_over_socks5_udp` / `parse_upstream_dns` (`lines 398–452`).
- `crates/rustychains/src/bypass.rs` — `Cidr::parse` (`lines 25–50`), `add_domain_glob` (`lines 119–124`).
- `crates/rustychains/src/ui.rs` — `Palette::stdout`/`stderr` (`lines 18–30`), `color_allowed` (`lines 127–138`).
- `crates/rustychains/src/main.rs` — `load_and_merge_config` (`lines 100–150`), `run_check_config` (`lines 152–179`).
- `crates/rustychains/build.rs` — `validate_elf_for_target` (`lines 17–37`).

## Commands you will need
| Purpose | Command | Expected on success |
|---|---|---|
| Format check | `cargo fmt --all -- --check` | exit 0 |
| Lint | `cargo clippy --workspace --all-targets -- -D warnings` | exit 0, 0 warnings |
| Tests | `cargo test --workspace` | all tests pass |

## Scope
**In scope** (the only files you should modify):
- `crates/rustychains/src/config.rs`
- `crates/rustychains/src/dns.rs`
- `crates/rustychains/src/bypass.rs`
- `crates/rustychains/src/ui.rs`
- `crates/rustychains/src/main.rs`
- `crates/rustychains/build.rs`

**Out of scope**:
- `crates/rustychains/src/engine/**`, `crates/rustychains/src/proxy/**`, `crates/rustychains-preload/**`, `Cargo.toml`.

## Git workflow
- Branch: `advisor/002-config-dns-bypass-cli-hardening` in your isolated workspace. Do NOT push or merge to `main`.

## Steps
### Step 1: Harden `config.rs`
1. Add `fn redact_uri_for_error(raw: &str) -> String` that masks userinfo before `@` in the URI authority with `[REDACTED]@`, and use it in all `RustyError::Config` messages inside `ProxyHop::parse_uri`, `parse_userinfo`, `parse_host_port`, `parse_port`, and `percent_decode_strict`.
2. In `ProxyHop::display_addr`, return `"direct://".to_string()` early when `self.protocol == ProxyProtocol::Direct`. In `parse_uri`, reject non-empty `authority` or `query` for `ProxyProtocol::Direct`.
3. Add `#[serde(deny_unknown_fields)]` to `TomlConfig`, and `#[serde(alias = "insecure_tls")]` on `TomlConfig.insecure`.
4. In `parse_legacy_proxychains_conf`:
   - Strip `#` comments only at line start (`trimmed_start.starts_with('#')`) or after whitespace (`find(" #")` / `find("\t#")`), so passwords containing `#` are preserved.
   - In `[ProxyList]`, reject `port == 0`, reject ASCII control chars (`b < 0x20 || b == 0x7f`) in `host`/`username`/`password`, and strip surrounding `[` `]` from IPv6 hosts so `display_addr` does not emit `[[::1]]`.
5. In `discover_config_path`: for CWD candidates (`./rustychains.toml`, `./proxychains.conf`), verify `std::fs::metadata` (`uid() == geteuid()` and `(mode() & 0o022) == 0` via `std::os::unix::fs::MetadataExt`); skip untrusted CWD files with an `eprintln!` warning so an untrusted directory cannot hijack TLS/proxy config.

**Verify**: `cargo test --workspace --lib config::` → pass.

### Step 2: Harden `dns.rs`
1. Define canonical `pub const DNS_DAEMON_SOCKETS: &[&str]` containing all 6 resolver sockets (`/run/systemd/resolve/io.systemd.Resolve`, `/run/systemd/resolve/io.systemd.Resolve.Monitor`, `/var/run/nscd/socket`, `/run/avahi-daemon/socket`, `/dev/socket/dnsproxyd`, `/dev/socket/mdnsd`).
2. In `FakeIpTable::lookup`, normalize `let ip = crate::bypass::unmap_ipv4(ip);` at entry.
3. In `parse_qname`:
   - Reject `(len & 0xC0) != 0` in the non-pointer label branch (only `1..=63` allowed).
   - Require compression pointers `ptr >= 12 && ptr < pos` (no header jumps, no forward pointers).
   - Track cumulative wire name length and reject `> 255` bytes.
   - Require ASCII-valid label bytes (reject non-ASCII `> 0x7F` / control bytes rather than `String::from_utf8_lossy` turning them into `U+FFFD`).
4. In `forward_dns_over_proxy_tcp` and `forward_dns_over_socks5_udp`, pass `q.tx_id` and validate `resp.len() >= 12` and `u16::from_be_bytes([resp[0], resp[1]]) == expected_tx_id`, returning `Err(RustyError::Dns(...))` on mismatch.
5. Make `pub fn parse_upstream_dns(spec: &str) -> Result<TargetAddr>`, rejecting empty hosts, port `0`, invalid port strings after `:`, and invalid domain names via `validate_domain_name`.

**Verify**: `cargo test --workspace --lib dns::` → pass.

### Step 3: Harden `bypass.rs`, `ui.rs`, `main.rs`, and `build.rs`
1. `bypass.rs`:
   - In `BypassRules::add_domain_glob`, `.trim_end_matches('.')` on the normalized pattern.
   - In `Cidr::parse`, validate dotted IPv4 netmasks are contiguous (`mask == 0 || (!mask).wrapping_add(1).is_power_of_two()`).
   - In `BypassRules::matches_ip`, check `self.cidrs.iter().any(|c| c.contains(ip) || c.contains(unmap_ipv4(ip)))` (matching both IPv4-mapped IPv6 CIDRs and IPv4 CIDRs).
2. `ui.rs`:
   - Refactor `color_allowed(is_terminal: bool) -> bool` so `FORCE_COLOR` (`!is_empty() && != "0"`) returns `true` even when `!is_terminal`, and `NO_COLOR` only disables color when `var_os("NO_COLOR").is_some_and(|v| !v.is_empty())`.
3. `main.rs`:
   - In `load_and_merge_config`, validate `crate::dns::parse_upstream_dns(&cfg.upstream_dns)?;` and reject `cfg.connect_timeout.is_zero()` / `cfg.io_timeout.is_zero()`.
   - In `run_check_config`, handle `select_engine(cfg.engine)` failure as an error (`"valid":false`, exit 1) instead of swallowing `.ok()`.
4. `build.rs`:
   - In `validate_elf_for_target`, require `bytes.len() >= if ei_class == 2 { 64 } else { 52 }`, check `ei_data` matches `CARGO_CFG_TARGET_ENDIAN` (`"little"` -> `1`, `"big"` -> `2`), and check `e_type == 3` (`ET_DYN` from bytes `16..18`).

**Verify**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.

## Test plan
Add unit tests in `config.rs`, `dns.rs`, `bypass.rs`, `ui.rs`, and `main.rs`:
- `config.rs`: credential redaction in `parse_uri` errors, `direct://` display & rejection of `direct://host`, `TomlConfig` rejecting unknown field, legacy `#` in password preserved, `[::1]` brackets stripped, port `0` rejected.
- `dns.rs`: `FakeIpTable::lookup` on `v4.to_ipv6_mapped()`, `parse_qname` rejecting `0x40` label, header ptr, forward ptr, >255B, non-ASCII; `parse_upstream_dns` rejecting `""`, `":53"`, `"1.1.1.1:0"`, `"1.1.1.1:99999"`; AAAA synthesis & FIFO eviction.
- `bypass.rs`: trailing dot in `add_domain_glob`, non-contiguous IPv4 mask rejected.
- `ui.rs`: `color_allowed` with `FORCE_COLOR=1` + non-TTY and empty `NO_COLOR=""`.
- `main.rs`: `--check-config --json` redacts credentials in error output and rejects `0ms` timeout.

## Done criteria
- [ ] `cargo fmt --all -- --check` exits 0
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` exits 0
- [ ] `cargo test --workspace` exits 0 with all new tests passing
- [ ] `git diff --stat` contains only the 6 in-scope files

## STOP conditions
- Any excerpt or symbol in `config.rs`, `dns.rs`, `bypass.rs`, `ui.rs`, `main.rs`, or `build.rs` does not match.
- Verification fails twice after a fix attempt.
- Changing any engine file is required (do NOT touch `engine/` — Plan 009 will import `DNS_DAEMON_SOCKETS` from `dns.rs` later).
