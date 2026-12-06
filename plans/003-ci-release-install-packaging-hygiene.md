# Plan 003: CI, Release Pipeline, Installer, Packaging, Cargo Features & Docs Hygiene

> **Executor instructions**: Follow this plan step by step. Run every
> verification command and confirm the expected result before moving to the
> next step. If anything in the "STOP conditions" section occurs, stop and
> report — do not improvise.

> **Drift check (run first)**: `git diff --stat 3a8fc7d..HEAD -- .github/workflows/release.yml .github/workflows/ci.yml install.sh packaging/deb/build-deb.sh scripts/build-release.sh Cargo.toml crates/rustychains/Cargo.toml README.md CONTRIBUTING.md examples/rustychains.toml`

## Status
- **Priority**: P1
- **Effort**: S
- **Risk**: LOW
- **Depends on**: none
- **Category**: security, dx, migration, docs
- **Planned at**: commit `3a8fc7d`, 2026-12-06
- **Issue**:

## Why this matters
1. `.github/workflows/release.yml` interpolates `${{ inputs.tag }}` and step outputs directly inside `run:` bash strings (shell injection vector), grants `contents: write` to all build jobs instead of `publish-release` alone, uses stale `v0.4.0`/`v0.4.3` fallbacks, skips `makepkg` `check()`, and doesn't assert version parity between the tag, `Cargo.toml`, `PKGBUILD`, and `.SRCINFO`.
2. `.github/workflows/ci.yml` lacks a `permissions:` block, omits `install.sh`/`packaging/**`/`release.yml` from `paths:`, and doesn't run `shellcheck` or cross-target `build-release.sh` checks.
3. `install.sh` fails open when `sha256sum` is absent (installing unverified binaries as root), lacks `VERSION` format validation, uses `awk -v f="$ASSET"`, and `chmod 0755 "$TMP_DIR"` for all methods instead of only `deb`.
4. `crates/rustychains/Cargo.toml` enables unused `tracing/attributes` (pulling in duplicate `syn v2`), `smoltcp/socket-icmp` & `socket-udp`, `clap/env`, `toml/display`, and `nix` default features; `Cargo.toml` omits `rust-version`.
5. `README.md` and `examples/rustychains.toml` advertise non-existent `dns_mode = "system"` and out-of-order config paths; `AGENTS.md`/`CLAUDE.md` and `.editorconfig` are missing.

## Current state
- `.github/workflows/release.yml` — lines 15–16 (`contents: write`), 35–40 / 98–103 / 290–295 (`${{ inputs.tag }}` + `v0.4.0`/`v0.4.3`), 232–252 (`makepkg --nocheck`), 264 / 308–323 (`ls` / globs).
- `.github/workflows/ci.yml` — lines 6–23 (`paths:`), 32–125 (jobs).
- `install.sh` — lines 117–177 (`VERSION`, `chmod 0755 "$TMP_DIR"`, `sha256sum` fail-open).
- `packaging/deb/build-deb.sh` — lines 6 (`0.4.0` fallback), 64 (`TMPDIR:-$HOME/.tmp`), 94 (`Depends:`).
- `scripts/build-release.sh` — line 10 (`0.4.0` fallback).
- `Cargo.toml` — `[workspace.package]` lacks `rust-version`.
- `crates/rustychains/Cargo.toml` — `clap` (`env`), `nix` (default features), `smoltcp` (`socket-udp`, `socket-icmp`), `toml` (`"0.8"`), `tracing` (`"0.1"`).
- `README.md` (`lines 158, 165, 207`), `CONTRIBUTING.md` (`line 17`), `examples/rustychains.toml` (`lines 2, 6`).

## Commands you will need
| Purpose | Command | Expected on success |
|---|---|---|
| Shell syntax | `bash -n install.sh scripts/build-release.sh packaging/deb/build-deb.sh` | exit 0 |
| ShellCheck (if installed) | `command -v shellcheck >/dev/null && shellcheck install.sh scripts/build-release.sh packaging/deb/build-deb.sh \|\| true` | 0 warnings/errors if present |
| Format & Lint | `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings` | exit 0 |
| Tests | `cargo test --workspace` | all tests pass |

## Scope
**In scope**:
- `.github/workflows/release.yml`
- `.github/workflows/ci.yml`
- `install.sh`
- `packaging/deb/build-deb.sh`
- `scripts/build-release.sh`
- `Cargo.toml`
- `crates/rustychains/Cargo.toml`
- `AGENTS.md` (create)
- `CLAUDE.md` (create)
- `.editorconfig` (create)
- `README.md`
- `CONTRIBUTING.md`
- `examples/rustychains.toml`

**Out of scope**:
- All `.rs` source files under `crates/` and `tests/e2e_blackbox.py`.

## Git workflow
- Branch: `advisor/003-ci-release-install-packaging-hygiene` in your isolated workspace. Do NOT push or merge to `main`.

## Steps
### Step 1: Harden `.github/workflows/release.yml` and `.github/workflows/ci.yml`
1. In `release.yml`:
   - Set top-level `permissions: { contents: read }` and move `permissions: { contents: write }` strictly to `publish-release`.
   - Pass `inputs.tag` and `steps.meta.outputs.*` through `env:` variables in every `run:` step (never `${{ ... }}` inside `run:`).
   - Require `inputs.tag` on `workflow_dispatch` (`required: true`, remove `default: 'v0.4.0'`) and remove `${TAG:-v0.4.0}` / `${TAG:-v0.4.3}` fallbacks; validate `TAG` matches `^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$`.
   - Add a version-parity check verifying `VERSION` equals `Cargo.toml` `version`, `packaging/arch/PKGBUILD` `pkgver`, and `packaging/arch/.SRCINFO` `pkgver`.
   - Drop `--nocheck` from `makepkg` in `build-arch-pkg`.
   - Replace `PKG="$(ls ...)"` with `shopt -s nullglob` array checks.
2. In `ci.yml`:
   - Add top-level `permissions: { contents: read }`.
   - Add `'install.sh'`, `'packaging/**'`, and `'.github/workflows/release.yml'` to `paths:`.
   - Add a `lint-scripts` job running `shellcheck install.sh scripts/build-release.sh packaging/deb/build-deb.sh`.

**Verify**: Python/YAML syntax check: `python3 -c "import yaml; yaml.safe_load(open('.github/workflows/ci.yml')); yaml.safe_load(open('.github/workflows/release.yml'))"` (if `PyYAML` installed) or inspect carefully.

### Step 2: Harden `install.sh`, `packaging/deb/build-deb.sh`, and `scripts/build-release.sh`
1. In `install.sh`:
   - Validate `VERSION` against `^v?[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$` and normalize leading `v` if omitted.
   - Restrict `chmod 0755 "$TMP_DIR"` to `[[ "$METHOD" == "deb" ]]`.
   - Use `ASSET="$ASSET" awk '$2 == ENVIRON["ASSET"] || $2 == ("*" ENVIRON["ASSET"]) { print $1; exit }'`, validate `EXPECTED` matches `^[0-9a-fA-F]{64}$`.
   - Try `sha256sum`, then `shasum -a 256`; if neither exists, **fail closed** with `die "sha256sum or shasum is required to verify download integrity"`.
2. In `packaging/deb/build-deb.sh` and `scripts/build-release.sh`:
   - Fail immediately if `VERSION` parsed from `Cargo.toml` is empty (drop `${VERSION:-0.4.0}`).
   - In `build-deb.sh`: default `TMP_BASE="${TMPDIR:-/tmp}"`; if `readelf` is available, verify ELF `Machine:` matches `--arch` (`X86-64` for `amd64`, `AArch64` for `arm64`).

**Verify**: `bash -n install.sh scripts/build-release.sh packaging/deb/build-deb.sh` → exit 0.

### Step 3: Prune unused Cargo features and set MSRV
1. In `Cargo.toml`: add `rust-version = "1.85"` under `[workspace.package]`.
2. In `crates/rustychains/Cargo.toml`:
   - `clap = { version = "4", features = ["derive"] }` (drop `"env"`)
   - `nix = { version = "0.29", default-features = false, features = ["socket", "uio"] }`
   - `smoltcp = { version = "0.14", default-features = false, features = ["std", "medium-ip", "proto-ipv4", "proto-ipv6", "socket-tcp"] }` (drop `"socket-udp"`, `"socket-icmp"`)
   - `toml = { version = "0.8", default-features = false, features = ["parse"] }`
   - `tracing = { version = "0.1", default-features = false, features = ["std"] }`

**Verify**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.

### Step 4: Add `AGENTS.md`, `CLAUDE.md`, `.editorconfig`, and sync docs
1. Create `.editorconfig` (UTF-8, LF, 4-space indent for `.rs`/`.toml`/`.py`, 2-space for `.yml`/`.sh`, trim trailing whitespace).
2. Create `AGENTS.md` (and `CLAUDE.md` pointing to `AGENTS.md`) documenting: workspace crates, mandatory two-stage `./scripts/build-release.sh` for preload embedding, verification gate (`fmt`/`clippy`/`test`), `no unwrap/expect` + `// SAFETY:` rules, `.cargo/config.toml` native aarch64 invariant, and `x86_64`/`aarch64`/`android` portability.
3. In `README.md`, `CONTRIBUTING.md`, and `examples/rustychains.toml`:
   - Remove `| system` from `dns_mode` comment (`# fake-ip | proxy`).
   - Update config search precedence to match `discover_config_path` (`PROXYCHAINS_CONF_FILE`, `./rustychains.toml`, `./proxychains.conf`, `$XDG_CONFIG_HOME/rustychains/config.toml`, `~/.config/rustychains/config.toml`, `~/.proxychains/proxychains.conf`, `$PREFIX/etc/...`, `/etc/...`).
   - Document E2E prerequisites (`gcc` static libc, `curl`, `openssl`, `git`) and target-agnostic `RUSTYCHAINS_BIN=dist/rustychains-$(uname -m)-unknown-linux-gnu`.

**Verify**: `cargo test --workspace` → all pass.

## Done criteria
- [ ] `bash -n install.sh scripts/build-release.sh packaging/deb/build-deb.sh` exits 0
- [ ] `cargo fmt --all -- --check` exits 0
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` exits 0
- [ ] `cargo test --workspace` exits 0
- [ ] No `.rs` files modified (`git diff --stat`)

## STOP conditions
- Removing `smoltcp` `"socket-udp"` or `nix` default features breaks compilation or tests (if `nix` needs `"fs"` or `"ioctl"`, stop and report).
- Any verification fails twice.
