# rustychains

<p align="center">
  <strong>Modern, zero-leak Rust successor to <code>proxychains-ng</code> — built with a Hybrid 3-Engine interception architecture.</strong>
</p>

<p align="center">
  <a href="https://github.com/ahoorazen/rustychains/actions/workflows/ci.yml"><img src="https://github.com/ahoorazen/rustychains/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BSD--3--Clause-blue.svg" alt="License: BSD-3-Clause"></a>
  <img src="https://img.shields.io/badge/rust-2024%20edition-orange.svg" alt="Rust 2024">
  <img src="https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64%20%7C%20Termux-brightgreen.svg" alt="Architectures">
</p>

`rustychains` transparently routes **TCP, UDP, IPv4, IPv6, and DNS** traffic of any Linux or Termux command through single or multi-hop proxy chains (**SOCKS5**, **SOCKS4/4a**, **HTTP/HTTPS CONNECT**, and **Direct**). Unlike classic `LD_PRELOAD`-only tools, `rustychains` works seamlessly with **static Go/Rust binaries**, **raw syscalls**, **multi-threaded apps**, and **non-root Termux** by automatically selecting the strongest available interception engine.

---

## Hybrid 3-Engine Architecture

| Engine | Mechanism | Static Binaries & Go/Rust | UDP (`SOCKS5 ASSOCIATE`) | Zero DNS Leak | Best For |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`netns`** | Rootless `CLONE_NEWUSER` + `CLONE_NEWNET` + `smoltcp` userspace TCP/IP + `rtnetlink` | Yes | Yes | Full (`resolv.conf` + daemon socket masks) | Standard Linux kernels with unprivileged userns + `/dev/net/tun` |
| **`ptrace`** | `seccomp-BPF` fast-path + `ptrace` syscall rewrite (`connect`, `sendto`, `sendmsg`, `sendmmsg`) | Yes | Yes | Full (Fake-IP + `AF_UNIX` resolver blocking) | Containers, hardened kernels, and environments without `CONFIG_TUN` |
| **`preload`** | Embedded `cdylib` (`LD_PRELOAD`) with 128-bit session-authenticated local bridge | Dynamic only | TCP + DNS | Full (Fake-IP + `NI_NUMERICHOST` rDNS guard) | Non-root **Termux/Android**, max throughput, minimal syscall overhead |

`--engine auto` (default) probes the host at startup and picks the best working engine (`netns` → `ptrace` → `preload`, defaulting directly to `preload` on non-root Termux). Run `rustychains --doctor` (or `--doctor --json`) to inspect your environment.

---

## Key Features

- **Zero-Friction CLI Passthrough (No `--` Needed):** Run `rustychains mytool --verbose --flag` directly — flags after the command are passed verbatim without needing `--`.
- **Smart Default LAN Bypass:** Loopback, RFC 1918 private networks, link-local, and IPv6 ULA ranges are bypassed automatically (while DNS port 53 is always proxied). Disable anytime with `--no-local-bypass`, or add custom rules with `--bypass <CIDR>` and `--bypass-domain '*.internal'`.
- **Zero DNS Leak by Design:** Fake-IP synthesis (`198.18.0.0/15`) forwards hostnames directly to upstream proxies (`SOCKS5 ATYP=0x03`, `SOCKS4a`, HTTP `CONNECT`), blocks `systemd-resolved` / `avahi` / Android `dnsproxyd` & `mdnsd` local sockets, and neutralizes `getnameinfo` PTR leaks.
- **Multi-Hop Mixed-Protocol Chaining & Self-Healing:** Mix `socks5://`, `socks4a://`, `http://`, and `https://` hops in `strict`, `dynamic`, `random`, `round-robin`, or `failover` modes with automatic dead-proxy circuit breaking and cooldown recovery.
- **Hardened Security:**
  - `seccomp-BPF` rejects foreign `AUDIT_ARCH` (closes 32-bit compat bypass) and returns `ENOSYS` for `io_uring_setup`.
  - Per-session 128-bit random token (`RUSTYCHAINS_BRIDGE_TOKEN`) authenticates local `preload` TCP/DNS bridges on multi-user hosts.
  - Strict TLS verification for `https://` proxies with optional custom PEM CA bundle (`--ca-cert /path/to/ca.pem`).
- **Drop-In Config Compatibility:** Supports modern `rustychains.toml` and legacy `proxychains.conf` (including `chain_len = N`, `quiet_mode`, `proxy_dns`, `localnet`), plus `--check-config` and `--json` for scripting.

---

## Quick Start

```bash
# Single proxy — no `--` needed before target flags
rustychains curl -sS https://ifconfig.me

# Explicit SOCKS5 or HTTP proxy
rustychains -p socks5://127.0.0.1:1080 git clone https://github.com/ahoorazen/rustychains.git

# Multi-hop mixed-protocol chain (SOCKS5 -> HTTPS CONNECT -> SOCKS4a)
rustychains \
  -p socks5://user:pass@127.0.0.1:1080 \
  -p https://corp-proxy.example.com:8443 \
  --ca-cert /etc/ssl/certs/corp-ca.pem \
  -m dynamic \
  curl -I https://example.com

# Force a specific engine & print live telemetry as JSON
rustychains -e ptrace --stats --json -p socks5://127.0.0.1:1080 curl -s https://example.com

# Environment diagnostics & config validation
rustychains --doctor
rustychains --doctor --json
rustychains -f rustychains.toml --check-config
```

---

## Verified Performance (`v0.4.0`, Linux `x86_64`)

Measured on a 2-vCPU Linux VM transferring `25 MiB` with end-to-end SHA-256 verification (5 runs) and 50 sequential HTTP connections:

| Mode | 25 MiB Median Throughput | Sequential Latency (Median / p95) | 120-Thread Stress (100 TCP + 20 UDP) |
| :--- | ---: | ---: | :--- |
| `direct` (baseline) | `1,087.9 MiB/s` | `0.116 ms` / `0.172 ms` | — |
| `preload` (`-e preload`) | **`528.3 MiB/s`** | **`0.500 ms`** / `0.661 ms` | 100/100 TCP in `0.084s` |
| `ptrace` (`-e ptrace`) | **`471.8 MiB/s`** (89.3% of preload) | **`0.482 ms`** / `1.205 ms` | 120/120 TCP+UDP in `0.107s` (`13.8 MiB` RSS, 0 orphans) |

---

## Configuration

### Modern TOML (`~/.config/rustychains/config.toml` or `./rustychains.toml`)

```toml
engine = "auto"           # auto | netns | ptrace | preload
mode = "dynamic"          # strict | dynamic | random | round-robin | failover
dns_mode = "fake-ip"      # fake-ip | proxy | system
quiet = false
ca_cert = "/etc/ssl/certs/corp-ca.pem"

bypass = ["10.0.0.0/8", "192.168.0.0/16"]
bypass_domains = ["*.lan", "*.local"]

proxies = [
  "socks5://127.0.0.1:1080",
  "http://user:pass@10.0.0.2:8080",
]
```

### Legacy `proxychains.conf`

`rustychains` automatically discovers `./proxychains.conf`, `~/.proxychains/proxychains.conf`, `/etc/proxychains.conf`, and `$PREFIX/etc/proxychains.conf` (Termux):

```ini
dynamic_chain
proxy_dns
quiet_mode
chain_len = 2

[ProxyList]
socks5 127.0.0.1 1080
http   127.0.0.1 8080 user pass
```

See [`examples/rustychains.toml`](examples/rustychains.toml) and [`examples/proxychains.conf`](examples/proxychains.conf) for full templates.

---

## Building & Installation

### From Source (Linux `x86_64` / `aarch64` / Termux)

```bash
git clone https://github.com/ahoorazen/rustychains.git
cd rustychains
./scripts/build-release.sh --out-dir dist
```

The build script compiles `librustychains_preload.so` first and embeds it directly into the `rustychains` binary with ELF architecture verification — producing a **single self-contained executable**.

### Cross-Compiling `aarch64` from `x86_64`

```bash
rustup target add aarch64-unknown-linux-gnu
./scripts/build-release.sh --target aarch64-unknown-linux-gnu --out-dir dist
```

### Arch Linux (`PKGBUILD`)

```bash
cd packaging/arch
makepkg -si
```

### Termux (Android `aarch64`)

```bash
pkg install rust clang
git clone https://github.com/ahoorazen/rustychains.git
cd rustychains
./scripts/build-release.sh --target aarch64-linux-android --out-dir "$PREFIX/bin"
```

`rustychains` preserves Termux's `libtermux-exec.so` in `LD_PRELOAD`, resolves `$PREFIX/tmp` and `$PREFIX/etc/proxychains.conf`, and uses Bionic's `__errno()` ABI automatically.

---

## Testing

```bash
# Rust unit + integration tests (51 tests)
cargo test --workspace

# Full black-box E2E suite (17 scenarios: static bin, raw syscalls, 3-hop chains, DNS leak, UDP, IPv6, stress)
RUSTYCHAINS_BIN=dist/rustychains-x86_64-unknown-linux-gnu python3 tests/e2e_blackbox.py
```

---

## License

Licensed under the **BSD 3-Clause License**. See [LICENSE](LICENSE) for details.
