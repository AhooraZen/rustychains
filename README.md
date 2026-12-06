# rustychains

A Rust replacement for `proxychains-ng` that actually works on static Go/Rust binaries, proxies UDP, stops DNS leaks from `systemd-resolved` and Android's `dnsproxyd`, and runs on non-root Termux.

[![CI](https://github.com/AhooraZen/rustychains/actions/workflows/ci.yml/badge.svg)](https://github.com/AhooraZen/rustychains/actions/workflows/ci.yml)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

## Why I built this

`proxychains-ng` relies on `LD_PRELOAD`. That breaks the moment you run a statically linked Go binary, a Rust tool making raw syscalls, or anything that talks to `systemd-resolved` over `/run/systemd/resolve/io.systemd.Resolve`. It also drops UDP, needs `--` in awkward places, and leaks reverse lookups through `getnameinfo`.

`rustychains` solves this by shipping three interception engines inside one stripped binary (including an embedded `cdylib` for `LD_PRELOAD`) and picking the strongest one your kernel allows.

## How the three engines work

| Engine | How it intercepts | Static binaries | UDP (`SOCKS5 ASSOCIATE`) | Tradeoffs |
| :--- | :--- | :---: | :---: | :--- |
| `netns` | Rootless `CLONE_NEWUSER` + `CLONE_NEWNET`, `smoltcp`, `rtnetlink` | Yes | Yes | Needs unprivileged user namespaces and `/dev/net/tun` |
| `ptrace` | `seccomp-BPF` fast path + `ptrace` rewrite (`connect`, `sendto`, `sendmsg`, `sendmmsg`) | Yes | Yes | Slightly higher p95 connect latency (~1.2 ms vs 0.66 ms) |
| `preload` | Embedded `LD_PRELOAD` `.so` + 128-bit token-authenticated local bridge | No | TCP + DNS only | Fastest throughput; works on non-root Termux/Android |

By default (`--engine auto`), `rustychains` probes the machine and picks `netns`, then `ptrace`, then `preload`. On non-root Termux it jumps straight to `preload` while keeping `libtermux-exec.so` intact in `LD_PRELOAD`. Run `rustychains --doctor` (or `--doctor --json`) to see what your box supports.

## Usage

You don't need `--` before target flags. Everything after the command name goes straight to the child process.

```bash
# Uses your config file (rustychains.toml or proxychains.conf)
rustychains curl -sS https://ifconfig.me

# Pass a proxy on the command line
rustychains -p socks5://127.0.0.1:1080 git clone https://github.com/AhooraZen/rustychains.git

# Multi-hop chain with a custom corporate CA (no -k needed)
rustychains \
  -p socks5://user:pass@127.0.0.1:1080 \
  -p https://corp-proxy.example.com:8443 \
  --ca-cert /etc/ssl/certs/corp-ca.pem \
  -m dynamic \
  curl -I https://example.com

# Force an engine and print JSON stats to stderr
rustychains -e ptrace --stats --json -p socks5://127.0.0.1:1080 curl -s https://example.com

# Validate a config file without running a command
rustychains -f rustychains.toml --check-config
```

Private LAN ranges (loopback, RFC 1918, link-local, IPv6 ULA) are bypassed by default so local dev servers still work, while DNS on port 53 is still forced through the proxy. Pass `--no-local-bypass` if you want everything routed through the chain, or add rules with `--bypass 100.64.0.0/10` and `--bypass-domain '*.internal'`.

## DNS leaks and security details

Most DNS leaks happen outside port 53. `rustychains` handles the annoying paths directly:

- Fake-IP (`198.18.0.0/15`) hands synthetic addresses to the app and forwards the real hostname inside `SOCKS5` (`ATYP=0x03`), `SOCKS4a`, or `HTTP CONNECT`.
- In `netns`, `/run/systemd/resolve/io.systemd.Resolve`, `/var/run/nscd/socket`, `/run/avahi-daemon/socket`, `/dev/socket/dnsproxyd`, and `/dev/socket/mdnsd` are bind-mounted over with `/dev/null` (and `MS_REC | MS_SLAVE` is checked fail-closed so mounts cannot leak to the host).
- In `ptrace`, `AF_UNIX` connects to those resolver sockets return `-ENOENT` so glibc falls back to UDP port 53, which `ptrace` catches.
- The `seccomp-BPF` filter returns `ENOSYS` for non-native `AUDIT_ARCH` (closing 32-bit compat bypasses) and for `io_uring_setup` (so apps fall back to normal sockets).
- The `preload` local TCP/DNS bridge requires a per-session 128-bit random token (`RUSTYCHAINS_BRIDGE_TOKEN`) checked in constant time, so other users on a shared machine cannot hijack your bridge.

## Config files

`rustychains` reads either `rustychains.toml` or a classic `proxychains.conf`. It checks `./rustychains.toml`, `./proxychains.conf`, `~/.config/rustychains/config.toml`, `~/.proxychains/proxychains.conf`, `/etc/proxychains.conf`, and `$PREFIX/etc/proxychains.conf` on Termux.

`rustychains.toml`:

```toml
engine = "auto"          # auto | netns | ptrace | preload
mode = "dynamic"         # strict | dynamic | random | round-robin | failover
dns_mode = "fake-ip"     # fake-ip | proxy | system
quiet = false
# ca_cert = "/etc/ssl/certs/corp-ca.pem"

bypass = ["100.64.0.0/10"]
bypass_domains = ["*.lan", "*.local"]

proxies = [
  "socks5://127.0.0.1:1080",
  "http://user:pass@127.0.0.1:8080",
]
```

Legacy `proxychains.conf` works too, including `chain_len = N`, `quiet_mode`, `proxy_dns`, and `localnet`:

```ini
dynamic_chain
proxy_dns
quiet_mode
chain_len = 2

[ProxyList]
socks5 127.0.0.1 1080
http   127.0.0.1 8080 user pass
```

More templates live in [`examples/rustychains.toml`](examples/rustychains.toml) and [`examples/proxychains.conf`](examples/proxychains.conf).

## Benchmarks

Measured on a 2-vCPU Linux `x86_64` VM transferring 25 MiB through a local SOCKS5 proxy with SHA-256 verification (5 runs) and 50 sequential HTTP requests:

| Mode | 25 MiB median | 50-req latency (median / p95) | 120-thread stress (100 TCP + 20 UDP) |
| :--- | ---: | ---: | :--- |
| `direct` | 1,087.9 MiB/s | 0.116 ms / 0.172 ms | - |
| `preload` | 528.3 MiB/s | 0.500 ms / 0.661 ms | 100/100 TCP in 0.084s |
| `ptrace` | 471.8 MiB/s | 0.482 ms / 1.205 ms | 120/120 TCP+UDP in 0.107s (13.8 MiB RSS, 0 orphans) |

## Building and installing

Prebuilt `x86_64` and `aarch64` binaries are attached to [GitHub Releases](https://github.com/AhooraZen/rustychains/releases).

To build a single self-contained binary from source (compiles `librustychains_preload.so` first and embeds it with an ELF architecture check):

```bash
git clone https://github.com/AhooraZen/rustychains.git
cd rustychains
./scripts/build-release.sh --out-dir dist
```

Cross-compiling `aarch64` from `x86_64`:

```bash
rustup target add aarch64-unknown-linux-gnu
./scripts/build-release.sh --target aarch64-unknown-linux-gnu --out-dir dist
```

Arch Linux (`x86_64` or native Arch Linux ARM):

```bash
cd packaging/arch
makepkg -si
```

Termux on Android (`aarch64`):

```bash
pkg install rust clang
git clone https://github.com/AhooraZen/rustychains.git
cd rustychains
./scripts/build-release.sh --target aarch64-linux-android --out-dir "$PREFIX/bin"
```

## Testing

```bash
cargo test --workspace
RUSTYCHAINS_BIN=dist/rustychains-x86_64-unknown-linux-gnu python3 tests/e2e_blackbox.py
```

## License

BSD 3-Clause. See [LICENSE](LICENSE).
