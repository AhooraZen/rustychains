# rustychains v0.4.31

## Highlights

- **Security hardening**: Redacted proxy credentials in URI parse errors and `--check-config --json`; rejected `x32` ABI syscalls in `x86_64` seccomp-BPF; failed closed on `ptrace` redirect errors; unified Unix DNS daemon socket blocking across `netns`, `ptrace`, and `preload` TCP:53; added `ptrace` loopback peer-UID verification, `SOCKS4` NUL rejection, `SOCKS5` UDP peer validation, CWD config permission checks, fail-closed `install.sh` checksum verification, and hardened release CI.
- **Reliability & performance**: Fixed multi-hop circuit breakers, `dial_dynamic` exit-hop recovery, and `round-robin`/`random` retry deduplication; cached custom `--ca-cert` TLS configs; moved `ptrace` `sockaddr` rewrites to per-thread stack scratch memory; fixed `netns` TUN EOF spin, backpressure, IPv4 fragment handling, and nested-container `resolv.conf` mounts; hardened `rustychains-preload` FFI (`MSG_NOSIGNAL`, `AI_CANONNAME`, `EAI_SERVICE`, `// SAFETY:`).
- **New features**:
  - `rustychains --check-config --probe [--json]` for live proxy-hop reachability & latency checks
  - `--block-udp` (`block_udp = true`) fail-closed UDP guard for `preload` / Termux
  - `dns_mode = "proxy"` and `bypass_domains` support in `preload` IPC
  - CLI/TOML parity (`no_local_bypass`, `fake_ip_subnet`, `--dead-threshold`, `--dead-cooldown`)
- **Tests & build**: Pruned unused Cargo features, declared MSRV `1.85`, and expanded coverage to 95 Rust tests + 19 E2E scenarios.
