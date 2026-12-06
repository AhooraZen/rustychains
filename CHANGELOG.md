# Changelog

All notable changes to `rustychains` are documented here.

## [0.4.33] - 2026-12-06

### Fixed
- **ELF-aware `--engine auto` Go detection**: Match Go's 4-byte `PT_NOTE` owner `"Go\0\0"` (`namesz=4`, emitted by `cmd/link`) in addition to `"Go\0"` so pure-Go PIE binaries on Termux/Android automatically select `ptrace`.

## [0.4.32] - 2026-12-06

### Fixed
- **`netns` as root (`uid == 0`)**: Skip `CLONE_NEWUSER` when already running as root so non-root device owners (e.g. Android's `system:vpn` on `/dev/tun`) stay mapped and accessible inside the isolated network namespace.
- **`ptrace` UDP socket detection on kernels `< 5.6` (Android 4.4)**: Trace `SYS_socket` in seccomp-BPF and track `AF_INET`/`AF_INET6` `SOCK_DGRAM` file descriptors in `SocketTypeCache` so unbound connected UDP sockets (such as Go's pure-Go DNS resolver) route to the UDP bridge even when `pidfd_getfd` returns `ENOSYS`.

### Added
- **ELF-aware `--engine auto`**: Automatically inspects target ELF headers (`PT_INTERP` and Go `PT_NOTE` build ID) and upgrades from `preload` to `ptrace` for static or Go binaries on non-rooted Termux/Android.

## [0.4.31] - 2026-12-06

### Security, Reliability & New Features
- **Security hardening**: Redacted proxy credentials in URI parse errors and `--check-config --json`; blocked `x32` ABI syscalls in `x86_64` seccomp-BPF; failed closed on `ptrace` redirect/write errors; unified and enforced Unix DNS daemon socket blocking across `netns`, `ptrace` (`connect`/`sendto`/`sendmsg`/`sendmmsg`), and `preload` loopback TCP:53; added `ptrace` loopback peer-UID verification, `SOCKS4` NUL-byte rejection, `SOCKS5` UDP peer validation, CWD config ownership/permission checks, `install.sh` fail-closed SHA-256 verification, and least-privilege release CI.
- **Engine & proxy reliability**: Fixed multi-hop circuit breakers, `dial_dynamic` exit-hop recovery, and `round-robin`/`random` retry dedup; cached custom `--ca-cert` `rustls::ClientConfig`; moved `ptrace` `sockaddr` rewrites to per-thread stack scratch space and preserved `PTRACE_SYSCALL` across intervening signals; fixed `netns` TUN EOF spin, backpressure, TCP teardown, IPv4 fragment rejection, and nested-container `resolv.conf` mounts; hardened `rustychains-preload` FFI (`MSG_NOSIGNAL`, `AI_CANONNAME`, `EAI_SERVICE`, poisoned-mutex recovery, `// SAFETY:`).
- **New features**: Added `--check-config --probe [--json]` live hop reachability checks, `--block-udp` fail-closed guard in `preload`, `dns_mode = "proxy"` + `bypass_domains` support in `preload` IPC, and CLI/TOML config parity (`no_local_bypass`, `fake_ip_subnet`, `--dead-threshold`, `--dead-cooldown`).
- **Build & tests**: Pruned unused Cargo features (dropping duplicate `syn v2`), set workspace `rust-version = "1.85"`, and expanded test coverage to 95 Rust tests + 19 offline-safe E2E scenarios.

## [0.4.3] - 2026-12-06

### Performance, CLI & Release Automation
- Replaced `url = "2"` with a zero-dependency RFC 3986 proxy URI parser (`-27` transitive crates from `Cargo.lock`).
- Removed `codegen-units = 1` from `[profile.release]` for parallel LLVM codegen alongside `lto = "thin"`, and removed unused `workspace.package` manifest warnings.
- Running bare `rustychains` with zero arguments now prints the styled `--help` menu and exits `0`.
- Parallelized `x86_64` and `aarch64` release jobs, cached Cargo in the Arch `makepkg` release job, and switched GitHub Releases to atomic draft-then-publish so `install.sh` never hits a 404 mid-build.

## [0.4.2] - 2026-12-06

### UI, Packaging & Usability
- Added Arch `pacman` / `makepkg`-inspired ANSI styling (`::`, `==>`, `->`, colored `[OK]` / `[UNAVAILABLE]` badges, `★ auto` indicator, styled `--help`) across `--doctor`, `--check-config`, `--stats`, and error output, with automatic TTY and `NO_COLOR` detection.
- Moved packaged example config from `/etc/rustychains.toml` to `/usr/share/doc/rustychains/examples/rustychains.toml` in both `.deb` and Arch `.pkg.tar.zst` packages so existing `/etc/proxychains.conf` configs are never shadowed.
- Lowered default log level (without `-v`) from `warn` to `error` so interactive TUI apps are never disrupted by `WARN` lines.

## [0.4.1] - 2026-12-06

### Packaging & Compatibility
- Added `install.sh` with `makepkg`-style output, `SHA256SUMS` verification, `/dev/tty` open probing for headless/container shells, and `0755`/`0644` temp permissions for Debian/Ubuntu `_apt`.
- Switched Linux release builds to `ubuntu-22.04` (glibc 2.35+) so `amd64` and `arm64` binaries and `.deb` packages run cleanly on Debian 12 and Ubuntu 22.04+.
- Added prebuilt `rustychains-aarch64-linux-android` Termux release binary installed directly to `$PREFIX/bin/rustychains`.
- Added reproducible Debian `.deb` packaging (`packaging/deb/build-deb.sh`), Arch `.pkg.tar.zst` release CI (`makepkg`), and AUR-ready `packaging/arch/PKGBUILD` + `.SRCINFO`.

## [0.4.0] - 2026-12-06

### Security & Leak Prevention
- **Hardened `seccomp-BPF` (`ptrace`):** Non-native `AUDIT_ARCH` now returns `SECCOMP_RET_ERRNO | ENOSYS` (closing 32-bit compat bypass); `SYS_io_uring_setup` returns `ENOSYS` for clean fallback; added `SYS_sendmmsg` interception.
- **Zero DNS Leak on Arch/CachyOS & Android:** `ptrace` blocks `AF_UNIX` connections to `systemd-resolved`, `avahi-daemon`, `dnsproxyd`, and `mdnsd` with `-ENOENT`; `netns` checks `MS_REC | MS_SLAVE` return value (fail-closed) and bind-mounts `/dev/null` over all Linux & Android DNS daemon sockets.
- **Authenticated Local Preload Bridges:** Per-session 128-bit random token (`RUSTYCHAINS_BRIDGE_TOKEN`) verified in constant time on all IPv4/IPv6 TCP and Fake-IP DNS IPC connections.
- **Custom PEM CA Bundle (`--ca-cert`):** Load corporate/self-signed CA certificates into `rustls::RootCertStore` alongside `webpki-roots` without disabling verification (`-k`).
- **Thread-Safe Service Resolution:** Replaced unsynchronized `libc::getservbyname()` in `rustychains-preload` with a lock-free static IANA lookup table.

### Reliability & Performance
- **`netns` Stack Hardening:** Immediate `iface.poll()` on SYN admission (prevents concurrent SYN slot swaps), `WouldBlock` retention with `async_tun.writable()` wakeup (zero silent drops), and 256 KiB per-flow `FlowBackpressure` cap.
- **`ptrace` Optimization & Lifecycle:** Pre-filter `AF_UNIX`/loopback/bypass CIDRs before socket probing, cache `tid -> tgid`, handle `pidfd_getfd` `ENOSYS`/`EPERM` cleanly on older kernels/Android, and evict idle `BridgeRegistry` listeners via 120s TTL + 256-entry cap.
- **Proxy Chain Fixes:** Fixed `dial_dynamic` on `Direct`-only chains, fixed `tunnel_hop` health penalty attribution (`cur_idx`), and enabled multi-candidate `Failover`/`Dynamic`/`Random`/`RoundRobin` UDP ASSOCIATE with health tracking.
- **`preload` IPv6 Safety:** Removed broken fallback from IPv6 bridge port to IPv4 bridge port (returns `ENETUNREACH`).

### CLI, Portability & Packaging
- Added `--json` output for `--doctor`, `--stats`, and `--check-config`, plus standalone `--check-config` validation.
- Respected `quiet = true` / `quiet_mode` from config files and `chain_len = N` (`=` syntax) in legacy `proxychains.conf`.
- Removed hardcoded cross-linker from `.cargo/config.toml` so native Arch Linux ARM (`aarch64`) `makepkg` builds work out of the box.
- Added multi-arch GitHub Actions CI (`.github/workflows/ci.yml`), updated `packaging/arch/PKGBUILD` to BSD-3-Clause, and expanded test coverage to 51 Rust tests + 17 E2E scenarios.
