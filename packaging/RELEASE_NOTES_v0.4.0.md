# rustychains v0.4.0

First public release of `rustychains`, a Rust replacement for `proxychains-ng` built for Linux and non-root Termux. It ships three interception engines (`netns`, `ptrace` with `seccomp-BPF`, and an embedded `LD_PRELOAD` `.so`) in one stripped binary and picks the strongest one your kernel allows.

## Security and DNS leak fixes

- The `seccomp-BPF` filter returns `ENOSYS` for non-native `AUDIT_ARCH` syscalls to block 32-bit compat bypasses. It also returns `ENOSYS` for `io_uring_setup` so programs fall back to regular sockets, and intercepts `sendmmsg`.
- On Arch, CachyOS, and Android, `ptrace` returns `-ENOENT` for `AF_UNIX` connects to `systemd-resolved`, `avahi-daemon`, `dnsproxyd`, and `mdnsd`. In `netns`, those sockets are bind-mounted over with `/dev/null`, and the `MS_REC | MS_SLAVE` return value is checked fail-closed so mounts cannot leak back to the host.
- The `preload` engine authenticates its local TCP and Fake-IP DNS bridges with a per-session 128-bit random token (`RUSTYCHAINS_BRIDGE_TOKEN`) checked in constant time.
- Added `--ca-cert <path>` to load custom PEM CA bundles into `rustls::RootCertStore` alongside `webpki-roots` without disabling certificate verification.
- Replaced unsynchronized `libc::getservbyname()` calls inside `rustychains-preload` with a lock-free static IANA lookup table.

## Reliability and CLI updates

- Hardened the `netns` `smoltcp` stack with immediate `iface.poll()` on SYN admission, `WouldBlock` retention with `async_tun.writable()` wakeups, and a 256 KiB per-flow backpressure cap.
- Optimized `ptrace` to skip socket probing on `AF_UNIX`, loopback, and bypassed CIDRs, cache `tid -> tgid`, handle `pidfd_getfd` `ENOSYS`/`EPERM` cleanly on older kernels and Android, and evict idle bridge listeners (120s TTL, 256-entry cap).
- Fixed `dial_dynamic` on `Direct`-only chains, fixed `tunnel_hop` health penalty indexing, and added multi-candidate `SOCKS5 UDP ASSOCIATE` for `failover`, `dynamic`, `random`, and `round-robin` modes.
- Removed the broken IPv6-to-IPv4 bridge port fallback in `preload` so unreachable IPv6 targets return `ENETUNREACH`.
- Added `--json` output for `--doctor`, `--stats`, and `--check-config`, plus standalone `--check-config` validation. Config files now honor `quiet = true`, `quiet_mode`, and `chain_len = N`.
- Removed the hardcoded cross-linker from `.cargo/config.toml` so native `aarch64` builds work with plain `cargo` and `makepkg`.

## Release assets

- `rustychains-x86_64-unknown-linux-gnu` (stripped binary, x86_64)
- `rustychains-aarch64-unknown-linux-gnu` (stripped binary, aarch64)
- `rustychains_0.4.0_amd64.deb` (Debian/Ubuntu package, amd64)
- `rustychains_0.4.0_arm64.deb` (Debian/Ubuntu package, arm64)
- `rustychains-0.4.0-1-x86_64.pkg.tar.zst` (Arch Linux package, x86_64)
- `rustychains-0.4.0-1-aarch64.pkg.tar.zst` (Arch Linux package, aarch64)
- `SHA256SUMS` (SHA-256 checksums for all release files)

## Install and verify

Verify downloaded files against `SHA256SUMS` first:

```bash
sha256sum --ignore-missing -c SHA256SUMS
```

Debian and Ubuntu:

```bash
sudo apt install ./rustychains_0.4.0_amd64.deb
```

Arch Linux and derivatives (or build from `packaging/arch/PKGBUILD` / AUR):

```bash
sudo pacman -U ./rustychains-0.4.0-1-x86_64.pkg.tar.zst
```

Standalone binary:

```bash
install -Dm755 rustychains-x86_64-unknown-linux-gnu /usr/local/bin/rustychains
```

Check which engines your kernel supports after installing:

```bash
rustychains --doctor
```
