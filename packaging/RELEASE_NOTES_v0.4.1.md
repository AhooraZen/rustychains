# rustychains v0.4.1

This is a packaging, compatibility, and installer release on top of v0.4.0. No changes to the core proxy or interception engines, just fixing the rough edges that show up when you actually install and run binaries across real distros.

## What changed

- Added a one-line `install.sh` script styled after Arch's `makepkg` output. It checks the latest GitHub release, verifies `SHA256SUMS`, and installs via `pacman -U` on Arch `x86_64`, `apt-get` on Debian/Ubuntu (`amd64` and `arm64`), or directly into `$PREFIX/bin/rustychains` on Termux.
- Fixed two real-world installer bugs found during headless and QEMU testing: `TMP_DIR` is now `0755` (and downloaded packages `0644`) so Ubuntu/Debian's `_apt` user does not hit permission denied, and `/dev/tty` is probed by actually opening it instead of `-r /dev/tty` so piped installs work in containers and CI without `ENXIO`.
- Moved Linux release builds to `ubuntu-22.04` (glibc 2.35). The v0.4.0 builds on Ubuntu 24.04 pulled in `GLIBC_2.39`, which broke `arm64` `.deb` execution on Debian 12. Both `x86_64` and `aarch64` builds now run cleanly on Debian 12, Ubuntu 22.04+, Arch, and newer distros.
- Added a prebuilt `rustychains-aarch64-linux-android` release binary (with the Bionic `preload` library embedded) so Termux users no longer have to compile from source.
- Added Debian `.deb` packages (`amd64`, `arm64`) with `/etc/rustychains.toml` marked in `conffiles`, plus an Arch Linux `.pkg.tar.zst` built cleanly with `makepkg` and an AUR-ready `PKGBUILD` / `.SRCINFO` under `packaging/arch/`.

## Quick install

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash
```

To verify manually against `SHA256SUMS`:

```bash
curl -fsSLO https://github.com/AhooraZen/rustychains/releases/download/v0.4.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
rustychains --doctor
```
