# rustychains v0.4.2

Fixes a packaging bug that hijacked existing `/etc/proxychains.conf` setups, silences default `WARN` log spam over TUI apps, and gives the CLI Arch `pacman` / `makepkg`-style colored output.

## What changed

- Stopped Debian `.deb` and Arch `.pkg.tar.zst` packages from installing an active example file to `/etc/rustychains.toml`. Previously that example pointed at `127.0.0.1:1080` and shadowed `/etc/proxychains.conf` out of the box. The example now lives at `/usr/share/doc/rustychains/examples/rustychains.toml`.
- Lowered the default tracing level (when `-v` is not passed) from `warn` to `error` so full-screen TUI tools do not get their terminal trashed by `WARN dynamic_chain` lines. Pass `-v`, `-vv`, or `-vvv` whenever you want verbose logs.
- Added Arch `pacman` / `makepkg`-inspired ANSI styling (`::`, `==>`, `->`, colored `[OK]` / `[UNAVAILABLE]` badges, `★ auto` marker, and styled `--help`) across `--doctor`, `--check-config`, `--stats`, and error output. Automatically turns off on pipes, `--json`, `NO_COLOR`, or `TERM=dumb`.

## Upgrading

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash
```

If you previously installed the v0.4.0 or v0.4.1 package and want `rustychains` to pick up your existing `/etc/proxychains.conf`, remove the old example file once:

```bash
sudo rm -f /etc/rustychains.toml
rustychains --check-config
```
