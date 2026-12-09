# rustychains

A Rust replacement for `proxychains-ng` that actually works on static Go/Rust binaries, proxies UDP, stops DNS leaks from `systemd-resolved` and Android's `dnsproxyd`, and runs on non-root Termux.

[![CI](https://github.com/AhooraZen/rustychains/actions/workflows/ci.yml/badge.svg)](https://github.com/AhooraZen/rustychains/actions/workflows/ci.yml)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

[فارسی (Persian)](README.fa.md) · [بخش فارسی در همین صفحه](#نسخه-فارسی)

## Why I built this

`proxychains-ng` relies on `LD_PRELOAD`. That breaks the moment you run a statically linked Go binary, a Rust tool making raw syscalls, or anything that talks to `systemd-resolved` over `/run/systemd/resolve/io.systemd.Resolve`. It also drops UDP, needs `--` in awkward places, and leaks reverse lookups through `getnameinfo`.

`rustychains` ships three interception engines inside one stripped binary (including an embedded `cdylib` for `LD_PRELOAD`) and picks the strongest one your kernel allows.

## Installation

### Quick install (recommended)

Picks the latest release, verifies `SHA256SUMS`, and installs via `pacman` (Arch `x86_64`), `apt` (Debian/Ubuntu), or standalone binary:

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash
```

Pass `--binary --dir ~/.local/bin` if you want a user-local install without `sudo`:

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash -s -- --binary --dir ~/.local/bin
```


### Debian / Ubuntu (`.deb`)

`x86_64` (`amd64`):

```bash
curl -fsSLO https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/rustychains_0.4.33_amd64.deb
sudo apt install ./rustychains_0.4.33_amd64.deb
```

`aarch64` (`arm64`):

```bash
curl -fsSLO https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/rustychains_0.4.33_arm64.deb
sudo apt install ./rustychains_0.4.33_arm64.deb
```

### Arch Linux / CachyOS / Manjaro (`.pkg.tar.zst`)

`x86_64`:

```bash
curl -fsSLO https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/rustychains-0.4.33-1-x86_64.pkg.tar.zst
sudo pacman -U ./rustychains-0.4.33-1-x86_64.pkg.tar.zst
```

If you prefer building locally with `makepkg` (works on both `x86_64` and native Arch Linux ARM):

```bash
git clone https://github.com/AhooraZen/rustychains.git
cd rustychains/packaging/arch
makepkg -si
```

### Other Linux distros (prebuilt binary)

`x86_64`:

```bash
curl -fsSL https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/rustychains-x86_64-unknown-linux-gnu -o rustychains
sudo install -m 755 rustychains /usr/local/bin/rustychains
```

`aarch64`:

```bash
curl -fsSL https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/rustychains-aarch64-unknown-linux-gnu -o rustychains
sudo install -m 755 rustychains /usr/local/bin/rustychains
```

Verify checksums anytime with [`SHA256SUMS`](https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/SHA256SUMS):

```bash
curl -fsSLO https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

### Termux on Android (`aarch64`)

The installer downloads the prebuilt `aarch64-linux-android` binary and puts it straight into `$PREFIX/bin/rustychains` (no compiler or root needed):

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash
```

### From source

```bash
git clone https://github.com/AhooraZen/rustychains.git
cd rustychains
./scripts/build-release.sh --out-dir dist
```

This compiles `librustychains_preload.so` first and embeds it into the main binary with an ELF architecture check. To cross-compile `aarch64` from `x86_64`, add the target (`rustup target add aarch64-unknown-linux-gnu`) and pass `--target aarch64-unknown-linux-gnu`.

## Usage

You don't need `--` before target flags. Everything after the command name goes straight to the child process.

```bash
# Check which engines your kernel supports
rustychains --doctor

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

## How the three engines work

| Engine | How it intercepts | Static binaries | UDP (`SOCKS5 ASSOCIATE`) | Tradeoffs |
| :--- | :--- | :---: | :---: | :--- |
| `netns` | Rootless `CLONE_NEWUSER` + `CLONE_NEWNET`, `smoltcp`, `rtnetlink` | Yes | Yes | Needs unprivileged user namespaces and `/dev/net/tun` |
| `ptrace` | `seccomp-BPF` fast path + `ptrace` rewrite (`connect`, `sendto`, `sendmsg`, `sendmmsg`) | Yes | Yes | Slightly higher p95 connect latency (~1.2 ms vs 0.66 ms) |
| `preload` | Embedded `LD_PRELOAD` `.so` + 128-bit token-authenticated local bridge | No | TCP + DNS only | Fastest throughput; works on non-root Termux/Android |

By default (`--engine auto`), `rustychains` probes the machine and picks `netns`, then `ptrace`, then `preload`. On non-root Termux it jumps straight to `preload` while keeping `libtermux-exec.so` intact in `LD_PRELOAD`.

## DNS leaks and security details

Most DNS leaks happen outside port 53. `rustychains` handles the annoying paths directly:

- Fake-IP (`198.18.0.0/15`) hands synthetic addresses to the app and forwards the real hostname inside `SOCKS5` (`ATYP=0x03`), `SOCKS4a`, or `HTTP CONNECT`.
- In `netns`, `/run/systemd/resolve/io.systemd.Resolve`, `/var/run/nscd/socket`, `/run/avahi-daemon/socket`, `/dev/socket/dnsproxyd`, and `/dev/socket/mdnsd` are bind-mounted over with `/dev/null` (and `MS_REC | MS_SLAVE` is checked fail-closed so mounts cannot leak to the host).
- In `ptrace`, `AF_UNIX` connects to those resolver sockets return `-ENOENT` so glibc falls back to UDP port 53, which `ptrace` catches.
- The `seccomp-BPF` filter returns `ENOSYS` for non-native `AUDIT_ARCH` (closing 32-bit compat bypasses) and for `io_uring_setup` (so apps fall back to normal sockets).
- The `preload` local TCP/DNS bridge requires a per-session 128-bit random token (`RUSTYCHAINS_BRIDGE_TOKEN`) checked in constant time, so other users on a shared machine cannot hijack your bridge.

## Config files

`rustychains` reads either `rustychains.toml` or a classic `proxychains.conf`. It checks `-f`/`--config`, `PROXYCHAINS_CONF_FILE`, `./rustychains.toml`, `./proxychains.conf`, `$XDG_CONFIG_HOME/rustychains/config.toml`, `~/.config/rustychains/config.toml`, `~/.proxychains/proxychains.conf`, `$PREFIX/etc/rustychains.toml` and `$PREFIX/etc/proxychains.conf` (on Termux), `/etc/rustychains.toml`, and `/etc/proxychains.conf`.

`rustychains.toml`:

```toml
engine = "auto"          # auto | netns | ptrace | preload
mode = "dynamic"         # strict | dynamic | random | round-robin | failover
dns_mode = "fake-ip"     # fake-ip | proxy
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

## Testing

```bash
cargo test --workspace

# E2E suite requires Python 3, curl, and unprivileged user namespaces (for netns tests)
RUSTYCHAINS_BIN="dist/rustychains-$(rustc -vV | sed -n 's/^host: //p')" python3 tests/e2e_blackbox.py
```

## License

BSD 3-Clause. See [LICENSE](LICENSE).

---

<div dir="rtl">

## نسخه فارسی

> نسخه کامل فارسی در [README.fa.md](README.fa.md) نیز در دسترس است.

جایگزینی به زبان Rust برای `proxychains-ng` که واقعاً روی باینری‌های استاتیک Go و Rust کار می‌کند، ترافیک UDP را پراکسی می‌کند، نشت DNS از طریق `systemd-resolved` و `dnsproxyd` اندروید را مسدود می‌کند و روی Termux بدون روت هم اجرا می‌شود.

### چرا این ابزار را ساختم

ابزار `proxychains-ng` به `LD_PRELOAD` متکی است. این روش به محض اجرای یک باینری استاتیک Go، یک ابزار Rust که مستقیماً syscall صدا می‌زند، یا هر برنامه‌ای که از طریق `/run/systemd/resolve/io.systemd.Resolve` با `systemd-resolved` ارتباط برقرار می‌کند، از کار می‌افتد. علاوه بر این، UDP را پشتیبانی نمی‌کند، در جاهای ناجور به `--` نیاز دارد و از طریق `getnameinfo` نشت reverse lookup دارد.

`rustychains` سه موتور رهگیری را درون یک باینری strip شده (از جمله یک `cdylib` تعبیه‌شده برای `LD_PRELOAD`) ارائه می‌دهد و قوی‌ترین موتوری را که کرنل شما اجازه می‌دهد انتخاب می‌کند.

### نصب

#### نصب سریع (پیشنهادی)

آخرین نسخه را دریافت می‌کند، `SHA256SUMS` را بررسی می‌کند و از طریق `pacman` (آرچ `x86_64`)، `apt` (دبیان/اوبونتو) یا به صورت باینری مستقل نصب می‌شود:

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash
```

اگر می‌خواهید بدون `sudo` در مسیر کاربر نصب شود، `--binary --dir ~/.local/bin` را اضافه کنید:

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash -s -- --binary --dir ~/.local/bin
```

#### دبیان / اوبونتو (`.deb`)

معماری `x86_64` (`amd64`):

```bash
curl -fsSLO https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/rustychains_0.4.33_amd64.deb
sudo apt install ./rustychains_0.4.33_amd64.deb
```

معماری `aarch64` (`arm64`):

```bash
curl -fsSLO https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/rustychains_0.4.33_arm64.deb
sudo apt install ./rustychains_0.4.33_arm64.deb
```

#### آرچ لینوکس / CachyOS / مانجارو (`.pkg.tar.zst`)

معماری `x86_64`:

```bash
curl -fsSLO https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/rustychains-0.4.33-1-x86_64.pkg.tar.zst
sudo pacman -U ./rustychains-0.4.33-1-x86_64.pkg.tar.zst
```

اگر ترجیح می‌دهید به صورت محلی با `makepkg` بیلد بگیرید (روی هر دو معماری `x86_64` و Arch Linux ARM بومی کار می‌کند):

```bash
git clone https://github.com/AhooraZen/rustychains.git
cd rustychains/packaging/arch
makepkg -si
```

#### سایر توزیع‌های لینوکس (باینری آماده)

معماری `x86_64`:

```bash
curl -fsSL https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/rustychains-x86_64-unknown-linux-gnu -o rustychains
sudo install -m 755 rustychains /usr/local/bin/rustychains
```

معماری `aarch64`:

```bash
curl -fsSL https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/rustychains-aarch64-unknown-linux-gnu -o rustychains
sudo install -m 755 rustychains /usr/local/bin/rustychains
```

در هر زمان می‌توانید صحت فایل‌ها را با [`SHA256SUMS`](https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/SHA256SUMS) بررسی کنید:

```bash
curl -fsSLO https://github.com/AhooraZen/rustychains/releases/download/v0.4.33/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

#### Termux در اندروید (`aarch64`)

اسکریپت نصب باینری آماده `aarch64-linux-android` را دانلود کرده و مستقیماً در `$PREFIX/bin/rustychains` قرار می‌دهد (بدون نیاز به کامپایلر یا روت):

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash
```

#### بیلد از سورس

```bash
git clone https://github.com/AhooraZen/rustychains.git
cd rustychains
./scripts/build-release.sh --out-dir dist
```

این اسکریپت ابتدا `librustychains_preload.so` را کامپایل کرده و سپس با بررسی معماری ELF آن را در باینری اصلی تعبیه می‌کند. برای کراس‌کامپایل `aarch64` از روی `x86_64`، تارگت را اضافه کنید (`rustup target add aarch64-unknown-linux-gnu`) و `--target aarch64-unknown-linux-gnu` را پاس دهید.

### نحوه استفاده

نیازی به قرار دادن `--` قبل از فلگ‌های برنامه هدف نیست. هر چیزی که بعد از نام دستور بیاید مستقیماً به پردازش فرزند ارسال می‌شود.

```bash
# بررسی موتورهای پشتیبانی‌شده توسط کرنل
rustychains --doctor

# استفاده از فایل پیکربندی (rustychains.toml یا proxychains.conf)
rustychains curl -sS https://ifconfig.me

# معرفی پراکسی از طریق خط فرمان
rustychains -p socks5://127.0.0.1:1080 git clone https://github.com/AhooraZen/rustychains.git

# زنجیره چندمرحله‌ای با گواهی CA سازمانی سفارشی (بدون نیاز به -k)
rustychains \
  -p socks5://user:pass@127.0.0.1:1080 \
  -p https://corp-proxy.example.com:8443 \
  --ca-cert /etc/ssl/certs/corp-ca.pem \
  -m dynamic \
  curl -I https://example.com

# اجبار یک موتور خاص و چاپ آمار JSON در stderr
rustychains -e ptrace --stats --json -p socks5://127.0.0.1:1080 curl -s https://example.com

# اعتبارسنجی فایل پیکربندی بدون اجرای دستور
rustychains -f rustychains.toml --check-config
```

رنج‌های شبکه خصوصی (loopback، RFC 1918، link-local و IPv6 ULA) به صورت پیش‌فرض دور زده می‌شوند (bypass) تا سرورهای توسعه محلی همچنان کار کنند، در حالی که DNS روی پورت 53 همچنان از پراکسی عبور داده می‌شود. اگر می‌خواهید همه ترافیک از زنجیره عبور کند از `--no-local-bypass` استفاده کنید، یا با `--bypass 100.64.0.0/10` و `--bypass-domain '*.internal'` قوانین دلخواه اضافه کنید.

### نحوه عملکرد سه موتور

| موتور | نحوه رهگیری | باینری‌های استاتیک | UDP (`SOCKS5 ASSOCIATE`) | نکات و مصالحه‌ها |
| :--- | :--- | :---: | :---: | :--- |
| `netns` | `CLONE_NEWUSER` + `CLONE_NEWNET` بدون روت، `smoltcp`، `rtnetlink` | بله | بله | نیازمند user namespace غیرممتاز و `/dev/net/tun` |
| `ptrace` | مسیر سریع `seccomp-BPF` + بازنویسی `ptrace` (`connect`, `sendto`, `sendmsg`, `sendmmsg`) | بله | بله | تأخیر اتصال p95 اندکی بیشتر (~1.2 ms در برابر 0.66 ms) |
| `preload` | `.so` تعبیه‌شده `LD_PRELOAD` + پل محلی احراز هویت‌شده با توکن 128 بیتی | خیر | فقط TCP و DNS | بیشترین توان عملیاتی؛ کارکرد روی Termux/اندروید بدون روت |

به صورت پیش‌فرض (`--engine auto`)، `rustychains` سیستم را بررسی کرده و به ترتیب `netns`، سپس `ptrace` و در نهایت `preload` را انتخاب می‌کند. در Termux بدون روت مستقیماً سراغ `preload` می‌رود و در عین حال `libtermux-exec.so` را در `LD_PRELOAD` دست‌نخورده نگه می‌دارد.

### جلوگیری از نشت DNS و جزئیات امنیتی

بیشتر نشت‌های DNS خارج از پورت 53 رخ می‌دهند. `rustychains` این مسیرهای مزاحم را مستقیماً مدیریت می‌کند:

- **Fake-IP (`198.18.0.0/15`)**: آدرس‌های مصنوعی را به برنامه تحویل می‌دهد و نام میزبان واقعی را درون `SOCKS5` (`ATYP=0x03`)، `SOCKS4a` یا `HTTP CONNECT` ارسال می‌کند.
- در `netns`: مسیرهای `/run/systemd/resolve/io.systemd.Resolve`، `/var/run/nscd/socket`، `/run/avahi-daemon/socket`، `/dev/socket/dnsproxyd` و `/dev/socket/mdnsd` با `/dev/null` bind-mount می‌شوند (و `MS_REC | MS_SLAVE` به صورت fail-closed بررسی می‌شود تا mountها به میزبان نشت نکنند).
- در `ptrace`: اتصال‌های `AF_UNIX` به این سوکت‌های resolver مقدار `-ENOENT` برمی‌گردانند تا glibc به پورت 53 UDP برگردد که توسط `ptrace` رهگیری می‌شود.
- فیلتر `seccomp-BPF` برای `AUDIT_ARCH` غیربومی مقدار `ENOSYS` برمی‌گرداند (بستن دور زدن‌های سازگاری 32 بیتی) و برای `io_uring_setup` نیز همین کار را می‌کند تا برنامه‌ها به سوکت‌های عادی برگردند.
- پل محلی TCP/DNS در `preload` نیازمند یک توکن تصادفی 128 بیتی برای هر نشست (`RUSTYCHAINS_BRIDGE_TOKEN`) است که در زمان ثابت (constant time) بررسی می‌شود تا سایر کاربران روی سیستم اشتراکی نتوانند پل شما را بربایند.

### فایل‌های پیکربندی

`rustychains` یکی از دو فایل `rustychains.toml` یا `proxychains.conf` کلاسیک را می‌خواند. به ترتیب `-f`/`--config`، `PROXYCHAINS_CONF_FILE`، `./rustychains.toml`، `./proxychains.conf`، `$XDG_CONFIG_HOME/rustychains/config.toml`، `~/.config/rustychains/config.toml`، `~/.proxychains/proxychains.conf`، `$PREFIX/etc/rustychains.toml` و `$PREFIX/etc/proxychains.conf` (در Termux)، `/etc/rustychains.toml` و `/etc/proxychains.conf` را بررسی می‌کند.

فایل `rustychains.toml`:

```toml
engine = "auto"          # auto | netns | ptrace | preload
mode = "dynamic"         # strict | dynamic | random | round-robin | failover
dns_mode = "fake-ip"     # fake-ip | proxy
quiet = false
# ca_cert = "/etc/ssl/certs/corp-ca.pem"

bypass = ["100.64.0.0/10"]
bypass_domains = ["*.lan", "*.local"]

proxies = [
  "socks5://127.0.0.1:1080",
  "http://user:pass@127.0.0.1:8080",
]
```

فرمت قدیمی `proxychains.conf` نیز کار می‌کند، از جمله `chain_len = N`، `quiet_mode`، `proxy_dns` و `localnet`:

```ini
dynamic_chain
proxy_dns
quiet_mode
chain_len = 2

[ProxyList]
socks5 127.0.0.1 1080
http   127.0.0.1 8080 user pass
```

الگوهای بیشتر در [`examples/rustychains.toml`](examples/rustychains.toml) و [`examples/proxychains.conf`](examples/proxychains.conf) قرار دارند.

### بنچمارک‌ها

اندازه‌گیری‌شده روی یک ماشین مجازی لینوکس `x86_64` با 2 vCPU هنگام انتقال 25 MiB از طریق یک پراکسی SOCKS5 محلی با بررسی SHA-256 (5 بار اجرا) و 50 درخواست HTTP متوالی:

| حالت | میانه 25 MiB | تأخیر 50 درخواست (میانه / p95) | تست فشار 120 رشته‌ای (100 TCP + 20 UDP) |
| :--- | ---: | ---: | :--- |
| `direct` | 1,087.9 MiB/s | 0.116 ms / 0.172 ms | - |
| `preload` | 528.3 MiB/s | 0.500 ms / 0.661 ms | 100/100 TCP در 0.084s |
| `ptrace` | 471.8 MiB/s | 0.482 ms / 1.205 ms | 120/120 TCP+UDP در 0.107s (13.8 MiB RSS، 0 orphan) |

### تست‌ها

```bash
cargo test --workspace

# مجموعه E2E نیازمند Python 3، curl و user namespace غیرممتاز (برای تست‌های netns) است
RUSTYCHAINS_BIN="dist/rustychains-$(rustc -vV | sed -n 's/^host: //p')" python3 tests/e2e_blackbox.py
```

### مجوز (License)

BSD 3-Clause. فایل [LICENSE](LICENSE) را ببینید.

</div>
