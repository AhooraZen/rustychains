<div dir="rtl">

# rustychains

[English](README.md)

جایگزینی به زبان Rust برای `proxychains-ng` که واقعاً روی باینری‌های استاتیک Go و Rust کار می‌کند، ترافیک UDP را پراکسی می‌کند، نشت DNS از طریق `systemd-resolved` و `dnsproxyd` اندروید را مسدود می‌کند و روی Termux بدون روت هم اجرا می‌شود.

[![CI](https://github.com/AhooraZen/rustychains/actions/workflows/ci.yml/badge.svg)](https://github.com/AhooraZen/rustychains/actions/workflows/ci.yml)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

## چرا این ابزار را ساختم

ابزار `proxychains-ng` به `LD_PRELOAD` متکی است. این روش به محض اجرای یک باینری استاتیک Go، یک ابزار Rust که مستقیماً syscall صدا می‌زند، یا هر برنامه‌ای که از طریق `/run/systemd/resolve/io.systemd.Resolve` با `systemd-resolved` ارتباط برقرار می‌کند، از کار می‌افتد. علاوه بر این، UDP را پشتیبانی نمی‌کند، در جاهای ناجور به `--` نیاز دارد و از طریق `getnameinfo` نشت reverse lookup دارد.

`rustychains` سه موتور رهگیری را درون یک باینری strip شده (از جمله یک `cdylib` تعبیه‌شده برای `LD_PRELOAD`) ارائه می‌دهد و قوی‌ترین موتوری را که کرنل شما اجازه می‌دهد انتخاب می‌کند.

## نصب

### نصب سریع (پیشنهادی)

آخرین نسخه را دریافت می‌کند، `SHA256SUMS` را بررسی می‌کند و از طریق `pacman` (آرچ `x86_64`)، `apt` (دبیان/اوبونتو) یا به صورت باینری مستقل نصب می‌شود:

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash
```

اگر می‌خواهید بدون `sudo` در مسیر کاربر نصب شود، `--binary --dir ~/.local/bin` را اضافه کنید:

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash -s -- --binary --dir ~/.local/bin
```

### دبیان / اوبونتو (`.deb`)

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

### آرچ لینوکس / CachyOS / مانجارو (`.pkg.tar.zst`)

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

### سایر توزیع‌های لینوکس (باینری آماده)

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

### Termux در اندروید (`aarch64`)

اسکریپت نصب باینری آماده `aarch64-linux-android` را دانلود کرده و مستقیماً در `$PREFIX/bin/rustychains` قرار می‌دهد (بدون نیاز به کامپایلر یا روت):

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash
```

### بیلد از سورس

```bash
git clone https://github.com/AhooraZen/rustychains.git
cd rustychains
./scripts/build-release.sh --out-dir dist
```

این اسکریپت ابتدا `librustychains_preload.so` را کامپایل کرده و سپس با بررسی معماری ELF آن را در باینری اصلی تعبیه می‌کند. برای کراس‌کامپایل `aarch64` از روی `x86_64`، تارگت را اضافه کنید (`rustup target add aarch64-unknown-linux-gnu`) و `--target aarch64-unknown-linux-gnu` را پاس دهید.

## نحوه استفاده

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

## نحوه عملکرد سه موتور

| موتور | نحوه رهگیری | باینری‌های استاتیک | UDP (`SOCKS5 ASSOCIATE`) | نکات و مصالحه‌ها |
| :--- | :--- | :---: | :---: | :--- |
| `netns` | `CLONE_NEWUSER` + `CLONE_NEWNET` بدون روت، `smoltcp`، `rtnetlink` | بله | بله | نیازمند user namespace غیرممتاز و `/dev/net/tun` |
| `ptrace` | مسیر سریع `seccomp-BPF` + بازنویسی `ptrace` (`connect`, `sendto`, `sendmsg`, `sendmmsg`) | بله | بله | تأخیر اتصال p95 اندکی بیشتر (~1.2 ms در برابر 0.66 ms) |
| `preload` | `.so` تعبیه‌شده `LD_PRELOAD` + پل محلی احراز هویت‌شده با توکن 128 بیتی | خیر | فقط TCP و DNS | بیشترین توان عملیاتی؛ کارکرد روی Termux/اندروید بدون روت |

به صورت پیش‌فرض (`--engine auto`)، `rustychains` سیستم را بررسی کرده و به ترتیب `netns`، سپس `ptrace` و در نهایت `preload` را انتخاب می‌کند. در Termux بدون روت مستقیماً سراغ `preload` می‌رود و در عین حال `libtermux-exec.so` را در `LD_PRELOAD` دست‌نخورده نگه می‌دارد.

## جلوگیری از نشت DNS و جزئیات امنیتی

بیشتر نشت‌های DNS خارج از پورت 53 رخ می‌دهند. `rustychains` این مسیرهای مزاحم را مستقیماً مدیریت می‌کند:

- **Fake-IP (`198.18.0.0/15`)**: آدرس‌های مصنوعی را به برنامه تحویل می‌دهد و نام میزبان واقعی را درون `SOCKS5` (`ATYP=0x03`)، `SOCKS4a` یا `HTTP CONNECT` ارسال می‌کند.
- در `netns`: مسیرهای `/run/systemd/resolve/io.systemd.Resolve`، `/var/run/nscd/socket`، `/run/avahi-daemon/socket`، `/dev/socket/dnsproxyd` و `/dev/socket/mdnsd` با `/dev/null` bind-mount می‌شوند (و `MS_REC | MS_SLAVE` به صورت fail-closed بررسی می‌شود تا mountها به میزبان نشت نکنند).
- در `ptrace`: اتصال‌های `AF_UNIX` به این سوکت‌های resolver مقدار `-ENOENT` برمی‌گردانند تا glibc به پورت 53 UDP برگردد که توسط `ptrace` رهگیری می‌شود.
- فیلتر `seccomp-BPF` برای `AUDIT_ARCH` غیربومی مقدار `ENOSYS` برمی‌گرداند (بستن دور زدن‌های سازگاری 32 بیتی) و برای `io_uring_setup` نیز همین کار را می‌کند تا برنامه‌ها به سوکت‌های عادی برگردند.
- پل محلی TCP/DNS در `preload` نیازمند یک توکن تصادفی 128 بیتی برای هر نشست (`RUSTYCHAINS_BRIDGE_TOKEN`) است که در زمان ثابت (constant time) بررسی می‌شود تا سایر کاربران روی سیستم اشتراکی نتوانند پل شما را بربایند.

## فایل‌های پیکربندی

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

## بنچمارک‌ها

اندازه‌گیری‌شده روی یک ماشین مجازی لینوکس `x86_64` با 2 vCPU هنگام انتقال 25 MiB از طریق یک پراکسی SOCKS5 محلی با بررسی SHA-256 (5 بار اجرا) و 50 درخواست HTTP متوالی:

| حالت | میانه 25 MiB | تأخیر 50 درخواست (میانه / p95) | تست فشار 120 رشته‌ای (100 TCP + 20 UDP) |
| :--- | ---: | ---: | :--- |
| `direct` | 1,087.9 MiB/s | 0.116 ms / 0.172 ms | - |
| `preload` | 528.3 MiB/s | 0.500 ms / 0.661 ms | 100/100 TCP در 0.084s |
| `ptrace` | 471.8 MiB/s | 0.482 ms / 1.205 ms | 120/120 TCP+UDP در 0.107s (13.8 MiB RSS، 0 orphan) |

## تست‌ها

```bash
cargo test --workspace

# مجموعه E2E نیازمند Python 3، curl و user namespace غیرممتاز (برای تست‌های netns) است
RUSTYCHAINS_BIN="dist/rustychains-$(rustc -vV | sed -n 's/^host: //p')" python3 tests/e2e_blackbox.py
```

## مجوز (License)

BSD 3-Clause. فایل [LICENSE](LICENSE) را ببینید.

</div>
