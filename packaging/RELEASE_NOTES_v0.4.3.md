# rustychains v0.4.3

Faster builds, 27 fewer transitive dependencies, atomic release publishing, and a cleaner zero-argument CLI experience.

## What changed

- Replaced `url = "2"` with a zero-dependency RFC 3986 proxy URI parser in `config.rs`, dropping 27 transitive crates (`icu_*`, `idna`, `zerovec`, and friends) from `Cargo.lock` (164 down to 137). Handles IPv4, bracketed IPv6 (`[::1]:1080`), percent-decoded credentials, scheme default ports, and rejects control characters or malformed `%` escapes.
- Removed `codegen-units = 1` from `[profile.release]` while keeping `lto = "thin"`, letting LLVM compile crates in parallel across all cores. Also cleaned up the unused `workspace.package` manifest warnings.
- Running bare `rustychains` with no arguments now prints the colored `--help` menu and exits `0` instead of printing an error. Passing flags like `-p` without a target command still errors as expected.
- Parallelized `x86_64` and `aarch64` release jobs, added Cargo caching and `--nocheck` to the Arch `makepkg` release job, and switched GitHub Release publishing to an atomic draft-then-publish flow so `install.sh` never hits a 404 while a new release is still compiling.

## Upgrading

```bash
curl -fsSL https://raw.githubusercontent.com/AhooraZen/rustychains/main/install.sh | bash
```
