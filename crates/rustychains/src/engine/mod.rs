pub mod netns;
pub mod preload;
pub mod ptrace;

use crate::config::{EngineKind, is_termux};
use crate::dns::FakeIpTable;
use crate::error::{Result, RustyError};
use crate::proxy::chain::ProxyChain;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::info;

/// Concrete engine chosen after probing kernel capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedEngine {
    Netns,
    Ptrace,
    Preload,
}

impl SelectedEngine {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Netns => "netns",
            Self::Ptrace => "ptrace",
            Self::Preload => "preload",
        }
    }
}

/// Pure deterministic resolver for `--engine auto`, shared between runtime selection
/// and `rustychains --doctor` so both always agree.
#[must_use]
pub fn resolve_auto_engine(
    netns_ok: bool,
    ptrace_ok: bool,
    preload_ok: bool,
    is_android_or_termux: bool,
    is_non_root: bool,
) -> Option<(SelectedEngine, &'static str)> {
    if netns_ok {
        Some((
            SelectedEngine::Netns,
            "netns (zero-leak kernel namespace + smoltcp)",
        ))
    } else if is_android_or_termux && is_non_root && preload_ok {
        // On non-rooted Termux/Android, Bionic resolves DNS via `/dev/socket/dnsproxyd`
        // (Unix socket), so `preload` intercepts Bionic `getaddrinfo`+`connect` cleanly
        // without DNS leaks. Users running static Go/Rust binaries can pass `-e ptrace`.
        Some((
            SelectedEngine::Preload,
            "preload (LD_PRELOAD — optimal on non-rooted Termux/Bionic; use -e ptrace for static Go/Rust binaries)",
        ))
    } else if ptrace_ok {
        Some((
            SelectedEngine::Ptrace,
            "ptrace (seccomp-BPF syscall interception)",
        ))
    } else if preload_ok {
        Some((SelectedEngine::Preload, "preload (LD_PRELOAD fallback)"))
    } else {
        None
    }
}

/// Forwards `SIGINT`, `SIGTERM`, and `SIGWINCH` to a child process until cancelled.
pub(crate) async fn forward_child_signals(child_pid: Option<libc::pid_t>) -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigwinch = signal(SignalKind::window_change())?;

    loop {
        tokio::select! {
            _ = sigint.recv() => {
                if let Some(pid) = child_pid {
                    // SAFETY: forwarding SIGINT to our child process.
                    unsafe { libc::kill(pid, libc::SIGINT) };
                }
            }
            _ = sigterm.recv() => {
                if let Some(pid) = child_pid {
                    // SAFETY: forwarding SIGTERM to our child process.
                    unsafe { libc::kill(pid, libc::SIGTERM) };
                }
            }
            _ = sigwinch.recv() => {
                if let Some(pid) = child_pid {
                    // SAFETY: forwarding SIGWINCH to our child process.
                    unsafe { libc::kill(pid, libc::SIGWINCH) };
                }
            }
        }
    }
}

/// Resolves `--engine auto|netns|ptrace|preload` into a concrete engine.
pub fn select_engine(requested: EngineKind) -> Result<SelectedEngine> {
    select_engine_for_command(requested, None)
}

/// Resolves `--engine auto|netns|ptrace|preload` into a concrete engine, inspecting
/// `program` (when provided) so `--engine auto` upgrades from `preload` to `ptrace`
/// for static or Go ELF binaries that bypass `LD_PRELOAD`.
pub fn select_engine_for_command(
    requested: EngineKind,
    program: Option<&str>,
) -> Result<SelectedEngine> {
    match requested {
        EngineKind::Netns => Ok(SelectedEngine::Netns),
        EngineKind::Ptrace => Ok(SelectedEngine::Ptrace),
        EngineKind::Preload => Ok(SelectedEngine::Preload),
        EngineKind::Auto => {
            let (netns_ok, _) = netns::namespace::probe_netns_available();
            if netns_ok {
                return Ok(SelectedEngine::Netns);
            }
            let is_termux_or_android = cfg!(target_os = "android") || is_termux();
            // SAFETY: geteuid() is always safe.
            let is_non_root = unsafe { libc::geteuid() } != 0;
            let (preload_ok, _) = preload::probe_preload_available();
            if is_termux_or_android && is_non_root && preload_ok {
                if let Some(prog) = program
                    && binary_bypasses_preload(prog)
                {
                    let (ptrace_ok, _) = ptrace::seccomp::probe_ptrace_available();
                    if ptrace_ok {
                        info!(
                            "auto engine: target '{prog}' is a static or Go binary; selecting ptrace over preload"
                        );
                        return Ok(SelectedEngine::Ptrace);
                    }
                }
                return Ok(SelectedEngine::Preload);
            }
            let (ptrace_ok, _) = ptrace::seccomp::probe_ptrace_available();
            resolve_auto_engine(
                netns_ok,
                ptrace_ok,
                preload_ok,
                is_termux_or_android,
                is_non_root,
            )
            .map(|(engine, _)| engine)
            .ok_or_else(|| {
                RustyError::Config(
                    "no interception engine is available on this system (run `rustychains --doctor`)"
                        .to_string(),
                )
            })
        }
    }
}

/// Returns `true` if `program` resolves to an ELF binary that bypasses `LD_PRELOAD`
/// (either statically linked — no `PT_INTERP` — or a Go binary with a `Go\0` ELF note).
/// Fails open (`false`) for scripts, unreadable files, or non-ELF executables.
#[must_use]
pub fn binary_bypasses_preload(program: &str) -> bool {
    let Some(path) = resolve_program_path(program) else {
        return false;
    };
    elf_file_bypasses_preload(&path)
}

fn resolve_program_path(program: &str) -> Option<PathBuf> {
    if program.is_empty() {
        return None;
    }
    if program.contains('/') {
        let p = PathBuf::from(program);
        return p.is_file().then_some(p);
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn elf_file_bypasses_preload(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut ehdr = [0u8; 64];
    if file.read_exact(&mut ehdr).is_err() {
        return false;
    }
    if &ehdr[0..4] != b"\x7fELF" {
        return false;
    }
    let is_64 = match ehdr[4] {
        2 => true,
        1 => false,
        _ => return false,
    };
    let is_le = match ehdr[5] {
        1 => true,
        2 => false,
        _ => return false,
    };
    let read_u16 = |b: &[u8]| -> u16 {
        let arr: [u8; 2] = [b[0], b[1]];
        if is_le {
            u16::from_le_bytes(arr)
        } else {
            u16::from_be_bytes(arr)
        }
    };
    let read_u32 = |b: &[u8]| -> u32 {
        let arr: [u8; 4] = [b[0], b[1], b[2], b[3]];
        if is_le {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };
    let read_u64 = |b: &[u8]| -> u64 {
        let arr: [u8; 8] = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
        if is_le {
            u64::from_le_bytes(arr)
        } else {
            u64::from_be_bytes(arr)
        }
    };

    let (phoff, phentsize, phnum) = if is_64 {
        (
            read_u64(&ehdr[32..40]),
            usize::from(read_u16(&ehdr[54..56])),
            usize::from(read_u16(&ehdr[56..58])),
        )
    } else {
        (
            u64::from(read_u32(&ehdr[28..32])),
            usize::from(read_u16(&ehdr[42..44])),
            usize::from(read_u16(&ehdr[44..46])),
        )
    };
    let min_phent = if is_64 { 56 } else { 32 };
    if phnum == 0 || phnum > 128 || phentsize < min_phent || phentsize > 128 {
        return false;
    }

    let Some(ph_table_len) = phnum.checked_mul(phentsize) else {
        return false;
    };
    if file.seek(SeekFrom::Start(phoff)).is_err() {
        return false;
    }
    let mut ph_table = vec![0u8; ph_table_len];
    if file.read_exact(&mut ph_table).is_err() {
        return false;
    }

    const PT_INTERP: u32 = 3;
    const PT_NOTE: u32 = 4;
    let mut has_interp = false;
    let mut note_ranges: Vec<(u64, usize)> = Vec::new();

    for i in 0..phnum {
        let ph = &ph_table[i * phentsize..(i + 1) * phentsize];
        let p_type = read_u32(&ph[0..4]);
        if p_type == PT_INTERP {
            has_interp = true;
        } else if p_type == PT_NOTE {
            let (p_offset, p_filesz) = if is_64 {
                (read_u64(&ph[8..16]), read_u64(&ph[32..40]))
            } else {
                (
                    u64::from(read_u32(&ph[4..8])),
                    u64::from(read_u32(&ph[16..20])),
                )
            };
            if (16..=4096).contains(&p_filesz) {
                note_ranges.push((p_offset, p_filesz as usize));
            }
        }
    }

    if !has_interp {
        return true;
    }

    for (offset, size) in note_ranges {
        if file.seek(SeekFrom::Start(offset)).is_err() {
            continue;
        }
        let mut buf = vec![0u8; size];
        if file.read_exact(&mut buf).is_err() {
            continue;
        }
        if note_section_contains_go_buildid(&buf, is_le) {
            return true;
        }
    }

    false
}

/// Parses ELF `PT_NOTE` entries looking for Go's `Go\0` build-ID note (type 4).
fn note_section_contains_go_buildid(buf: &[u8], is_le: bool) -> bool {
    let read_u32 = |b: &[u8]| -> u32 {
        let arr: [u8; 4] = [b[0], b[1], b[2], b[3]];
        if is_le {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };
    let mut pos = 0usize;
    while pos + 12 <= buf.len() {
        let namesz = read_u32(&buf[pos..pos + 4]) as usize;
        let descsz = read_u32(&buf[pos + 4..pos + 8]) as usize;
        let ntype = read_u32(&buf[pos + 8..pos + 12]);
        let name_start = pos + 12;
        let Some(name_end) = name_start.checked_add(namesz) else {
            break;
        };
        if name_end > buf.len() {
            break;
        }
        // Standard Go build ID note: type == 4 (NT_GO_BUILDID) and owner name "Go"
        // (Go's linker emits `namesz == 4` with `"Go\0\0"`, while some tools emit `"Go\0"`).
        if ntype == 4 && matches!(&buf[name_start..name_end], b"Go" | b"Go\0" | b"Go\0\0") {
            return true;
        }
        let name_aligned = (namesz + 3) & !3;
        let desc_aligned = (descsz + 3) & !3;
        let Some(next) = name_start
            .checked_add(name_aligned)
            .and_then(|v| v.checked_add(desc_aligned))
        else {
            break;
        };
        if next <= pos {
            break;
        }
        pos = next;
    }
    false
}

/// Runs the target command under the selected engine and returns its exact exit status.
pub fn run_engine(
    selected: SelectedEngine,
    command: &[String],
    chain: Arc<ProxyChain>,
    fake_ips: Arc<FakeIpTable>,
) -> Result<i32> {
    info!(
        "starting rustychains (arch={}) with engine={}",
        std::env::consts::ARCH,
        selected.as_str()
    );
    match selected {
        SelectedEngine::Netns => netns::run(command, chain, fake_ips),
        SelectedEngine::Ptrace => ptrace::run(command, chain, fake_ips),
        SelectedEngine::Preload => preload::run(command, chain, fake_ips),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_synthetic_elf64(has_interp: bool, with_go_note: bool) -> Vec<u8> {
        let mut phdrs: Vec<(u32, u64, u64)> = vec![(1, 0, 0)]; // PT_LOAD
        if has_interp {
            phdrs.push((3, 0, 0)); // PT_INTERP
        }
        let note_bytes: Vec<u8> = if with_go_note {
            let mut n = Vec::new();
            n.extend_from_slice(&4u32.to_le_bytes()); // namesz = 4 ("Go\0\0", as emitted by cmd/link)
            n.extend_from_slice(&4u32.to_le_bytes()); // descsz = 4
            n.extend_from_slice(&4u32.to_le_bytes()); // NT_GO_BUILDID = 4
            n.extend_from_slice(b"Go\0\0");
            n.extend_from_slice(b"test");
            n
        } else {
            Vec::new()
        };
        let phoff = 64u64;
        let phentsize = 56u16;
        let phnum = (phdrs.len() + usize::from(with_go_note)) as u16;
        let note_offset = phoff + u64::from(phnum) * u64::from(phentsize);
        if with_go_note {
            phdrs.push((4, note_offset, note_bytes.len() as u64)); // PT_NOTE
        }

        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // little-endian
        buf[32..40].copy_from_slice(&phoff.to_le_bytes());
        buf[54..56].copy_from_slice(&phentsize.to_le_bytes());
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());

        for (p_type, p_offset, p_filesz) in phdrs {
            let mut ph = [0u8; 56];
            ph[0..4].copy_from_slice(&p_type.to_le_bytes());
            ph[8..16].copy_from_slice(&p_offset.to_le_bytes());
            ph[32..40].copy_from_slice(&p_filesz.to_le_bytes());
            buf.extend_from_slice(&ph);
        }
        buf.extend_from_slice(&note_bytes);
        buf
    }

    #[test]
    fn elf_detection_identifies_static_and_go_binaries() {
        let dir = std::env::temp_dir().join(format!("rc_elf_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        let write_tmp = |name: &str, data: &[u8]| -> PathBuf {
            let p = dir.join(name);
            let mut f = File::create(&p).expect("create temp elf");
            f.write_all(data).expect("write temp elf");
            p
        };

        let static_bin = write_tmp("static_bin", &make_synthetic_elf64(false, false));
        let dynamic_bin = write_tmp("dynamic_bin", &make_synthetic_elf64(true, false));
        let go_pie_bin = write_tmp("go_pie_bin", &make_synthetic_elf64(true, true));
        let script = write_tmp("script.sh", b"#!/bin/sh\necho hi\n");

        assert!(elf_file_bypasses_preload(&static_bin));
        assert!(!elf_file_bypasses_preload(&dynamic_bin));
        assert!(elf_file_bypasses_preload(&go_pie_bin));
        assert!(!elf_file_bypasses_preload(&script));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
