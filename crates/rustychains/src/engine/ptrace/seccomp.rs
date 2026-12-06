use crate::error::{Result, RustyError};
use std::fs;
use std::mem;
use std::ptr;

// Architecture-portable Linux syscall numbers:
// x86_64: socket=41, connect=42, sendto=44, sendmsg=46, sendmmsg=307, io_uring_setup=425
// aarch64: socket=198, connect=203, sendto=206, sendmsg=211, sendmmsg=269, io_uring_setup=425
pub const SYS_SOCKET: u32 = libc::SYS_socket as u32;
pub const SYS_CONNECT: u32 = libc::SYS_connect as u32;
pub const SYS_SENDTO: u32 = libc::SYS_sendto as u32;
pub const SYS_SENDMSG: u32 = libc::SYS_sendmsg as u32;
pub const SYS_SENDMMSG: u32 = libc::SYS_sendmmsg as u32;
// Unified Linux syscall number across x86_64 and aarch64 (including Android Bionic where
// older libc headers may omit `libc::SYS_io_uring_setup`).
pub const SYS_IO_URING_SETUP: u32 = 425;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_CURRENT: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_CURRENT: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("ptrace seccomp-BPF engine only supports x86_64 and aarch64");

const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ENOSYS: u32 = SECCOMP_RET_ERRNO | ((libc::ENOSYS as u32) & 0xFFFF);
const SECCOMP_RET_TRACE: u32 = 0x7FF0_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
#[cfg(any(target_arch = "x86_64", test))]
const BPF_JGE: u16 = 0x30;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

// Offsets inside `struct seccomp_data` (identical on x86_64 and aarch64)
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

#[cfg(target_arch = "x86_64")]
const fn build_seccomp_filter() -> [SockFilter; 13] {
    [
        // 0: load arch
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH),
        // 1: if arch != current -> ERRNO(ENOSYS) (index 12) to prevent 32-bit compat bypass
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_CURRENT, 0, 10),
        // 2: load syscall nr
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR),
        // 3: if nr >= 0x4000_0000 (__X32_SYSCALL_BIT) -> ERRNO(ENOSYS) (index 12)
        bpf_jump(BPF_JMP | BPF_JGE | BPF_K, 0x4000_0000, 8, 0),
        // 4: socket -> TRACE (index 11) (tracks SOCK_DGRAM fds on kernels without pidfd_getfd)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_SOCKET, 6, 0),
        // 5: connect -> TRACE (index 11)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_CONNECT, 5, 0),
        // 6: sendto -> TRACE (index 11)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDTO, 4, 0),
        // 7: sendmsg -> TRACE (index 11)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDMSG, 3, 0),
        // 8: sendmmsg -> TRACE (index 11)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDMMSG, 2, 0),
        // 9: io_uring_setup -> ERRNO(ENOSYS) (index 12) so apps fall back to standard sockets
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_IO_URING_SETUP, 2, 0),
        // 10: default ALLOW
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        // 11: TRACE
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_TRACE),
        // 12: ERRNO(ENOSYS)
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ENOSYS),
    ]
}

#[cfg(not(target_arch = "x86_64"))]
const fn build_seccomp_filter() -> [SockFilter; 12] {
    [
        // 0: load arch
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH),
        // 1: if arch != current -> ERRNO(ENOSYS) (index 11) to prevent 32-bit compat bypass
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_CURRENT, 0, 9),
        // 2: load syscall nr
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR),
        // 3: socket -> TRACE (index 10) (tracks SOCK_DGRAM fds on kernels without pidfd_getfd)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_SOCKET, 6, 0),
        // 4: connect -> TRACE (index 10)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_CONNECT, 5, 0),
        // 5: sendto -> TRACE (index 10)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDTO, 4, 0),
        // 6: sendmsg -> TRACE (index 10)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDMSG, 3, 0),
        // 7: sendmmsg -> TRACE (index 10)
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_SENDMMSG, 2, 0),
        // 8: io_uring_setup -> ERRNO(ENOSYS) (index 11) so apps fall back to standard sockets
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_IO_URING_SETUP, 2, 0),
        // 9: default ALLOW
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        // 10: TRACE
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_TRACE),
        // 11: ERRNO(ENOSYS)
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ENOSYS),
    ]
}

/// Installs a minimal seccomp-BPF filter in the tracee child so ONLY `connect`, `sendto`,
/// `sendmsg`, and `sendmmsg` trigger `PTRACE_EVENT_SECCOMP`, while rejecting foreign
/// `AUDIT_ARCH` syscalls and `io_uring_setup` with `ENOSYS`. Works on both `x86_64` and
/// `aarch64` (Linux GNU, musl, and Android/Termux).
pub fn install_seccomp_trace_filter() -> Result<()> {
    let filter = build_seccomp_filter();

    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };

    // SAFETY: PR_SET_NO_NEW_PRIVS is required for unprivileged seccomp filter installation.
    // All 4 variadic arguments are explicitly cast to `c_ulong` for AAPCS64 compatibility.
    let rc1 = unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc1 != 0 {
        return Err(RustyError::Ptrace(format!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: `prog` points to our valid stack-allocated BPF filter array for the duration of the syscall.
    let rc2 = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as libc::c_ulong,
            (&raw const prog) as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc2 != 0 {
        return Err(RustyError::Ptrace(format!(
            "prctl(PR_SET_SECCOMP) failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let _ = mem::size_of::<SockFprog>();
    Ok(())
}

/// Probes whether `ptrace` + `seccomp-BPF` is permitted on this Linux/Android host.
#[must_use]
pub fn probe_ptrace_available() -> (bool, String) {
    let scope = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|s| s.trim().parse::<u8>().ok());

    if let Some(s) = scope
        && s >= 2
    {
        return (
            false,
            format!("ptrace_scope={s} restricts ptrace to CAP_SYS_PTRACE/disabled"),
        );
    }

    // SAFETY: single-threaded probe before Tokio runtime starts.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return (
            false,
            format!("fork() failed: {}", std::io::Error::last_os_error()),
        );
    }
    if pid == 0 {
        let ok = (|| -> std::result::Result<(), ()> {
            // SAFETY: child requests tracing by parent.
            let rc = unsafe {
                libc::ptrace(
                    libc::PTRACE_TRACEME,
                    0,
                    ptr::null_mut::<libc::c_void>(),
                    ptr::null_mut::<libc::c_void>(),
                )
            };
            if rc != 0 {
                return Err(());
            }
            install_seccomp_trace_filter().map_err(|_| ())?;
            Ok(())
        })()
        .is_ok();
        // SAFETY: exit probe child immediately.
        unsafe { libc::_exit(if ok { 0 } else { 1 }) };
    }

    let mut status: libc::c_int = 0;
    let wait_rc = loop {
        // SAFETY: wait on probe child; retry on EINTR.
        let rc = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break rc;
    };
    if wait_rc < 0 {
        return (
            false,
            format!("waitpid() failed: {}", std::io::Error::last_os_error()),
        );
    }
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        let scope_note = scope
            .map(|s| format!("ptrace_scope={s}"))
            .unwrap_or_else(|| "yama not active".to_string());
        (
            true,
            format!(
                "ptrace + seccomp-BPF ready (arch={}, {scope_note})",
                std::env::consts::ARCH
            ),
        )
    } else {
        (
            false,
            "ptrace or seccomp-BPF blocked by container/kernel/SELinux policy".to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal classic-BPF interpreter for `struct seccomp_data` (`arch`, `nr`) verification.
    fn eval_seccomp_bpf(filter: &[SockFilter], arch: u32, nr: u32) -> u32 {
        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        while pc < filter.len() {
            let insn = filter[pc];
            match insn.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    acc = match insn.k {
                        OFFSET_NR => nr,
                        OFFSET_ARCH => arch,
                        other => panic!("unexpected seccomp_data offset: {other}"),
                    };
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    let offset = if acc == insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(offset);
                }
                c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                    let offset = if acc >= insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(offset);
                }
                c if c == (BPF_RET | BPF_K) => return insn.k,
                other => panic!("unexpected BPF opcode: {other:#x}"),
            }
        }
        panic!("BPF program terminated without BPF_RET");
    }

    #[test]
    fn rejects_foreign_audit_arch_with_enosys() {
        let filter = build_seccomp_filter();
        let foreign_arches = [
            0x4000_0003_u32, // AUDIT_ARCH_I386 (32-bit x86 compat)
            0x4000_0028_u32, // AUDIT_ARCH_ARM (32-bit arm compat)
            0x0000_0000_u32,
            AUDIT_ARCH_CURRENT ^ 0xFFFF,
        ];
        for arch in foreign_arches {
            assert_eq!(
                eval_seccomp_bpf(&filter, arch, SYS_CONNECT),
                SECCOMP_RET_ENOSYS,
                "foreign arch {arch:#x} must be rejected with ENOSYS"
            );
            assert_eq!(
                eval_seccomp_bpf(&filter, arch, libc::SYS_read as u32),
                SECCOMP_RET_ENOSYS,
                "foreign arch {arch:#x} must reject all syscalls with ENOSYS"
            );
        }
    }

    #[test]
    fn blocks_io_uring_setup_with_enosys() {
        let filter = build_seccomp_filter();
        #[cfg(not(target_os = "android"))]
        assert_eq!(SYS_IO_URING_SETUP, libc::SYS_io_uring_setup as u32);
        assert_eq!(
            eval_seccomp_bpf(&filter, AUDIT_ARCH_CURRENT, SYS_IO_URING_SETUP),
            SECCOMP_RET_ENOSYS
        );
    }

    #[test]
    fn traps_socket_connect_sendto_sendmsg_sendmmsg() {
        let filter = build_seccomp_filter();
        for nr in [
            SYS_SOCKET,
            SYS_CONNECT,
            SYS_SENDTO,
            SYS_SENDMSG,
            SYS_SENDMMSG,
        ] {
            assert_eq!(
                eval_seccomp_bpf(&filter, AUDIT_ARCH_CURRENT, nr),
                SECCOMP_RET_TRACE,
                "syscall {nr} must trigger SECCOMP_RET_TRACE"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn rejects_x32_syscall_bit_with_enosys() {
        let filter = build_seccomp_filter();
        const X32_BIT: u32 = 0x4000_0000;
        for nr in [
            X32_BIT | SYS_CONNECT,
            X32_BIT | SYS_SENDTO,
            X32_BIT | (libc::SYS_read as u32),
        ] {
            assert_eq!(
                eval_seccomp_bpf(&filter, AUDIT_ARCH_CURRENT, nr),
                SECCOMP_RET_ENOSYS,
                "x32 syscall {nr:#x} must be rejected with ENOSYS"
            );
        }
    }

    #[test]
    fn allows_unrelated_native_syscalls() {
        let filter = build_seccomp_filter();
        for nr in [
            libc::SYS_read as u32,
            libc::SYS_write as u32,
            libc::SYS_close as u32,
            libc::SYS_getpid as u32,
        ] {
            assert_eq!(
                eval_seccomp_bpf(&filter, AUDIT_ARCH_CURRENT, nr),
                SECCOMP_RET_ALLOW,
                "unrelated syscall {nr} must be allowed"
            );
        }
    }
}
