use crate::engine::netns::netlink::NetlinkSocket;
use crate::error::{Result, RustyError};
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, recvmsg,
    sendmsg, socketpair,
};
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{IoSlice, IoSliceMut, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::ptr;

pub const TUN_NAME: &str = "tun0";
pub const TUN_GATEWAY_V4: Ipv4Addr = Ipv4Addr::new(10, 254, 0, 1);
pub const TUN_CLIENT_V4: Ipv4Addr = Ipv4Addr::new(10, 254, 0, 2);
pub const TUN_GATEWAY_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x7273, 0, 0, 0, 0, 0, 1);
pub const TUN_CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x7273, 0, 0, 0, 0, 0, 2);
pub const TUN_MTU: u32 = 16_384;
pub const TUN_FALLBACK_MTU: u32 = 1_500;

/// Host Unix-socket DNS/mDNS daemons masked with `/dev/null` inside the isolated mount namespace
/// (re-exported from the canonical list in `crate::dns`).
pub use crate::dns::DNS_DAEMON_SOCKETS;

// Portable across glibc (c_ulong), musl (c_int), and Android Bionic (c_int).
const TUNSETIFF: libc::Ioctl = 0x4004_54ca as libc::Ioctl;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

const TUN_DEVICE_PATHS: &[&str] = &["/dev/net/tun", "/dev/tun"];

#[cfg(target_pointer_width = "64")]
const IFR_PAD_LEN: usize = 22;
#[cfg(target_pointer_width = "32")]
const IFR_PAD_LEN: usize = 14;

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; IFR_PAD_LEN],
}

fn find_tun_device_path() -> Option<&'static str> {
    TUN_DEVICE_PATHS
        .iter()
        .copied()
        .find(|p| Path::new(p).exists())
}

fn waitpid_eintr(pid: libc::pid_t, status: &mut libc::c_int, options: libc::c_int) -> libc::pid_t {
    loop {
        // SAFETY: `status` is a valid mutable pointer to `c_int`.
        let rc = unsafe { libc::waitpid(pid, status, options) };
        if rc < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return rc;
    }
}

fn read_eintr(fd: RawFd, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        // SAFETY: `buf` is a valid mutable slice for `buf.len()` bytes.
        let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(rc as usize);
    }
}

fn write_eintr(fd: RawFd, buf: &[u8]) -> std::io::Result<usize> {
    loop {
        // SAFETY: `buf` is a valid slice for `buf.len()` bytes.
        let rc = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(rc as usize);
    }
}

/// Handle returned to the parent process after forking the isolated namespace child.
pub struct IsolatedChild {
    pub child_pid: libc::pid_t,
    pub tun_fd: OwnedFd,
    pub mtu: usize,
    ready_sock: OwnedFd,
}

impl IsolatedChild {
    /// Signals the isolated child that the host userspace network stack is ready so it can `execvp`.
    pub fn release_to_exec(self) -> Result<(libc::pid_t, OwnedFd, usize)> {
        let ready = *b"R";
        let rc = write_eintr(self.ready_sock.as_raw_fd(), &ready)
            .map_err(|e| RustyError::Namespace(format!("failed to send READY signal: {e}")))?;
        if rc != 1 {
            return Err(RustyError::Namespace(
                "failed to send READY signal to isolated child".to_string(),
            ));
        }
        drop(self.ready_sock);
        Ok((self.child_pid, self.tun_fd, self.mtu))
    }
}

/// Probes whether rootless user+net+mount namespaces and TUN (`/dev/net/tun` or `/dev/tun`) work.
#[must_use]
pub fn probe_netns_available() -> (bool, String) {
    let Some(tun_path) = find_tun_device_path() else {
        return (
            false,
            "neither /dev/net/tun nor /dev/tun exists".to_string(),
        );
    };

    // SAFETY: called before multi-threaded runtime starts (or in --doctor).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return (
            false,
            format!("fork() failed: {}", std::io::Error::last_os_error()),
        );
    }
    if pid == 0 {
        let rc = (|| -> std::result::Result<(), i32> {
            // SAFETY: geteuid() is always safe and has no preconditions.
            let uid = unsafe { libc::geteuid() };
            // SAFETY: getegid() is always safe and has no preconditions.
            let gid = unsafe { libc::getegid() };
            // When already root (uid == 0), skip CLONE_NEWUSER: entering a 1-UID userns
            // unmaps non-root device owners (e.g. Android's `system:vpn` on `/dev/tun`)
            // and causes EACCES on TUN/netlink setup.
            if uid == 0 {
                // SAFETY: unshare() in freshly forked probe child as root.
                if unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) } != 0 {
                    return Err(1);
                }
            } else {
                // SAFETY: unshare() in freshly forked probe child.
                if unsafe {
                    libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS)
                } != 0
                {
                    return Err(1);
                }
                let _ = fs::write("/proc/self/setgroups", "deny\n");
                if fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n")).is_err()
                    || fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n")).is_err()
                {
                    return Err(1);
                }
            }
            open_tun_device().map_err(|_| 2)?;
            Ok(())
        })();
        let code = match rc {
            Ok(()) => 0,
            Err(c) => c,
        };
        // SAFETY: exiting probe child immediately without running destructors.
        unsafe { libc::_exit(code) };
    }

    let mut status: libc::c_int = 0;
    if waitpid_eintr(pid, &mut status, 0) < 0 {
        return (
            false,
            format!("waitpid() failed: {}", std::io::Error::last_os_error()),
        );
    }
    if libc::WIFEXITED(status) {
        match libc::WEXITSTATUS(status) {
            0 => (true, format!("userns + netns + mountns + {tun_path} ready")),
            1 => (
                false,
                "unprivileged user/net/mount namespaces are blocked by kernel or AppArmor"
                    .to_string(),
            ),
            2 => (
                false,
                format!("{tun_path} cannot be opened or TUNSETIFF failed inside netns"),
            ),
            code => (false, format!("netns probe exited with status {code}")),
        }
    } else {
        (false, "netns probe terminated abnormally".to_string())
    }
}

/// Forks an isolated child inside `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS`, configures
/// `lo`, `tun0`, routes, and `/etc/resolv.conf`, and returns the `tun0` fd via `SCM_RIGHTS`.
pub fn spawn_isolated_child(command: &[String]) -> Result<IsolatedChild> {
    if command.is_empty() {
        return Err(RustyError::Config(
            "no target command specified".to_string(),
        ));
    }

    let (parent_sock, child_sock) = socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .map_err(|e| RustyError::Namespace(format!("socketpair failed: {e}")))?;

    // SAFETY: getpid/geteuid/getegid are always safe.
    let parent_pid = unsafe { libc::getpid() };
    let orig_uid = unsafe { libc::geteuid() };
    let orig_gid = unsafe { libc::getegid() };

    let c_args: Vec<CString> = command
        .iter()
        .map(|s| {
            CString::new(s.as_str()).map_err(|_| {
                RustyError::Config(format!("command argument contains NUL byte: '{s}'"))
            })
        })
        .collect::<Result<Vec<_>>>()?;

    // SAFETY: called before Tokio runtime starts (single-threaded).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(RustyError::Namespace(format!(
            "fork() failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    if pid == 0 {
        drop(parent_sock);
        if let Err(err) = child_setup_and_exec(child_sock, parent_pid, orig_uid, orig_gid, &c_args)
        {
            eprintln!("[rustychains] namespace child error: {err}");
            // SAFETY: exit child immediately on setup failure.
            unsafe { libc::_exit(126) };
        }
        // SAFETY: unreachable after execvp.
        unsafe { libc::_exit(127) };
    }

    drop(child_sock);

    let (tun_fd, mtu) = match recv_tun_fd(&parent_sock) {
        Ok(res) => res,
        Err(e) => {
            let mut status: libc::c_int = 0;
            let _ = waitpid_eintr(pid, &mut status, 0);
            return Err(e);
        }
    };
    set_nonblocking(tun_fd.as_raw_fd())?;

    Ok(IsolatedChild {
        child_pid: pid,
        tun_fd,
        mtu,
        ready_sock: parent_sock,
    })
}

fn child_setup_and_exec(
    sock: OwnedFd,
    parent_pid: libc::pid_t,
    orig_uid: libc::uid_t,
    orig_gid: libc::gid_t,
    c_args: &[CString],
) -> Result<()> {
    // SAFETY: standard Linux prctl with full AAPCS64-safe c_ulong args + parent-exit race check.
    unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGTERM as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
        if libc::getppid() != parent_pid {
            libc::_exit(126);
        }
    }

    // 1. Unshare network + mount namespaces (plus user namespace when unprivileged).
    // When already root (orig_uid == 0), skip CLONE_NEWUSER so non-root device owners
    // such as Android's `system:vpn` on `/dev/tun` stay mapped and accessible.
    if orig_uid == 0 {
        // SAFETY: unshare() in newly forked child as root.
        let rc = unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) };
        if rc != 0 {
            return Err(RustyError::Namespace(format!(
                "unshare(NEWNET|NEWNS) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    } else {
        // SAFETY: unshare() in newly forked child.
        let unshare_rc =
            unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWNS) };
        if unshare_rc != 0 {
            return Err(RustyError::Namespace(format!(
                "unshare(NEWUSER|NEWNET|NEWNS) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let _ = fs::write("/proc/self/setgroups", "deny\n");
        fs::write("/proc/self/uid_map", format!("{orig_uid} {orig_uid} 1\n"))
            .map_err(|e| RustyError::Namespace(format!("failed to write uid_map: {e}")))?;
        fs::write("/proc/self/gid_map", format!("{orig_gid} {orig_gid} 1\n"))
            .map_err(|e| RustyError::Namespace(format!("failed to write gid_map: {e}")))?;
    }

    // 2. Configure `lo` and `tun0` via pure rtnetlink.
    let mut nl = NetlinkSocket::open()?;
    let lo_idx = if_nametoindex("lo")?;
    nl.bring_up_link(lo_idx, None)?;
    let _ = nl.add_ipv4_addr(lo_idx, Ipv4Addr::LOCALHOST, 8);
    let _ = nl.add_ipv6_addr(lo_idx, Ipv6Addr::LOCALHOST, 128);

    let tun_fd = open_tun_device()?;
    let tun_idx = if_nametoindex(TUN_NAME)?;

    let mtu = if nl.bring_up_link(tun_idx, Some(TUN_MTU)).is_ok() {
        TUN_MTU
    } else {
        nl.bring_up_link(tun_idx, Some(TUN_FALLBACK_MTU))?;
        TUN_FALLBACK_MTU
    };

    nl.add_ipv4_addr(tun_idx, TUN_CLIENT_V4, 30)?;
    let _ = nl.add_ipv6_addr(tun_idx, TUN_CLIENT_V6, 64);
    nl.add_default_route_v4(tun_idx)?;
    let _ = nl.add_default_route_v6(tun_idx);

    // 3. Bind-mount isolated resolv.conf & mask host DNS/mDNS Unix sockets.
    mount_virtual_resolv_conf()?;

    // 4. Pass `tun0` fd + negotiated MTU back to the parent over `SCM_RIGHTS`.
    send_tun_fd(&sock, tun_fd.as_raw_fd(), mtu)?;
    drop(tun_fd);

    // 5. Wait for parent to confirm the `smoltcp` stack is live before `execvp`.
    let mut ready = [0u8; 1];
    let n = read_eintr(sock.as_raw_fd(), &mut ready).map_err(|e| {
        RustyError::Namespace(format!("failed reading READY signal from parent: {e}"))
    })?;
    if n != 1 || ready[0] != b'R' {
        return Err(RustyError::Namespace(
            "parent closed control socket before becoming ready".to_string(),
        ));
    }
    drop(sock);

    // 6. Execute target command, preserving stdin/stdout/stderr, TTY, cwd, and env.
    let mut argv: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    argv.push(ptr::null());

    // SAFETY: `c_args` and `argv` are valid NUL-terminated strings ending with NULL.
    unsafe {
        libc::execvp(c_args[0].as_ptr(), argv.as_ptr());
    }
    Err(RustyError::Namespace(format!(
        "execvp('{}') failed: {}",
        c_args[0].to_string_lossy(),
        std::io::Error::last_os_error()
    )))
}

fn open_tun_device() -> Result<OwnedFd> {
    let tun_path = find_tun_device_path()
        .ok_or_else(|| RustyError::Namespace("no /dev/net/tun or /dev/tun found".to_string()))?;
    let path = CString::new(tun_path)
        .map_err(|_| RustyError::Namespace(format!("invalid TUN device path '{tun_path}'")))?;
    // SAFETY: opening TUN device with O_RDWR | O_CLOEXEC.
    let raw = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(RustyError::Namespace(format!(
            "open({tun_path}) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `raw` is a newly opened valid fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let mut ifr = IfReq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0; IFR_PAD_LEN],
    };
    let name_bytes = TUN_NAME.as_bytes();
    let copy_len = name_bytes.len().min(libc::IFNAMSIZ - 1);
    // SAFETY: non-overlapping copy into ifr_name leaving trailing NUL intact (portable across i8/u8 c_char).
    unsafe {
        ptr::copy_nonoverlapping(
            name_bytes.as_ptr().cast::<libc::c_char>(),
            ifr.ifr_name.as_mut_ptr(),
            copy_len,
        );
    }

    // SAFETY: `TUNSETIFF` ioctl with valid `IfReq` struct.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, &raw mut ifr) };
    if rc < 0 {
        return Err(RustyError::Namespace(format!(
            "ioctl(TUNSETIFF) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(fd)
}

fn if_nametoindex(name: &str) -> Result<u32> {
    let cname = CString::new(name)
        .map_err(|_| RustyError::Namespace(format!("invalid interface name '{name}'")))?;
    // SAFETY: `cname` is NUL-terminated.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(RustyError::Namespace(format!(
            "interface '{name}' not found: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(idx)
}

fn mount_virtual_resolv_conf() -> Result<()> {
    // SAFETY: remounting `/` as MS_REC | MS_SLAVE inside our private CLONE_NEWNS
    // prevents subsequent bind-mounts from propagating back to the host mount namespace.
    let rc = unsafe {
        libc::mount(
            ptr::null(),
            c"/".as_ptr(),
            ptr::null(),
            libc::MS_REC | libc::MS_SLAVE,
            ptr::null(),
        )
    };
    if rc != 0 {
        return Err(RustyError::Namespace(format!(
            "mount(/, MS_REC|MS_SLAVE) failed; refusing to bind-mount resolv.conf to prevent host mount propagation: {}",
            std::io::Error::last_os_error()
        )));
    }

    // Mask host Unix-socket DNS/mDNS daemons (systemd-resolved, nscd, Android dnsproxyd/mdnsd,
    // Avahi) so resolvers fall back cleanly to `/etc/resolv.conf` inside our isolated netns.
    for sock_path in DNS_DAEMON_SOCKETS {
        if Path::new(sock_path).exists() {
            let c_dst = CString::new(*sock_path).map_err(|_| {
                RustyError::Namespace(format!("invalid DNS daemon socket path '{sock_path}'"))
            })?;
            // SAFETY: bind-mounting /dev/null over Unix socket path inside private CLONE_NEWNS.
            let rc = unsafe {
                libc::mount(
                    c"/dev/null".as_ptr(),
                    c_dst.as_ptr(),
                    ptr::null(),
                    libc::MS_BIND,
                    ptr::null(),
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(RustyError::Namespace(format!(
                    "failed to mask DNS daemon socket '{sock_path}' with /dev/null: {err} (errno={})",
                    err.raw_os_error().unwrap_or_default()
                )));
            }
        }
    }

    let tmp_dir = std::env::var("XDG_RUNTIME_DIR")
        .or_else(|_| std::env::var("TMPDIR"))
        .or_else(|_| std::env::var("PREFIX").map(|p| format!("{p}/tmp")))
        .ok()
        .filter(|p| Path::new(p).is_dir())
        .or_else(|| {
            [
                "/tmp",
                "/data/data/com.termux/files/usr/tmp",
                "/data/local/tmp",
            ]
            .into_iter()
            .find(|p| Path::new(p).is_dir())
            .map(str::to_string)
        })
        .ok_or_else(|| RustyError::Namespace("no writable temp directory found".to_string()))?;

    let content = format!(
        "# Generated by rustychains (isolated netns)\nnameserver {TUN_GATEWAY_V4}\noptions edns0\n"
    );
    let mut created_path: Option<String> = None;
    let mut created_file = None;
    for _ in 0..16 {
        let suffix = rand::random::<u64>();
        let candidate = format!("{tmp_dir}/rustychains-resolv-{suffix:016x}.conf");
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&candidate)
        {
            Ok(file) => {
                created_path = Some(candidate);
                created_file = Some(file);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(RustyError::Namespace(format!(
                    "failed to create temp resolv.conf '{candidate}': {e}"
                )));
            }
        }
    }
    let src_path = created_path.ok_or_else(|| {
        RustyError::Namespace("failed to allocate unique temp resolv.conf path".to_string())
    })?;
    let mut file = created_file.ok_or_else(|| {
        RustyError::Namespace("failed to open unique temp resolv.conf".to_string())
    })?;
    if let Err(e) = file.write_all(content.as_bytes()) {
        let _ = fs::remove_file(&src_path);
        return Err(RustyError::Namespace(format!(
            "failed to write temp resolv.conf: {e}"
        )));
    }
    drop(file);

    let c_src = CString::new(src_path.as_str()).map_err(|_| {
        let _ = fs::remove_file(&src_path);
        RustyError::Namespace(format!("invalid temp resolv.conf path '{src_path}'"))
    })?;
    let mut targets = vec![Path::new("/etc/resolv.conf").to_path_buf()];
    if let Ok(prefix) = std::env::var("PREFIX")
        && !prefix.is_empty()
    {
        targets.push(Path::new(&prefix).join("etc/resolv.conf"));
    }

    let mut mounted_any = false;
    for raw_target in targets {
        let target = fs::canonicalize(&raw_target).unwrap_or(raw_target);
        if !target.exists() {
            continue;
        }
        let Ok(c_dst) = CString::new(target.to_string_lossy().as_ref()) else {
            continue;
        };
        // SAFETY: bind-mounting our temporary resolv.conf inside private CLONE_NEWNS.
        let rc = unsafe {
            libc::mount(
                c_src.as_ptr(),
                c_dst.as_ptr(),
                ptr::null(),
                libc::MS_BIND,
                ptr::null(),
            )
        };
        if rc == 0 {
            mounted_any = true;
        }
    }
    let _ = fs::remove_file(&src_path);
    if !mounted_any {
        // In nested containers where `/etc/resolv.conf` (or its symlink target) is a locked
        // bind-mount from the outer namespace, `mount(MS_BIND)` can return EPERM/EINVAL.
        // Because `MS_REC | MS_SLAVE` and every host `DNS_DAEMON_SOCKETS` `/dev/null` mask
        // already succeeded above and `CLONE_NEWNET` isolates all IP routing through `tun0`,
        // keeping the existing resolv.conf cannot leak DNS to the host.
        return Ok(());
    }
    Ok(())
}

fn send_tun_fd(sock: &OwnedFd, tun_fd: RawFd, mtu: u32) -> Result<()> {
    let payload = mtu.to_be_bytes();
    let iov = [IoSlice::new(&payload)];
    let fds = [tun_fd];
    let cmsg = [ControlMessage::ScmRights(&fds)];
    sendmsg::<()>(sock.as_raw_fd(), &iov, &cmsg, MsgFlags::empty(), None)
        .map_err(|e| RustyError::Namespace(format!("sendmsg(SCM_RIGHTS) failed: {e}")))?;
    Ok(())
}

fn recv_tun_fd(sock: &OwnedFd) -> Result<(OwnedFd, usize)> {
    let mut payload = [0u8; 4];
    let mut iov = [IoSliceMut::new(&mut payload)];
    let mut cmsg_space = nix::cmsg_space!(RawFd);

    let msg = recvmsg::<()>(
        sock.as_raw_fd(),
        &mut iov,
        Some(&mut cmsg_space),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )
    .map_err(|e| RustyError::Namespace(format!("recvmsg(SCM_RIGHTS) failed: {e}")))?;

    if msg.bytes != 4 {
        return Err(RustyError::Namespace(
            "isolated child exited before passing TUN fd".to_string(),
        ));
    }

    let mut received_fd: Option<RawFd> = None;
    if let Ok(cmsgs) = msg.cmsgs() {
        for cmsg in cmsgs {
            if let ControlMessageOwned::ScmRights(fds) = cmsg
                && let Some(&fd) = fds.first()
            {
                received_fd = Some(fd);
                break;
            }
        }
    }
    let mtu = u32::from_be_bytes(payload) as usize;

    let raw = received_fd
        .ok_or_else(|| RustyError::Namespace("no TUN fd received in SCM_RIGHTS".to_string()))?;
    // SAFETY: `raw` is a valid fd transferred from the child via SCM_RIGHTS.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    let _ = owned.as_raw_fd();
    Ok((owned, mtu))
}

fn set_nonblocking(fd: RawFd) -> Result<()> {
    // SAFETY: standard fcntl F_GETFL/F_SETFL on our owned TUN fd.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(RustyError::Namespace(format!(
                "fcntl(F_GETFL) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(RustyError::Namespace(format!(
                "fcntl(F_SETFL, O_NONBLOCK) failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}
