pub mod seccomp;

use crate::bypass::{is_loopback_ip, unmap_ipv4};
use crate::dns::{self, FakeIpTable};
use crate::engine::ptrace::seccomp::{
    SYS_CONNECT, SYS_SENDMMSG, SYS_SENDMSG, SYS_SENDTO, SYS_SOCKET, install_seccomp_trace_filter,
};
use crate::error::{Result, RustyError};
use crate::proxy::chain::ProxyChain;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

const PTRACE_O_TRACESECCOMP: libc::c_int = 0x0000_0080;
const PTRACE_O_EXITKILL: libc::c_int = 0x0010_0000;
const PTRACE_EVENT_SECCOMP: libc::c_int = 7;
const NT_PRSTATUS: usize = 1; // Defined locally because `libc::NT_PRSTATUS` is absent on Android.
#[cfg(target_arch = "aarch64")]
const NT_ARM_SYSTEM_CALL: usize = 0x0404; // Defined locally because `libc::NT_ARM_SYSTEM_CALL` is absent on Android.
const COPY_BUF_SIZE: usize = 64 * 1024;
const UDP_SESSION_IDLE: Duration = Duration::from_secs(60);
const BRIDGE_IDLE_TTL: Duration = Duration::from_secs(120);
const BRIDGE_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const BRIDGE_EVICT_GRACE: Duration = Duration::from_secs(5);
const BRIDGE_MAX_ENTRIES: usize = 256;
const MAX_CONCURRENT_TCP_DNS: usize = 64;
const TCP_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SOCKET_TYPE_CACHE_ENTRIES: usize = 4096;
const MAX_SENDMMSG_VLEN: usize = 1024;

// Local DNS/mDNS daemon Unix sockets blocked with `-ENOENT` come from the canonical
// `crate::dns::DNS_DAEMON_SOCKETS` list (matched after path normalization).

#[inline]
unsafe fn errno_ptr() -> *mut libc::c_int {
    #[cfg(target_os = "android")]
    {
        // SAFETY: Bionic exposes thread-local errno via `__errno()`.
        unsafe { libc::__errno() }
    }
    #[cfg(not(target_os = "android"))]
    {
        // SAFETY: glibc/musl expose thread-local errno via `__errno_location()`.
        unsafe { libc::__errno_location() }
    }
}

/// Architecture-neutral syscall number + 6 arguments extracted via `PTRACE_GETREGSET`.
struct SyscallRegs {
    nr: u32,
    args: [u64; 6],
    sp: u64,
}

fn read_raw_regs(tid: libc::pid_t) -> Option<libc::user_regs_struct> {
    // SAFETY: `libc::user_regs_struct` is a plain C register struct where all-zero is valid.
    let mut regs: libc::user_regs_struct = unsafe { mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: (&raw mut regs).cast::<libc::c_void>(),
        iov_len: mem::size_of::<libc::user_regs_struct>(),
    };
    // SAFETY: PTRACE_GETREGSET(NT_PRSTATUS) works identically on both x86_64 and aarch64
    // (Linux GNU, musl, and Android Bionic), unlike PTRACE_GETREGS which is absent on aarch64.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            tid,
            NT_PRSTATUS as *mut libc::c_void,
            (&raw mut iov).cast::<libc::c_void>(),
        )
    };
    (rc == 0).then_some(regs)
}

fn write_raw_regs(tid: libc::pid_t, regs: &mut libc::user_regs_struct) -> bool {
    let mut iov = libc::iovec {
        iov_base: (regs as *mut libc::user_regs_struct).cast::<libc::c_void>(),
        iov_len: mem::size_of::<libc::user_regs_struct>(),
    };
    // SAFETY: PTRACE_SETREGSET(NT_PRSTATUS) writes the tracee's general-purpose registers
    // portably on both x86_64 and aarch64 (Linux GNU, musl, and Android Bionic).
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_SETREGSET,
            tid,
            NT_PRSTATUS as *mut libc::c_void,
            (&raw mut iov).cast::<libc::c_void>(),
        )
    };
    rc == 0
}

fn read_syscall_regs(tid: libc::pid_t) -> Option<SyscallRegs> {
    let regs = read_raw_regs(tid)?;

    #[cfg(target_arch = "x86_64")]
    {
        Some(SyscallRegs {
            nr: regs.orig_rax as u32,
            args: [regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9],
            sp: regs.rsp,
        })
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some(SyscallRegs {
            nr: regs.regs[8] as u32,
            args: [
                regs.regs[0],
                regs.regs[1],
                regs.regs[2],
                regs.regs[3],
                regs.regs[4],
                regs.regs[5],
            ],
            sp: regs.sp,
        })
    }
}

/// Computes a 16-byte-aligned per-thread stack scratch address below `sp` that clears
/// the System V `x86_64` 128-byte red zone (and reserves at least 128 bytes on `aarch64`).
fn compute_stack_scratch_addr(sp: u64, len: usize) -> Option<u64> {
    let min_reserve = (len.max(128)) as u64;
    #[cfg(target_arch = "x86_64")]
    let offset = 128u64.checked_add(min_reserve)?;
    #[cfg(not(target_arch = "x86_64"))]
    let offset = min_reserve;
    let addr = sp.checked_sub(offset)? & !0xFu64;
    if addr < 0x10000 { None } else { Some(addr) }
}

fn set_syscall_arg(tid: libc::pid_t, arg_index: usize, value: u64) -> bool {
    let Some(mut regs) = read_raw_regs(tid) else {
        return false;
    };
    #[cfg(target_arch = "x86_64")]
    {
        match arg_index {
            0 => regs.rdi = value,
            1 => regs.rsi = value,
            2 => regs.rdx = value,
            3 => regs.r10 = value,
            4 => regs.r8 = value,
            5 => regs.r9 = value,
            _ => return false,
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if arg_index >= 6 {
            return false;
        }
        regs.regs[arg_index] = value;
    }
    write_raw_regs(tid, &mut regs)
}

/// Cancels the in-flight syscall at `PTRACE_EVENT_SECCOMP` entry by setting syscall nr to `-1`.
/// Must be paired with `PTRACE_SYSCALL` and `set_syscall_return` at syscall-exit.
#[cfg(target_arch = "x86_64")]
fn skip_syscall(tid: libc::pid_t) -> bool {
    let Some(mut regs) = read_raw_regs(tid) else {
        return false;
    };
    regs.orig_rax = (-1i64) as u64;
    write_raw_regs(tid, &mut regs)
}

/// Cancels the in-flight syscall at `PTRACE_EVENT_SECCOMP` entry on `aarch64` via
/// `PTRACE_SETREGSET(NT_ARM_SYSTEM_CALL)` with `-1`.
#[cfg(target_arch = "aarch64")]
fn skip_syscall(tid: libc::pid_t) -> bool {
    let mut syscall_nr: libc::c_int = -1;
    let mut iov = libc::iovec {
        iov_base: (&raw mut syscall_nr).cast::<libc::c_void>(),
        iov_len: mem::size_of::<libc::c_int>(),
    };
    // SAFETY: `NT_ARM_SYSTEM_CALL` takes a `c_int` syscall number; `-1` skips the syscall.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_SETREGSET,
            tid,
            NT_ARM_SYSTEM_CALL as *mut libc::c_void,
            (&raw mut iov).cast::<libc::c_void>(),
        )
    };
    rc == 0
}

/// Reads the syscall return register (`rax` on `x86_64`, `x0` on `aarch64`) at syscall-exit.
fn read_syscall_return(tid: libc::pid_t) -> Option<i64> {
    let regs = read_raw_regs(tid)?;
    #[cfg(target_arch = "x86_64")]
    {
        Some(regs.rax as i64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some(regs.regs[0] as i64)
    }
}

/// Sets the syscall return register (`rax` on `x86_64`, `x0` on `aarch64`) at syscall-exit.
fn set_syscall_return(tid: libc::pid_t, ret: i64) -> bool {
    let Some(mut regs) = read_raw_regs(tid) else {
        return false;
    };
    #[cfg(target_arch = "x86_64")]
    {
        regs.rax = ret as u64;
    }
    #[cfg(target_arch = "aarch64")]
    {
        regs.regs[0] = ret as u64;
    }
    write_raw_regs(tid, &mut regs)
}

struct BridgeEntry {
    port: u16,
    last_used_ms: Arc<AtomicU64>,
    active_sessions: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

struct SessionGuard(Arc<AtomicUsize>);

impl SessionGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn is_transient_accept_or_recv_err(err: &std::io::Error) -> bool {
    !matches!(
        err.raw_os_error(),
        Some(libc::EBADF | libc::EINVAL | libc::ENOTSOCK | libc::EOPNOTSUPP)
    )
}

fn elapsed_ms(epoch: Instant) -> u64 {
    epoch.elapsed().as_millis().min(u64::MAX as u128) as u64
}

fn sweep_map(
    map: &mut HashMap<(SocketAddr, bool), BridgeEntry>,
    now_ms: u64,
    ttl_ms: u64,
) -> usize {
    let mut evicted = 0usize;
    map.retain(|_, entry| {
        let last = entry.last_used_ms.load(Ordering::Relaxed);
        let is_idle = now_ms.saturating_sub(last) >= ttl_ms;
        if is_idle || entry.task.is_finished() {
            entry.task.abort();
            evicted += 1;
            false
        } else {
            true
        }
    });
    evicted
}

fn evict_if_full(
    map: &mut HashMap<(SocketAddr, bool), BridgeEntry>,
    now_ms: u64,
    ttl_ms: u64,
    grace_ms: u64,
    max_entries: usize,
) {
    if map.len() < max_entries {
        return;
    }
    sweep_map(map, now_ms, ttl_ms);
    while map.len() >= max_entries {
        let oldest_key = map
            .iter()
            .filter(|(_, entry)| {
                let last = entry.last_used_ms.load(Ordering::Relaxed);
                let within_grace = now_ms.saturating_sub(last) < grace_ms;
                let has_active_sessions = entry.active_sessions.load(Ordering::Relaxed) > 0;
                !within_grace && !has_active_sessions
            })
            .min_by_key(|(_, entry)| entry.last_used_ms.load(Ordering::Relaxed))
            .map(|(&k, _)| k);
        let Some(key) = oldest_key else {
            break;
        };
        if let Some(removed) = map.remove(&key) {
            removed.task.abort();
        }
    }
}

/// Maps intercepted remote `SocketAddr` targets to local loopback TCP/UDP bridge ports,
/// with idle-TTL eviction and bounded entry capacity to prevent FD and task leaks.
struct BridgeRegistry {
    handle: Handle,
    chain: Arc<ProxyChain>,
    fake_ips: Arc<FakeIpTable>,
    tcp_dns_sem: Arc<Semaphore>,
    epoch: Instant,
    idle_ttl: Duration,
    evict_grace: Duration,
    max_entries: usize,
    tcp_map: Mutex<HashMap<(SocketAddr, bool), BridgeEntry>>,
    udp_map: Mutex<HashMap<(SocketAddr, bool), BridgeEntry>>,
    sweeper: Mutex<Option<JoinHandle<()>>>,
}

impl BridgeRegistry {
    fn new(handle: Handle, chain: Arc<ProxyChain>, fake_ips: Arc<FakeIpTable>) -> Arc<Self> {
        Self::with_limits(
            handle,
            chain,
            fake_ips,
            BRIDGE_IDLE_TTL,
            BRIDGE_SWEEP_INTERVAL,
            BRIDGE_EVICT_GRACE,
            BRIDGE_MAX_ENTRIES,
        )
    }

    fn with_limits(
        handle: Handle,
        chain: Arc<ProxyChain>,
        fake_ips: Arc<FakeIpTable>,
        idle_ttl: Duration,
        sweep_interval: Duration,
        evict_grace: Duration,
        max_entries: usize,
    ) -> Arc<Self> {
        let registry = Arc::new(Self {
            handle: handle.clone(),
            chain,
            fake_ips,
            tcp_dns_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_DNS)),
            epoch: Instant::now(),
            idle_ttl,
            evict_grace,
            max_entries: max_entries.max(1),
            tcp_map: Mutex::new(HashMap::new()),
            udp_map: Mutex::new(HashMap::new()),
            sweeper: Mutex::new(None),
        });

        let weak = Arc::downgrade(&registry);
        let sweeper_handle = handle.spawn(async move {
            let mut interval = tokio::time::interval(sweep_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Consume the immediate first tick so we wait a full sweep interval first.
            interval.tick().await;
            loop {
                interval.tick().await;
                let Some(reg) = weak.upgrade() else {
                    break;
                };
                reg.sweep_idle();
            }
        });
        *registry.sweeper.lock() = Some(sweeper_handle);
        registry
    }

    fn now_ms(&self) -> u64 {
        elapsed_ms(self.epoch)
    }

    fn ttl_ms(&self) -> u64 {
        self.idle_ttl.as_millis().min(u64::MAX as u128) as u64
    }

    fn grace_ms(&self) -> u64 {
        self.evict_grace.as_millis().min(u64::MAX as u128) as u64
    }

    fn sweep_idle(&self) {
        let now_ms = self.now_ms();
        let ttl_ms = self.ttl_ms();
        let tcp_evicted = sweep_map(&mut self.tcp_map.lock(), now_ms, ttl_ms);
        let udp_evicted = sweep_map(&mut self.udp_map.lock(), now_ms, ttl_ms);
        if tcp_evicted > 0 || udp_evicted > 0 {
            debug!(
                "ptrace BridgeRegistry swept {tcp_evicted} idle TCP and {udp_evicted} idle UDP listeners"
            );
        }
    }

    fn get_or_spawn_tcp(self: &Arc<Self>, dst: SocketAddr, is_v6: bool) -> Result<u16> {
        let now_ms = self.now_ms();
        {
            let mut map = self.tcp_map.lock();
            if let Some(entry) = map.get(&(dst, is_v6)) {
                if !entry.task.is_finished() {
                    entry.last_used_ms.store(now_ms, Ordering::Relaxed);
                    return Ok(entry.port);
                }
                if let Some(dead) = map.remove(&(dst, is_v6)) {
                    dead.task.abort();
                }
            }
        }

        let bind_addr = if is_v6 { "[::1]:0" } else { "127.0.0.1:0" };
        let std_listener = std::net::TcpListener::bind(bind_addr)?;
        std_listener.set_nonblocking(true)?;
        let port = std_listener.local_addr()?.port();

        let chain = Arc::clone(&self.chain);
        let fake_ips = Arc::clone(&self.fake_ips);
        let tcp_dns_sem = Arc::clone(&self.tcp_dns_sem);
        let epoch = self.epoch;
        let last_used_ms = Arc::new(AtomicU64::new(now_ms));
        let task_last_used = Arc::clone(&last_used_ms);
        let active_sessions = Arc::new(AtomicUsize::new(0));

        let task = self.handle.spawn(async move {
            let Ok(listener) = TcpListener::from_std(std_listener) else {
                return;
            };
            let local_addr = listener.local_addr().ok();
            // SAFETY: geteuid() is always safe and has no preconditions.
            let expected_uid = unsafe { libc::geteuid() };
            loop {
                let (mut client, peer_addr) = match listener.accept().await {
                    Ok(conn) => conn,
                    Err(e) => {
                        if !is_transient_accept_or_recv_err(&e) {
                            break;
                        }
                        debug!("ptrace TCP bridge accept transient error: {e}");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                if let Some(local) = local_addr
                    && !verify_loopback_peer_uid(local, peer_addr, expected_uid, false)
                {
                    warn!(
                        "ptrace TCP bridge rejected unauthorized local peer {peer_addr} (UID mismatch)"
                    );
                    continue;
                }
                task_last_used.store(elapsed_ms(epoch), Ordering::Relaxed);
                let _ = client.set_nodelay(true);
                let chain = Arc::clone(&chain);
                let fake_ips = Arc::clone(&fake_ips);
                let tcp_dns_sem = Arc::clone(&tcp_dns_sem);
                tokio::spawn(async move {
                    if dst.port() == 53 {
                        handle_tcp_dns_bridge(client, chain, fake_ips, tcp_dns_sem).await;
                        return;
                    }
                    chain.stats().inc_tcp();
                    let target = fake_ips.resolve_target(dst);
                    trace!("ptrace TCP bridge -> {target}");
                    match chain.dial_tcp(&target).await {
                        Ok(mut upstream) => {
                            if let Ok((tx, rx)) = tokio::io::copy_bidirectional_with_sizes(
                                &mut client,
                                &mut upstream,
                                COPY_BUF_SIZE,
                                COPY_BUF_SIZE,
                            )
                            .await
                            {
                                chain.stats().add_tx(tx);
                                chain.stats().add_rx(rx);
                            }
                        }
                        Err(e) => {
                            debug!("ptrace TCP dial({target}) failed: {e}");
                        }
                    }
                    chain.stats().dec_tcp_active();
                });
            }
        });

        let mut map = self.tcp_map.lock();
        evict_if_full(
            &mut map,
            self.now_ms(),
            self.ttl_ms(),
            self.grace_ms(),
            self.max_entries,
        );
        if let Some(old) = map.insert(
            (dst, is_v6),
            BridgeEntry {
                port,
                last_used_ms,
                active_sessions,
                task,
            },
        ) {
            old.task.abort();
        }
        Ok(port)
    }

    fn get_or_spawn_udp(self: &Arc<Self>, dst: SocketAddr, is_v6: bool) -> Result<u16> {
        let now_ms = self.now_ms();
        {
            let mut map = self.udp_map.lock();
            if let Some(entry) = map.get(&(dst, is_v6)) {
                if !entry.task.is_finished() {
                    entry.last_used_ms.store(now_ms, Ordering::Relaxed);
                    return Ok(entry.port);
                }
                if let Some(dead) = map.remove(&(dst, is_v6)) {
                    dead.task.abort();
                }
            }
        }

        let bind_addr = if is_v6 { "[::1]:0" } else { "127.0.0.1:0" };
        let std_sock = std::net::UdpSocket::bind(bind_addr)?;
        std_sock.set_nonblocking(true)?;
        let port = std_sock.local_addr()?.port();

        let chain = Arc::clone(&self.chain);
        let fake_ips = Arc::clone(&self.fake_ips);
        let epoch = self.epoch;
        let last_used_ms = Arc::new(AtomicU64::new(now_ms));
        let task_last_used = Arc::clone(&last_used_ms);
        let active_sessions = Arc::new(AtomicUsize::new(0));
        let task_active_sessions = Arc::clone(&active_sessions);

        let task = self.handle.spawn(async move {
            let Ok(sock) = UdpSocket::from_std(std_sock).map(Arc::new) else {
                return;
            };
            let local_addr = sock.local_addr().ok();
            // SAFETY: geteuid() is always safe and has no preconditions.
            let expected_uid = unsafe { libc::geteuid() };
            let mut sessions: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
            let mut buf = vec![0u8; 65_535];
            loop {
                let (n, client_addr) = match sock.recv_from(&mut buf).await {
                    Ok(pkt) => pkt,
                    Err(e) => {
                        if !is_transient_accept_or_recv_err(&e) {
                            break;
                        }
                        debug!("ptrace UDP bridge recv_from transient error: {e}");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                if !sessions.contains_key(&client_addr)
                    && let Some(local) = local_addr
                    && !verify_loopback_peer_uid(local, client_addr, expected_uid, true)
                {
                    warn!(
                        "ptrace UDP bridge rejected unauthorized local peer {client_addr} (UID mismatch)"
                    );
                    continue;
                }
                task_last_used.store(elapsed_ms(epoch), Ordering::Relaxed);
                let payload = buf[..n].to_vec();
                if dst.port() == 53 {
                    let sock_clone = Arc::clone(&sock);
                    let chain = Arc::clone(&chain);
                    let fake_ips = Arc::clone(&fake_ips);
                    let reply_last_used = Arc::clone(&task_last_used);
                    tokio::spawn(async move {
                        if let Ok(resp) = dns::handle_dns_query(&payload, &chain, &fake_ips).await {
                            reply_last_used.store(elapsed_ms(epoch), Ordering::Relaxed);
                            let _ = sock_clone.send_to(&resp, client_addr).await;
                        }
                    });
                    continue;
                }

                sessions.retain(|_, tx| !tx.is_closed());
                if let Some(tx) = sessions.get(&client_addr) {
                    match tx.try_send(payload) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                        Err(mpsc::error::TrySendError::Closed(returned)) => {
                            let (ntx, nrx) = mpsc::channel::<Vec<u8>>(64);
                            let _ = ntx.try_send(returned);
                            sessions.insert(client_addr, ntx);
                            spawn_ptrace_udp_session(
                                UdpSessionContext {
                                    local_sock: Arc::clone(&sock),
                                    client_addr,
                                    dst,
                                    chain: Arc::clone(&chain),
                                    fake_ips: Arc::clone(&fake_ips),
                                    last_used_ms: Arc::clone(&task_last_used),
                                    epoch,
                                    active_sessions: Arc::clone(&task_active_sessions),
                                },
                                nrx,
                            );
                            continue;
                        }
                    }
                }
                let (ntx, nrx) = mpsc::channel::<Vec<u8>>(64);
                let _ = ntx.try_send(payload);
                sessions.insert(client_addr, ntx);
                spawn_ptrace_udp_session(
                    UdpSessionContext {
                        local_sock: Arc::clone(&sock),
                        client_addr,
                        dst,
                        chain: Arc::clone(&chain),
                        fake_ips: Arc::clone(&fake_ips),
                        last_used_ms: Arc::clone(&task_last_used),
                        epoch,
                        active_sessions: Arc::clone(&task_active_sessions),
                    },
                    nrx,
                );
            }
        });

        let mut map = self.udp_map.lock();
        evict_if_full(
            &mut map,
            self.now_ms(),
            self.ttl_ms(),
            self.grace_ms(),
            self.max_entries,
        );
        if let Some(old) = map.insert(
            (dst, is_v6),
            BridgeEntry {
                port,
                last_used_ms,
                active_sessions,
                task,
            },
        ) {
            old.task.abort();
        }
        Ok(port)
    }
}

impl Drop for BridgeRegistry {
    fn drop(&mut self) {
        if let Some(handle) = self.sweeper.get_mut().take() {
            handle.abort();
        }
        for (_, entry) in self.tcp_map.get_mut().drain() {
            entry.task.abort();
        }
        for (_, entry) in self.udp_map.get_mut().drain() {
            entry.task.abort();
        }
    }
}

async fn handle_tcp_dns_bridge(
    mut client: TcpStream,
    chain: Arc<ProxyChain>,
    fake_ips: Arc<FakeIpTable>,
    sem: Arc<Semaphore>,
) {
    let Ok(Ok(_permit)) = tokio::time::timeout(TCP_DNS_TIMEOUT, sem.acquire()).await else {
        return;
    };
    let mut len_buf = [0u8; 2];
    while matches!(
        tokio::time::timeout(TCP_DNS_TIMEOUT, client.read_exact(&mut len_buf)).await,
        Ok(Ok(_))
    ) {
        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        let mut query = vec![0u8; msg_len];
        if !matches!(
            tokio::time::timeout(TCP_DNS_TIMEOUT, client.read_exact(&mut query)).await,
            Ok(Ok(_))
        ) {
            break;
        }
        let Ok(Ok(resp)) = tokio::time::timeout(
            TCP_DNS_TIMEOUT,
            dns::handle_dns_query(&query, &chain, &fake_ips),
        )
        .await
        else {
            break;
        };
        let Ok(rlen) = u16::try_from(resp.len()) else {
            break;
        };
        if !matches!(
            tokio::time::timeout(TCP_DNS_TIMEOUT, client.write_all(&rlen.to_be_bytes())).await,
            Ok(Ok(_))
        ) || !matches!(
            tokio::time::timeout(TCP_DNS_TIMEOUT, client.write_all(&resp)).await,
            Ok(Ok(_))
        ) {
            break;
        }
    }
}

struct UdpSessionContext {
    local_sock: Arc<UdpSocket>,
    client_addr: SocketAddr,
    dst: SocketAddr,
    chain: Arc<ProxyChain>,
    fake_ips: Arc<FakeIpTable>,
    last_used_ms: Arc<AtomicU64>,
    epoch: Instant,
    active_sessions: Arc<AtomicUsize>,
}

fn spawn_ptrace_udp_session(ctx: UdpSessionContext, mut rx: mpsc::Receiver<Vec<u8>>) {
    tokio::spawn(async move {
        let UdpSessionContext {
            local_sock,
            client_addr,
            dst,
            chain,
            fake_ips,
            last_used_ms,
            epoch,
            active_sessions,
        } = ctx;
        let _guard = SessionGuard::new(active_sessions);
        chain.stats().inc_udp_session();
        let target = fake_ips.resolve_target(dst);
        let Ok(relay) = chain.dial_udp_associate().await else {
            debug!("ptrace UDP ASSOCIATE failed for {target}");
            return;
        };

        let mut rbuf = vec![0u8; 65_535];
        loop {
            tokio::select! {
                pkt = rx.recv() => {
                    let Some(data) = pkt else { break; };
                    last_used_ms.store(elapsed_ms(epoch), Ordering::Relaxed);
                    chain.stats().add_tx(data.len() as u64);
                    if relay.send_to(&target, &data).await.is_err() {
                        break;
                    }
                }
                res = tokio::time::timeout(UDP_SESSION_IDLE, relay.recv_from(&mut rbuf)) => {
                    match res {
                        Ok(Ok((_, rn))) => {
                            last_used_ms.store(elapsed_ms(epoch), Ordering::Relaxed);
                            chain.stats().add_rx(rn as u64);
                            let _ = local_sock.send_to(&rbuf[..rn], client_addr).await;
                        }
                        _ => break,
                    }
                }
            }
        }
    });
}

struct PendingRestore {
    addr_ptr: u64,
    original_bytes: Vec<u8>,
}

enum PendingExitAction {
    RestoreMemory(Vec<PendingRestore>),
    RestoreArg { arg_index: usize, orig_value: u64 },
    SetReturnValue(i64),
    RecordSocket { is_inet_dgram: bool },
}

enum SocketProbeResult {
    Known(bool),
    Unsupported(libc::c_int),
    TransientError,
}

/// Bounded `tid -> tgid` cache and `pidfd_getfd` capability tracker with automatic
/// eviction on thread exit / `exec` and graceful fallback on `ENOSYS`/`EPERM`/`EACCES`.
///
/// Note: `(tgid, fd) -> SO_TYPE` is intentionally NOT cached across `connect()` calls
/// because `SYS_close` is untraced by seccomp-BPF and the kernel immediately reuses
/// closed fd numbers (e.g., a short-lived UDP DNS socket closed before a TCP `connect()`).
struct SocketTypeCache {
    tid_to_tgid: HashMap<libc::pid_t, libc::pid_t>,
    tracked_dgram_fds: HashSet<(libc::pid_t, libc::c_int)>,
    pidfd_getfd_unavailable: bool,
    max_entries: usize,
}

impl SocketTypeCache {
    fn new() -> Self {
        Self::with_max_entries(MAX_SOCKET_TYPE_CACHE_ENTRIES)
    }

    fn with_max_entries(max_entries: usize) -> Self {
        Self {
            tid_to_tgid: HashMap::new(),
            tracked_dgram_fds: HashSet::new(),
            pidfd_getfd_unavailable: false,
            max_entries: max_entries.max(1),
        }
    }

    fn has_tracked_dgram_fds(&self) -> bool {
        !self.tracked_dgram_fds.is_empty()
    }

    fn record_socket(&mut self, tid: libc::pid_t, fd: libc::c_int, is_inet_dgram: bool) {
        let tgid = self.resolve_tgid_cached(tid);
        if is_inet_dgram {
            if self.tracked_dgram_fds.len() >= self.max_entries {
                self.tracked_dgram_fds.clear();
            }
            self.tracked_dgram_fds.insert((tgid, fd));
        } else {
            self.tracked_dgram_fds.remove(&(tgid, fd));
        }
    }

    fn resolve_tgid_cached(&mut self, tid: libc::pid_t) -> libc::pid_t {
        if let Some(&tgid) = self.tid_to_tgid.get(&tid) {
            return tgid;
        }
        let tgid = resolve_tgid(tid);
        if self.tid_to_tgid.len() >= self.max_entries {
            self.tid_to_tgid.clear();
        }
        self.tid_to_tgid.insert(tid, tgid);
        tgid
    }

    fn is_dgram(&mut self, tid: libc::pid_t, fd: libc::c_int) -> bool {
        self.is_dgram_with_probe(tid, fd, probe_socket_dgram)
    }

    fn is_dgram_with_probe<F>(&mut self, tid: libc::pid_t, fd: libc::c_int, probe: F) -> bool
    where
        F: FnOnce(libc::pid_t, libc::pid_t, libc::c_int) -> SocketProbeResult,
    {
        let tgid = self.resolve_tgid_cached(tid);
        if self.pidfd_getfd_unavailable {
            return self.tracked_dgram_fds.contains(&(tgid, fd))
                || probe_socket_dgram_proc(tgid, fd);
        }

        match probe(tid, tgid, fd) {
            SocketProbeResult::Known(is_dgram) => is_dgram,
            SocketProbeResult::Unsupported(errno) => {
                warn!(
                    "pidfd_getfd unavailable (errno={errno}); falling back to tracked SYS_socket + /proc/<tgid>/net/udp{{,6}} lookup"
                );
                self.pidfd_getfd_unavailable = true;
                self.tracked_dgram_fds.contains(&(tgid, fd)) || probe_socket_dgram_proc(tgid, fd)
            }
            SocketProbeResult::TransientError => false,
        }
    }

    fn evict_tid(&mut self, tid: libc::pid_t) {
        self.tid_to_tgid.remove(&tid);
    }

    fn evict_tgid_for_tid(&mut self, tid: libc::pid_t) {
        let tgid = self.tid_to_tgid.remove(&tid).unwrap_or(tid);
        self.tracked_dgram_fds.retain(|&(t, _)| t != tgid);
    }
}

/// Writes a static message to stderr using only async-signal-safe `libc::write`.
///
/// # Safety
/// Safe to call in a post-`fork()` child before `execvp()`.
unsafe fn write_child_stderr(msg: &[u8]) {
    let mut offset = 0usize;
    while offset < msg.len() {
        // SAFETY: `msg[offset..]` is a valid static byte slice.
        let n = unsafe {
            libc::write(
                libc::STDERR_FILENO,
                msg[offset..].as_ptr().cast::<libc::c_void>(),
                msg.len() - offset,
            )
        };
        if n <= 0 {
            break;
        }
        offset += n as usize;
    }
}

fn ptrace_resume(tid: libc::pid_t, use_syscall: bool, sig: libc::c_int) {
    let req = if use_syscall {
        libc::PTRACE_SYSCALL
    } else {
        libc::PTRACE_CONT
    };
    // SAFETY: resuming stopped tracee `tid` with `PTRACE_CONT` or `PTRACE_SYSCALL`.
    let rc = unsafe {
        libc::ptrace(
            req,
            tid,
            ptr::null_mut::<libc::c_void>(),
            sig as usize as *mut libc::c_void,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            warn!(
                "ptrace resume failed for tid={tid} (use_syscall={use_syscall}, sig={sig}): {err}"
            );
        }
    }
}

/// Runs a command under `ptrace` + `seccomp-BPF` syscall interception (x86_64 & aarch64).
pub fn run(command: &[String], chain: Arc<ProxyChain>, fake_ips: Arc<FakeIpTable>) -> Result<i32> {
    if command.is_empty() {
        return Err(RustyError::Config(
            "no target command specified".to_string(),
        ));
    }

    let c_args: Vec<CString> = command
        .iter()
        .map(|s| {
            CString::new(s.as_str()).map_err(|_| {
                RustyError::Config(format!("command argument contains NUL byte: '{s}'"))
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut argv: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    argv.push(ptr::null());

    // SAFETY: getpid() is always safe.
    let parent_pid = unsafe { libc::getpid() };

    // SAFETY: single-threaded process before Tokio runtime creation.
    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        return Err(RustyError::Ptrace(format!(
            "fork() failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    if child_pid == 0 {
        // SAFETY: tracee setup in freshly forked child using only async-signal-safe calls.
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
            if libc::ptrace(
                libc::PTRACE_TRACEME,
                0,
                ptr::null_mut::<libc::c_void>(),
                ptr::null_mut::<libc::c_void>(),
            ) != 0
            {
                write_child_stderr(b"[rustychains] PTRACE_TRACEME failed\n");
                libc::_exit(126);
            }
            if install_seccomp_trace_filter().is_err() {
                write_child_stderr(b"[rustychains] seccomp-BPF setup failed\n");
                libc::_exit(126);
            }
            libc::raise(libc::SIGSTOP);

            libc::execvp(c_args[0].as_ptr(), argv.as_ptr());
            write_child_stderr(b"[rustychains] execvp failed\n");
            libc::_exit(126);
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| RustyError::Ptrace(format!("failed to build Tokio runtime: {e}")))?;
    let registry = BridgeRegistry::new(rt.handle().clone(), Arc::clone(&chain), fake_ips);

    let mut status: libc::c_int = 0;
    let wait_rc = loop {
        // SAFETY: waiting on our newly forked tracee child; retry on EINTR.
        let rc = unsafe { libc::waitpid(child_pid, &raw mut status, 0) };
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break rc;
    };
    if wait_rc < 0 {
        return Err(RustyError::Ptrace(format!(
            "initial waitpid failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if !libc::WIFSTOPPED(status) {
        return Err(RustyError::Ptrace(format!(
            "tracee did not stop on initial waitpid (status={status:#x})"
        )));
    }

    let opts = libc::PTRACE_O_TRACESYSGOOD
        | libc::PTRACE_O_TRACECLONE
        | libc::PTRACE_O_TRACEFORK
        | libc::PTRACE_O_TRACEVFORK
        | libc::PTRACE_O_TRACEEXEC
        | PTRACE_O_TRACESECCOMP
        | PTRACE_O_EXITKILL;
    // SAFETY: setting ptrace options on stopped tracee with full pointer-width variadic args.
    if unsafe {
        libc::ptrace(
            libc::PTRACE_SETOPTIONS,
            child_pid,
            ptr::null_mut::<libc::c_void>(),
            opts as usize as *mut libc::c_void,
        )
    } != 0
    {
        return Err(RustyError::Ptrace(format!(
            "PTRACE_SETOPTIONS failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    ptrace_resume(child_pid, false, 0);

    let mut pending_exits: HashMap<libc::pid_t, PendingExitAction> = HashMap::new();
    let mut socket_cache = SocketTypeCache::new();
    let mut seen_tids: HashSet<libc::pid_t> = HashSet::new();
    seen_tids.insert(child_pid);
    let mut root_exit_code: Option<i32> = None;

    loop {
        let mut wstatus: libc::c_int = 0;
        // SAFETY: wait for any traced thread/child across the process tree.
        let tid = unsafe { libc::waitpid(-1, &raw mut wstatus, libc::__WALL) };
        if tid < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::ECHILD) {
                break;
            }
            return Err(RustyError::Ptrace(format!("waitpid failed: {err}")));
        }

        if libc::WIFEXITED(wstatus) {
            pending_exits.remove(&tid);
            seen_tids.remove(&tid);
            socket_cache.evict_tid(tid);
            if tid == child_pid {
                root_exit_code = Some(libc::WEXITSTATUS(wstatus));
            }
            continue;
        }
        if libc::WIFSIGNALED(wstatus) {
            pending_exits.remove(&tid);
            seen_tids.remove(&tid);
            socket_cache.evict_tid(tid);
            if tid == child_pid {
                root_exit_code = Some(128 + libc::WTERMSIG(wstatus));
            }
            continue;
        }

        if !libc::WIFSTOPPED(wstatus) {
            continue;
        }

        let sig = libc::WSTOPSIG(wstatus);
        let event = (wstatus >> 16) & 0xFFFF;

        if sig == libc::SIGTRAP && event == PTRACE_EVENT_SECCOMP {
            let need_exit_trap = handle_seccomp_stop(
                tid,
                &registry,
                &chain,
                &mut pending_exits,
                &mut socket_cache,
            );
            ptrace_resume(tid, need_exit_trap, 0);
        } else if sig == (libc::SIGTRAP | 0x80) {
            if let Some(action) = pending_exits.remove(&tid) {
                match action {
                    PendingExitAction::RestoreMemory(restores) => {
                        for restore in restores {
                            if let Err(e) =
                                write_tracee_mem(tid, restore.addr_ptr, &restore.original_bytes)
                            {
                                debug!("failed to restore tracee sockaddr for tid={tid}: {e}");
                            }
                        }
                    }
                    PendingExitAction::RestoreArg {
                        arg_index,
                        orig_value,
                    } => {
                        if !set_syscall_arg(tid, arg_index, orig_value) {
                            debug!("failed to restore syscall arg[{arg_index}] for tid={tid}");
                        }
                    }
                    PendingExitAction::SetReturnValue(ret) => {
                        if !set_syscall_return(tid, ret) {
                            debug!("failed to inject syscall return {ret} for tid={tid}");
                        }
                    }
                    PendingExitAction::RecordSocket { is_inet_dgram } => {
                        if let Some(ret) = read_syscall_return(tid)
                            && ret >= 0
                            && ret <= i64::from(libc::c_int::MAX)
                        {
                            socket_cache.record_socket(tid, ret as libc::c_int, is_inet_dgram);
                        }
                    }
                }
            }
            ptrace_resume(tid, false, 0);
        } else if sig == libc::SIGTRAP && event != 0 {
            if event == libc::PTRACE_EVENT_EXEC {
                socket_cache.evict_tgid_for_tid(tid);
            }
            ptrace_resume(tid, pending_exits.contains_key(&tid), 0);
        } else if sig == libc::SIGSTOP && seen_tids.insert(tid) {
            ptrace_resume(tid, pending_exits.contains_key(&tid), 0);
        } else {
            seen_tids.insert(tid);
            let deliver_sig = if sig == libc::SIGTRAP { 0 } else { sig };
            ptrace_resume(tid, pending_exits.contains_key(&tid), deliver_sig);
        }
    }

    drop(registry);
    rt.shutdown_timeout(Duration::from_millis(200));
    Ok(root_exit_code.unwrap_or(0))
}

enum RedirectOutcome {
    Redirected(PendingRestore),
    RedirectedArg { arg_index: usize, orig_value: u64 },
    Passthrough,
    BlockedUnixDns,
    FailedClosed,
}

fn fail_syscall_with_errno(
    tid: libc::pid_t,
    errno: libc::c_int,
    pending_exits: &mut HashMap<libc::pid_t, PendingExitAction>,
) -> bool {
    if skip_syscall(tid) {
        pending_exits.insert(tid, PendingExitAction::SetReturnValue(-i64::from(errno)));
        true
    } else {
        false
    }
}

fn rollback_restores(tid: libc::pid_t, restores: Vec<PendingRestore>) {
    for restore in restores {
        if let Err(e) = write_tracee_mem(tid, restore.addr_ptr, &restore.original_bytes) {
            debug!("failed to roll back tracee sockaddr for tid={tid}: {e}");
        }
    }
}

fn apply_single_redirect(
    tid: libc::pid_t,
    outcome: RedirectOutcome,
    pending_exits: &mut HashMap<libc::pid_t, PendingExitAction>,
) -> bool {
    match outcome {
        RedirectOutcome::Redirected(restore) => {
            pending_exits.insert(tid, PendingExitAction::RestoreMemory(vec![restore]));
            true
        }
        RedirectOutcome::RedirectedArg {
            arg_index,
            orig_value,
        } => {
            pending_exits.insert(
                tid,
                PendingExitAction::RestoreArg {
                    arg_index,
                    orig_value,
                },
            );
            true
        }
        RedirectOutcome::Passthrough => false,
        RedirectOutcome::BlockedUnixDns => {
            fail_syscall_with_errno(tid, libc::ENOENT, pending_exits)
        }
        RedirectOutcome::FailedClosed => {
            fail_syscall_with_errno(tid, libc::ENETUNREACH, pending_exits)
        }
    }
}

fn handle_seccomp_stop(
    tid: libc::pid_t,
    registry: &Arc<BridgeRegistry>,
    chain: &Arc<ProxyChain>,
    pending_exits: &mut HashMap<libc::pid_t, PendingExitAction>,
    socket_cache: &mut SocketTypeCache,
) -> bool {
    let Some(regs) = read_syscall_regs(tid) else {
        return false;
    };

    match regs.nr {
        SYS_SOCKET => {
            let domain = regs.args[0] as libc::c_int;
            let sock_type = (regs.args[1] as libc::c_int) & 0xF;
            let is_inet_dgram =
                matches!(domain, libc::AF_INET | libc::AF_INET6) && sock_type == libc::SOCK_DGRAM;
            // Trap syscall-exit for INET/INET6 SOCK_DGRAM sockets (so kernels without
            // `pidfd_getfd`, e.g. Android 4.4, can recognize unbound UDP sockets on
            // `connect()`), and for other sockets only when clearing a previously tracked fd.
            if is_inet_dgram || socket_cache.has_tracked_dgram_fds() {
                pending_exits.insert(tid, PendingExitAction::RecordSocket { is_inet_dgram });
                return true;
            }
            false
        }
        SYS_CONNECT => {
            let fd = regs.args[0] as libc::c_int;
            let addr_ptr = regs.args[1];
            let addr_len = regs.args[2] as usize;
            if addr_ptr == 0 || !(3..=128).contains(&addr_len) {
                return false;
            }
            let Ok(orig_bytes) = read_tracee_mem(tid, addr_ptr, addr_len) else {
                return false;
            };

            // PORT-03: Block local DNS daemon Unix sockets with -ENOENT so libc/nss-resolve
            // falls back to UDP port 53 DNS, which ptrace intercepts.
            if let Some(sun_path) = parse_unix_sun_path(&orig_bytes) {
                if is_blocked_unix_dns_socket(sun_path) {
                    trace!("ptrace blocking AF_UNIX DNS socket '{sun_path}' with -ENOENT");
                    return fail_syscall_with_errno(tid, libc::ENOENT, pending_exits);
                }
                return false;
            }

            // PERF-02: Filter address family, loopback, and bypass CIDRs BEFORE querying
            // socket type via pidfd_getfd/getsockopt.
            let Some((dst, is_v6)) = parse_sockaddr(&orig_bytes) else {
                return false;
            };
            if is_loopback_ip(dst.ip()) && dst.port() != 53 {
                return false;
            }
            let target = registry.fake_ips.resolve_target(dst);
            if dst.port() != 53 && chain.should_bypass(&target) {
                chain.stats().inc_bypass();
                return false;
            }

            let is_udp = socket_cache.is_dgram(tid, fd);
            let outcome = rewrite_sockaddr_for_target(
                tid,
                addr_ptr,
                orig_bytes,
                dst,
                is_v6,
                is_udp,
                Some((regs.sp, 1)),
                registry,
            );
            apply_single_redirect(tid, outcome, pending_exits)
        }
        SYS_SENDTO => {
            let addr_ptr = regs.args[4];
            let addr_len = regs.args[5] as usize;
            if addr_ptr == 0 || !(3..=128).contains(&addr_len) {
                return false;
            }
            let is_udp = (regs.args[3] as libc::c_int & libc::MSG_FASTOPEN) == 0;
            let outcome = prepare_sockaddr_redirect(
                tid,
                addr_ptr,
                addr_len,
                is_udp,
                Some((regs.sp, 4)),
                registry,
                chain,
            );
            apply_single_redirect(tid, outcome, pending_exits)
        }
        SYS_SENDMSG => {
            let msghdr_ptr = regs.args[1];
            if msghdr_ptr == 0 {
                return false;
            }
            let Ok(hdr_bytes) = read_tracee_mem(tid, msghdr_ptr, mem::size_of::<libc::msghdr>())
            else {
                return false;
            };
            // SAFETY: `hdr_bytes` has exact size of `libc::msghdr`.
            let hdr: libc::msghdr = unsafe { ptr::read_unaligned(hdr_bytes.as_ptr().cast()) };
            let name_ptr = hdr.msg_name as u64;
            let name_len = hdr.msg_namelen as usize;
            if name_ptr == 0 || !(3..=128).contains(&name_len) {
                return false;
            }
            let is_udp = (regs.args[2] as libc::c_int & libc::MSG_FASTOPEN) == 0;
            let outcome =
                prepare_sockaddr_redirect(tid, name_ptr, name_len, is_udp, None, registry, chain);
            apply_single_redirect(tid, outcome, pending_exits)
        }
        SYS_SENDMMSG => {
            let msgvec_ptr = regs.args[1];
            let vlen = (regs.args[2] as usize).min(MAX_SENDMMSG_VLEN);
            if msgvec_ptr == 0 || vlen == 0 {
                return false;
            }
            let is_udp = (regs.args[3] as libc::c_int & libc::MSG_FASTOPEN) == 0;
            let entry_size = mem::size_of::<libc::mmsghdr>();
            let Some(total_bytes) = entry_size.checked_mul(vlen) else {
                return false;
            };
            let Ok(vec_bytes) = read_tracee_mem(tid, msgvec_ptr, total_bytes) else {
                return false;
            };

            let mut restores = Vec::new();
            let mut rewritten_ptrs = HashSet::new();
            for i in 0..vlen {
                let offset = i * entry_size;
                // SAFETY: `vec_bytes` has exact length `vlen * size_of::<libc::mmsghdr>()`, so
                // `offset + entry_size <= vec_bytes.len()`.
                let mhdr: libc::mmsghdr =
                    unsafe { ptr::read_unaligned(vec_bytes.as_ptr().add(offset).cast()) };
                let name_ptr = mhdr.msg_hdr.msg_name as u64;
                let name_len = mhdr.msg_hdr.msg_namelen as usize;
                if name_ptr == 0 || !(3..=128).contains(&name_len) {
                    continue;
                }
                if !rewritten_ptrs.insert(name_ptr) {
                    continue;
                }
                match prepare_sockaddr_redirect(
                    tid, name_ptr, name_len, is_udp, None, registry, chain,
                ) {
                    RedirectOutcome::Redirected(restore) => restores.push(restore),
                    RedirectOutcome::RedirectedArg { .. } | RedirectOutcome::Passthrough => {}
                    RedirectOutcome::BlockedUnixDns => {
                        rollback_restores(tid, restores);
                        return fail_syscall_with_errno(tid, libc::ENOENT, pending_exits);
                    }
                    RedirectOutcome::FailedClosed => {
                        rollback_restores(tid, restores);
                        return fail_syscall_with_errno(tid, libc::ENETUNREACH, pending_exits);
                    }
                }
            }

            if restores.is_empty() {
                false
            } else {
                pending_exits.insert(tid, PendingExitAction::RestoreMemory(restores));
                true
            }
        }
        _ => false,
    }
}

fn prepare_sockaddr_redirect(
    tid: libc::pid_t,
    addr_ptr: u64,
    addr_len: usize,
    is_udp: bool,
    scratch_arg: Option<(u64, usize)>,
    registry: &Arc<BridgeRegistry>,
    chain: &Arc<ProxyChain>,
) -> RedirectOutcome {
    let Ok(orig_bytes) = read_tracee_mem(tid, addr_ptr, addr_len) else {
        return RedirectOutcome::Passthrough;
    };
    if let Some(sun_path) = parse_unix_sun_path(&orig_bytes) {
        return if is_blocked_unix_dns_socket(sun_path) {
            trace!("ptrace blocking AF_UNIX DNS socket '{sun_path}' with -ENOENT");
            RedirectOutcome::BlockedUnixDns
        } else {
            RedirectOutcome::Passthrough
        };
    }
    let Some((dst, is_v6)) = parse_sockaddr(&orig_bytes) else {
        return RedirectOutcome::Passthrough;
    };

    if is_loopback_ip(dst.ip()) && dst.port() != 53 {
        return RedirectOutcome::Passthrough;
    }

    let target = registry.fake_ips.resolve_target(dst);
    if dst.port() != 53 && chain.should_bypass(&target) {
        chain.stats().inc_bypass();
        return RedirectOutcome::Passthrough;
    }

    rewrite_sockaddr_for_target(
        tid,
        addr_ptr,
        orig_bytes,
        dst,
        is_v6,
        is_udp,
        scratch_arg,
        registry,
    )
}

#[allow(clippy::too_many_arguments)]
fn rewrite_sockaddr_for_target(
    tid: libc::pid_t,
    addr_ptr: u64,
    orig_bytes: Vec<u8>,
    dst: SocketAddr,
    is_v6: bool,
    is_udp: bool,
    scratch_arg: Option<(u64, usize)>,
    registry: &Arc<BridgeRegistry>,
) -> RedirectOutcome {
    let mapped_port = if is_udp {
        match registry.get_or_spawn_udp(dst, is_v6) {
            Ok(p) => p,
            Err(e) => {
                warn!("ptrace failed to spawn UDP bridge for {dst}: {e}");
                return RedirectOutcome::FailedClosed;
            }
        }
    } else {
        match registry.get_or_spawn_tcp(dst, is_v6) {
            Ok(p) => p,
            Err(e) => {
                warn!("ptrace failed to spawn TCP bridge for {dst}: {e}");
                return RedirectOutcome::FailedClosed;
            }
        }
    };

    let rewritten = build_loopback_sockaddr(is_v6, mapped_port, orig_bytes.len());

    // Prefer per-thread stack scratch memory (below the red zone) so sibling threads
    // sharing `addr_ptr` (or `.rodata` const sockaddrs) are never mutated in place.
    if let Some((sp, arg_index)) = scratch_arg
        && let Some(scratch_ptr) = compute_stack_scratch_addr(sp, rewritten.len())
        && write_tracee_mem(tid, scratch_ptr, &rewritten).is_ok()
        && set_syscall_arg(tid, arg_index, scratch_ptr)
    {
        return RedirectOutcome::RedirectedArg {
            arg_index,
            orig_value: addr_ptr,
        };
    }

    if let Err(e) = write_tracee_mem(tid, addr_ptr, &rewritten) {
        warn!("ptrace failed to rewrite sockaddr for {dst} (tid={tid}): {e}");
        if let Err(rb_err) = write_tracee_mem(tid, addr_ptr, &orig_bytes) {
            debug!("failed to roll back partial sockaddr write for tid={tid}: {rb_err}");
        }
        return RedirectOutcome::FailedClosed;
    }

    RedirectOutcome::Redirected(PendingRestore {
        addr_ptr,
        original_bytes: orig_bytes,
    })
}

fn format_proc_net_addr(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => {
            let ip_le = u32::from_ne_bytes(v4.ip().octets());
            format!("{ip_le:08X}:{:04X}", v4.port())
        }
        SocketAddr::V6(v6) => {
            let octets = v6.ip().octets();
            let mut hex = String::with_capacity(37);
            for chunk in octets.as_chunks::<4>().0 {
                let w = u32::from_ne_bytes(*chunk);
                let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{w:08X}"));
            }
            let _ = std::fmt::Write::write_fmt(&mut hex, format_args!(":{:04X}", v6.port()));
            hex
        }
    }
}

fn find_proc_net_peer_uid(
    proc_table: &str,
    client_addr: SocketAddr,
    bridge_addr: Option<SocketAddr>,
) -> Option<u32> {
    let want_local = format_proc_net_addr(client_addr);
    let want_remote = bridge_addr.map(format_proc_net_addr);
    for line in proc_table.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _sl = fields.next()?;
        let local = fields.next()?;
        let remote = fields.next()?;
        if !local.eq_ignore_ascii_case(&want_local) {
            continue;
        }
        if let Some(ref rem) = want_remote
            && !remote.eq_ignore_ascii_case(rem)
        {
            continue;
        }
        // Columns: sl(0) local(1) rem(2) st(3) tx_rx(4) tr_tm(5) retrnsmt(6) uid(7)
        if let Some(uid_str) = fields.nth(4)
            && let Ok(uid) = uid_str.parse::<u32>()
        {
            return Some(uid);
        }
    }
    None
}

fn verify_loopback_peer_uid(
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    expected_uid: u32,
    is_udp: bool,
) -> bool {
    let path = match (is_udp, peer_addr.is_ipv6()) {
        (false, false) => "/proc/net/tcp",
        (false, true) => "/proc/net/tcp6",
        (true, false) => "/proc/net/udp",
        (true, true) => "/proc/net/udp6",
    };
    let Ok(table) = std::fs::read_to_string(path) else {
        // Container/Android environments may restrict /proc/net; fail open rather than breaking bridges.
        return true;
    };
    let remote_filter = if is_udp { None } else { Some(local_addr) };
    match find_proc_net_peer_uid(&table, peer_addr, remote_filter) {
        Some(uid) => uid == expected_uid,
        None => true,
    }
}

fn resolve_tgid(tid: libc::pid_t) -> libc::pid_t {
    if let Ok(status) = fs::read_to_string(format!("/proc/{tid}/status")) {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Tgid:")
                && let Ok(tgid) = rest.trim().parse::<libc::pid_t>()
            {
                return tgid;
            }
        }
    }
    tid
}

fn is_pidfd_unsupported_errno(errno: libc::c_int) -> bool {
    matches!(errno, libc::ENOSYS | libc::EPERM | libc::EACCES)
}

fn probe_socket_dgram_proc(tgid: libc::pid_t, fd: libc::c_int) -> bool {
    let Ok(link) = fs::read_link(format!("/proc/{tgid}/fd/{fd}")) else {
        return false;
    };
    let Some(link_str) = link.to_str() else {
        return false;
    };
    let Some(inode_str) = link_str
        .strip_prefix("socket:[")
        .and_then(|rest| rest.strip_suffix(']'))
    else {
        return false;
    };
    if inode_str.is_empty() {
        return false;
    }

    for table in ["udp", "udp6"] {
        let Ok(contents) = fs::read_to_string(format!("/proc/{tgid}/net/{table}")) else {
            continue;
        };
        if contents
            .lines()
            .skip(1)
            .any(|line| line.split_whitespace().nth(9) == Some(inode_str))
        {
            return true;
        }
    }
    false
}

fn probe_socket_dgram(tid: libc::pid_t, tgid: libc::pid_t, fd: libc::c_int) -> SocketProbeResult {
    // SAFETY: standard Linux syscalls on valid tracee tid/tgid and fd.
    unsafe {
        let mut pidfd = libc::syscall(
            libc::SYS_pidfd_open,
            tgid as libc::c_long,
            0 as libc::c_long,
        ) as libc::c_int;
        if pidfd < 0 {
            let err1 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if is_pidfd_unsupported_errno(err1) {
                return SocketProbeResult::Unsupported(err1);
            }
            if tid != tgid {
                pidfd = libc::syscall(libc::SYS_pidfd_open, tid as libc::c_long, 0 as libc::c_long)
                    as libc::c_int;
                if pidfd < 0 {
                    let err2 = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if is_pidfd_unsupported_errno(err2) {
                        return SocketProbeResult::Unsupported(err2);
                    }
                    return SocketProbeResult::TransientError;
                }
            } else {
                return SocketProbeResult::TransientError;
            }
        }

        let dup_fd = libc::syscall(
            libc::SYS_pidfd_getfd,
            pidfd as libc::c_long,
            fd as libc::c_long,
            0 as libc::c_long,
        ) as libc::c_int;
        let getfd_err = if dup_fd < 0 {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        } else {
            0
        };
        libc::close(pidfd);

        if dup_fd < 0 {
            if is_pidfd_unsupported_errno(getfd_err) {
                return SocketProbeResult::Unsupported(getfd_err);
            }
            return SocketProbeResult::TransientError;
        }

        let mut sock_type: libc::c_int = 0;
        let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = libc::getsockopt(
            dup_fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut sock_type).cast(),
            &raw mut len,
        );
        libc::close(dup_fd);
        if rc == 0 {
            SocketProbeResult::Known(sock_type == libc::SOCK_DGRAM)
        } else {
            SocketProbeResult::TransientError
        }
    }
}

fn normalize_unix_path(sun_path: &str) -> String {
    let mut collapsed = String::with_capacity(sun_path.len());
    let mut prev_slash = false;
    for ch in sun_path.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if let Some(rest) = collapsed.strip_prefix("/var/run/") {
        format!("/run/{rest}")
    } else {
        collapsed
    }
}

fn is_blocked_unix_dns_socket(sun_path: &str) -> bool {
    let normalized = normalize_unix_path(sun_path);
    crate::dns::DNS_DAEMON_SOCKETS
        .iter()
        .any(|s| normalize_unix_path(s) == normalized)
}

fn parse_unix_sun_path(bytes: &[u8]) -> Option<&str> {
    if bytes.len() <= 2 {
        return None;
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]) as libc::c_int;
    if family != libc::AF_UNIX {
        return None;
    }
    let path_bytes = &bytes[2..];
    // Abstract namespace sockets begin with a leading NUL byte and are never filesystem paths.
    if path_bytes.first().copied() == Some(0) {
        return None;
    }
    let end = path_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(path_bytes.len());
    std::str::from_utf8(&path_bytes[..end]).ok()
}

fn parse_sockaddr(bytes: &[u8]) -> Option<(SocketAddr, bool)> {
    if bytes.len() < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]) as libc::c_int;
    match family {
        libc::AF_INET if bytes.len() >= mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: length checked above.
            let sa: libc::sockaddr_in = unsafe { ptr::read_unaligned(bytes.as_ptr().cast()) };
            let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
            let port = u16::from_be(sa.sin_port);
            Some((SocketAddr::new(IpAddr::V4(ip), port), false))
        }
        libc::AF_INET6 if bytes.len() >= mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: length checked above.
            let sa: libc::sockaddr_in6 = unsafe { ptr::read_unaligned(bytes.as_ptr().cast()) };
            let v6 = Ipv6Addr::from(sa.sin6_addr.s6_addr);
            let port = u16::from_be(sa.sin6_port);
            let unmapped = unmap_ipv4(IpAddr::V6(v6));
            Some((SocketAddr::new(unmapped, port), true))
        }
        _ => None,
    }
}

fn build_loopback_sockaddr(is_v6: bool, port: u16, orig_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; orig_len];
    if is_v6 && orig_len >= mem::size_of::<libc::sockaddr_in6>() {
        // SAFETY: `libc::sockaddr_in6` is a plain C struct where all-zero is valid.
        let mut sa: libc::sockaddr_in6 = unsafe { mem::zeroed() };
        sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        sa.sin6_port = port.to_be();
        sa.sin6_addr.s6_addr = Ipv6Addr::LOCALHOST.octets();
        // SAFETY: writing POD struct into sized buffer.
        unsafe {
            ptr::copy_nonoverlapping(
                (&raw const sa).cast::<u8>(),
                out.as_mut_ptr(),
                mem::size_of::<libc::sockaddr_in6>(),
            );
        }
    } else if orig_len >= mem::size_of::<libc::sockaddr_in>() {
        // SAFETY: `libc::sockaddr_in` is a plain C struct where all-zero is valid.
        let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = port.to_be();
        sa.sin_addr.s_addr = u32::from(Ipv4Addr::LOCALHOST).to_be();
        // SAFETY: writing POD struct into sized buffer.
        unsafe {
            ptr::copy_nonoverlapping(
                (&raw const sa).cast::<u8>(),
                out.as_mut_ptr(),
                mem::size_of::<libc::sockaddr_in>(),
            );
        }
    }
    out
}

fn read_tracee_mem(tid: libc::pid_t, remote_addr: u64, len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let local_iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: len,
    };
    let remote_iov = libc::iovec {
        iov_base: remote_addr as *mut libc::c_void,
        iov_len: len,
    };
    // SAFETY: reading from stopped tracee `tid` into our buffer.
    let n = unsafe {
        libc::process_vm_readv(tid, &raw const local_iov, 1, &raw const remote_iov, 1, 0)
    };
    if n == len as isize {
        return Ok(buf);
    }

    let word_size = mem::size_of::<libc::c_long>();
    let mut offset = 0usize;
    while offset < len {
        let addr = (remote_addr as usize)
            .checked_add(offset)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFAULT))?;
        // SAFETY: PTRACE_PEEKDATA on stopped tracee with errno cleared beforehand.
        let word = unsafe {
            *errno_ptr() = 0;
            libc::ptrace(
                libc::PTRACE_PEEKDATA,
                tid,
                addr as *mut libc::c_void,
                ptr::null_mut::<libc::c_void>(),
            )
        };
        // SAFETY: reading thread-local errno pointer.
        let errno = unsafe { *errno_ptr() };
        if word == -1 && errno != 0 {
            return Err(std::io::Error::from_raw_os_error(errno));
        }
        let bytes = word.to_ne_bytes();
        let copy_len = (len - offset).min(word_size);
        buf[offset..offset + copy_len].copy_from_slice(&bytes[..copy_len]);
        offset += copy_len;
    }
    Ok(buf)
}

fn write_tracee_mem(tid: libc::pid_t, remote_addr: u64, data: &[u8]) -> std::io::Result<()> {
    let local_iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let remote_iov = libc::iovec {
        iov_base: remote_addr as *mut libc::c_void,
        iov_len: data.len(),
    };
    // SAFETY: writing to stopped tracee `tid`.
    let n = unsafe {
        libc::process_vm_writev(tid, &raw const local_iov, 1, &raw const remote_iov, 1, 0)
    };
    if n == data.len() as isize {
        return Ok(());
    }

    let word_size = mem::size_of::<libc::c_long>();
    let mut offset = 0usize;
    while offset < data.len() {
        let addr = (remote_addr as usize)
            .checked_add(offset)
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EFAULT))?;
        let mut word_bytes = [0u8; mem::size_of::<libc::c_long>()];
        let remaining = data.len() - offset;
        if remaining < word_size {
            // SAFETY: PTRACE_PEEKDATA with explicit errno reset/check to prevent 0xFF corruption.
            let existing = unsafe {
                *errno_ptr() = 0;
                libc::ptrace(
                    libc::PTRACE_PEEKDATA,
                    tid,
                    addr as *mut libc::c_void,
                    ptr::null_mut::<libc::c_void>(),
                )
            };
            // SAFETY: reading thread-local errno pointer.
            let errno = unsafe { *errno_ptr() };
            if existing == -1 && errno != 0 {
                return Err(std::io::Error::from_raw_os_error(errno));
            }
            word_bytes.copy_from_slice(&existing.to_ne_bytes());
        }
        let copy_len = remaining.min(word_size);
        word_bytes[..copy_len].copy_from_slice(&data[offset..offset + copy_len]);
        let word = libc::c_long::from_ne_bytes(word_bytes);
        // SAFETY: PTRACE_POKEDATA on stopped tracee.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_POKEDATA,
                tid,
                addr as *mut libc::c_void,
                word as *mut libc::c_void,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        offset += copy_len;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::stats::Stats;

    fn build_unix_sockaddr(path: &[u8], nul_terminate: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + path.len() + usize::from(nul_terminate));
        out.extend_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
        out.extend_from_slice(path);
        if nul_terminate {
            out.push(0);
        }
        out
    }

    #[test]
    fn parse_and_build_sockaddr_v4_and_v6() {
        let b4 = build_loopback_sockaddr(false, 12345, mem::size_of::<libc::sockaddr_in>());
        let (sa4, is_v6) = parse_sockaddr(&b4).expect("parse v4");
        assert!(!is_v6);
        assert_eq!(sa4, "127.0.0.1:12345".parse::<SocketAddr>().expect("sa4"));

        let b6 = build_loopback_sockaddr(true, 54321, mem::size_of::<libc::sockaddr_in6>());
        let (sa6, is_v6_2) = parse_sockaddr(&b6).expect("parse v6");
        assert!(is_v6_2);
        assert_eq!(sa6, "[::1]:54321".parse::<SocketAddr>().expect("sa6"));
    }

    #[test]
    fn detects_blocked_unix_dns_sockets() {
        for &path in crate::dns::DNS_DAEMON_SOCKETS {
            let nul_buf = build_unix_sockaddr(path.as_bytes(), true);
            assert_eq!(parse_unix_sun_path(&nul_buf), Some(path));
            assert!(is_blocked_unix_dns_socket(path));

            let exact_buf = build_unix_sockaddr(path.as_bytes(), false);
            assert_eq!(parse_unix_sun_path(&exact_buf), Some(path));
        }

        let normal_unix = build_unix_sockaddr(b"/tmp/app.sock", true);
        let parsed = parse_unix_sun_path(&normal_unix).expect("normal unix path");
        assert_eq!(parsed, "/tmp/app.sock");
        assert!(!is_blocked_unix_dns_socket(parsed));

        // Abstract namespace socket (leading NUL) must not match filesystem paths.
        let abstract_unix = build_unix_sockaddr(b"\0/run/systemd/resolve/io.systemd.Resolve", true);
        assert_eq!(parse_unix_sun_path(&abstract_unix), None);

        // Non-AF_UNIX and truncated buffers return None.
        let v4 = build_loopback_sockaddr(false, 53, mem::size_of::<libc::sockaddr_in>());
        assert_eq!(parse_unix_sun_path(&v4), None);
        assert_eq!(parse_unix_sun_path(&[1, 0]), None);
    }

    #[test]
    fn socket_type_cache_handles_fd_reuse_eviction_and_enosys() {
        let mut cache = SocketTypeCache::with_max_entries(2);
        let mut probes = 0usize;

        // First connect on fd=5 is UDP (e.g., DNS).
        assert!(cache.is_dgram_with_probe(100, 5, |_, _, _| {
            probes += 1;
            SocketProbeResult::Known(true)
        }));
        assert_eq!(probes, 1);

        // Kernel reuses fd=5 for a TCP socket after close(); must NOT serve stale UDP=true.
        assert!(!cache.is_dgram_with_probe(100, 5, |_, _, _| {
            probes += 1;
            SocketProbeResult::Known(false)
        }));
        assert_eq!(probes, 2);

        // Bounded tid->tgid cache capacity prevents unbounded growth.
        let _ = cache.is_dgram_with_probe(101, 6, |_, _, _| SocketProbeResult::Known(true));
        let _ = cache.is_dgram_with_probe(102, 7, |_, _, _| SocketProbeResult::Known(false));
        assert!(cache.tid_to_tgid.len() <= 2);
        cache.evict_tid(102);

        // ENOSYS/EPERM permanently disables probing and falls back to false (TCP).
        let mut fallback_cache = SocketTypeCache::new();
        let mut calls = 0usize;
        assert!(!fallback_cache.is_dgram_with_probe(200, 3, |_, _, _| {
            calls += 1;
            SocketProbeResult::Unsupported(libc::ENOSYS)
        }));
        assert!(!fallback_cache.is_dgram_with_probe(200, 4, |_, _, _| {
            calls += 1;
            SocketProbeResult::Known(true)
        }));
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn bridge_registry_idle_ttl_and_max_entry_eviction() {
        let chain = ProxyChain::new(Config::default(), Stats::new());
        let fake_ips = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));
        let registry = BridgeRegistry::with_limits(
            Handle::current(),
            chain,
            fake_ips,
            Duration::from_millis(60),
            Duration::from_millis(25),
            Duration::ZERO,
            2,
        );

        let dst1: SocketAddr = "1.1.1.1:443".parse().expect("dst1");
        let dst2: SocketAddr = "8.8.8.8:443".parse().expect("dst2");
        let dst3: SocketAddr = "9.9.9.9:443".parse().expect("dst3");

        let p1 = registry.get_or_spawn_tcp(dst1, false).expect("spawn tcp 1");
        let p1_again = registry.get_or_spawn_tcp(dst1, false).expect("reuse tcp 1");
        assert_eq!(p1, p1_again);

        let _ = registry.get_or_spawn_tcp(dst2, false).expect("spawn tcp 2");
        let _ = registry.get_or_spawn_tcp(dst3, false).expect("spawn tcp 3");
        // Max entry cap of 2 enforced immediately on insert.
        assert!(registry.tcp_map.lock().len() <= 2);

        let _ = registry.get_or_spawn_udp(dst1, false).expect("spawn udp 1");
        assert_eq!(registry.udp_map.lock().len(), 1);

        // Wait past idle TTL + sweep interval so background sweeper evicts idle bridges.
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert_eq!(registry.tcp_map.lock().len(), 0);
        assert_eq!(registry.udp_map.lock().len(), 0);
    }

    #[test]
    fn blocks_normalized_var_run_double_slash_and_nscd_unix_sockets() {
        let blocked_variants = [
            "/var/run/nscd/socket",
            "/run/nscd/socket",
            "//var//run//nscd//socket",
            "/var/run/systemd/resolve/io.systemd.Resolve",
            "//run//systemd//resolve//io.systemd.Resolve.Monitor",
            "/var/run/avahi-daemon/socket",
            "//dev//socket//dnsproxyd",
        ];
        for path in blocked_variants {
            let buf = build_unix_sockaddr(path.as_bytes(), true);
            let sun_path = parse_unix_sun_path(&buf).expect("parse unix path");
            assert!(
                is_blocked_unix_dns_socket(sun_path),
                "path {path} must be blocked"
            );
        }

        for allowed in [
            "/var/run/docker.sock",
            "/run//user/1000/bus",
            "/tmp/nscd/socket",
        ] {
            assert!(
                !is_blocked_unix_dns_socket(allowed),
                "non-DNS path {allowed} must not be blocked"
            );
        }
    }

    #[tokio::test]
    async fn bridge_registry_respects_5s_eviction_grace_window() {
        let chain = ProxyChain::new(Config::default(), Stats::new());
        let fake_ips = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));
        let registry = BridgeRegistry::with_limits(
            Handle::current(),
            chain,
            fake_ips,
            BRIDGE_IDLE_TTL,
            BRIDGE_SWEEP_INTERVAL,
            BRIDGE_EVICT_GRACE,
            2,
        );

        let dst1: SocketAddr = "1.1.1.1:443".parse().expect("dst1");
        let dst2: SocketAddr = "8.8.8.8:443".parse().expect("dst2");
        let dst3: SocketAddr = "9.9.9.9:443".parse().expect("dst3");

        let _ = registry.get_or_spawn_tcp(dst1, false).expect("spawn tcp 1");
        let _ = registry.get_or_spawn_tcp(dst2, false).expect("spawn tcp 2");
        // Both dst1 and dst2 were touched within the 5s grace window, so inserting dst3
        // must NOT evict them.
        let _ = registry.get_or_spawn_tcp(dst3, false).expect("spawn tcp 3");
        assert_eq!(registry.tcp_map.lock().len(), 3);
    }

    #[test]
    fn stack_scratch_addr_is_aligned_and_clears_red_zone() {
        let sp = 0x7fff_0000_1008u64;
        let scratch = compute_stack_scratch_addr(sp, 28).expect("scratch");
        assert_eq!(scratch & 0xF, 0, "must be 16-byte aligned");
        #[cfg(target_arch = "x86_64")]
        assert!(sp - scratch >= 256, "must clear 128B red zone + 128B");
        #[cfg(not(target_arch = "x86_64"))]
        assert!(sp - scratch >= 128, "must reserve >= 128B");
        assert!(compute_stack_scratch_addr(0x100, 16).is_none());
    }

    #[test]
    fn proc_net_peer_uid_matches_tcp_and_udp_entries() {
        let client: SocketAddr = "127.0.0.1:45000".parse().expect("client");
        let bridge: SocketAddr = "127.0.0.1:1080".parse().expect("bridge");
        let table = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: {} {} 01 00000000:00000000 00:00000000 00000000  1000        0 12345\n",
            format_proc_net_addr(client),
            format_proc_net_addr(bridge),
        );
        assert_eq!(
            find_proc_net_peer_uid(&table, client, Some(bridge)),
            Some(1000)
        );
        assert_eq!(find_proc_net_peer_uid(&table, client, None), Some(1000));
        let other: SocketAddr = "127.0.0.1:9999".parse().expect("other");
        assert_eq!(find_proc_net_peer_uid(&table, client, Some(other)), None);
    }

    #[test]
    fn socket_type_cache_tracks_dgram_fds_when_pidfd_getfd_is_unavailable() {
        let mut cache = SocketTypeCache::with_max_entries(64);
        let pid = std::process::id() as libc::pid_t;
        cache.record_socket(pid, 7, true);
        assert!(cache.has_tracked_dgram_fds());

        let is_dgram = cache.is_dgram_with_probe(pid, 7, |_, _, _| {
            SocketProbeResult::Unsupported(libc::ENOSYS)
        });
        assert!(is_dgram, "tracked SOCK_DGRAM fd must be detected on ENOSYS");

        // Reusing fd 7 for SOCK_STREAM clears the tracked entry.
        cache.record_socket(pid, 7, false);
        assert!(!cache.has_tracked_dgram_fds());
        assert!(!cache.is_dgram_with_probe(pid, 7, |_, _, _| {
            unreachable!("pidfd_getfd already marked unavailable")
        }));

        // Evicting tgid clears tracked fds for that process.
        cache.record_socket(pid, 9, true);
        cache.evict_tgid_for_tid(pid);
        assert!(!cache.has_tracked_dgram_fds());
    }
}
