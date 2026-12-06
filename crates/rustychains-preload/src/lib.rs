use std::cell::Cell;
use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::{Mutex, OnceLock};

#[cfg(target_os = "android")]
type GetNameInfoLen = libc::size_t;
#[cfg(not(target_os = "android"))]
type GetNameInfoLen = libc::socklen_t;

const BRIDGE_TOKEN_LEN: usize = 16;

/// Static, allocation-free, thread-safe IANA service-name-to-port table.
/// Replaces unsynchronized `libc::getservbyname()` (glibc data race).
const COMMON_SERVICES: &[(&str, u16)] = &[
    ("ftp-data", 20),
    ("ftp", 21),
    ("ssh", 22),
    ("telnet", 23),
    ("smtp", 25),
    ("whois", 43),
    ("domain", 53),
    ("tftp", 69),
    ("gopher", 70),
    ("http", 80),
    ("www", 80),
    ("www-http", 80),
    ("kerberos", 88),
    ("pop3", 110),
    ("nntp", 119),
    ("ntp", 123),
    ("imap", 143),
    ("snmp", 161),
    ("snmptrap", 162),
    ("bgp", 179),
    ("irc", 194),
    ("ldap", 389),
    ("https", 443),
    ("microsoft-ds", 445),
    ("smtps", 465),
    ("syslog", 514),
    ("nntps", 563),
    ("submission", 587),
    ("ldaps", 636),
    ("rsync", 873),
    ("ftps-data", 989),
    ("ftps", 990),
    ("telnets", 992),
    ("imaps", 993),
    ("pop3s", 995),
    ("socks", 1080),
    ("openvpn", 1194),
    ("mqtt", 1883),
    ("nfs", 2049),
    ("mysql", 3306),
    ("xmpp-client", 5222),
    ("xmpp-server", 5269),
    ("postgres", 5432),
    ("postgresql", 5432),
    ("amqps", 5671),
    ("amqp", 5672),
    ("redis", 6379),
    ("syslog-tls", 6514),
    ("ircs", 6697),
    ("http-alt", 8080),
    ("http-proxy", 8080),
    ("webcache", 8080),
    ("https-alt", 8443),
    ("secure-mqtt", 8883),
    ("git", 9418),
    ("memcached", 11211),
    ("mongodb", 27017),
];

type ConnectFn =
    unsafe extern "C" fn(libc::c_int, *const libc::sockaddr, libc::socklen_t) -> libc::c_int;
type GetAddrInfoFn = unsafe extern "C" fn(
    *const libc::c_char,
    *const libc::c_char,
    *const libc::addrinfo,
    *mut *mut libc::addrinfo,
) -> libc::c_int;
type FreeAddrInfoFn = unsafe extern "C" fn(*mut libc::addrinfo);
type GetNameInfoFn = unsafe extern "C" fn(
    *const libc::sockaddr,
    libc::socklen_t,
    *mut libc::c_char,
    GetNameInfoLen,
    *mut libc::c_char,
    GetNameInfoLen,
    libc::c_int,
) -> libc::c_int;

thread_local! {
    static IN_HOOK: Cell<bool> = const { Cell::new(false) };
}

static OWN_ADDRINFOS: Mutex<Option<HashSet<usize>>> = Mutex::new(None);

// Cached libc function pointers (resolved once via RTLD_NEXT instead of per-syscall dlsym!)
static REAL_CONNECT: OnceLock<Option<ConnectFn>> = OnceLock::new();
static REAL_GETADDRINFO: OnceLock<Option<GetAddrInfoFn>> = OnceLock::new();
static REAL_FREEADDRINFO: OnceLock<Option<FreeAddrInfoFn>> = OnceLock::new();
static REAL_GETNAMEINFO: OnceLock<Option<GetNameInfoFn>> = OnceLock::new();

// Cached environment configuration
static BRIDGE_PORT_V4: OnceLock<Option<u16>> = OnceLock::new();
static BRIDGE_PORT_V6: OnceLock<Option<u16>> = OnceLock::new();
static BRIDGE_TOKEN: OnceLock<Option<[u8; BRIDGE_TOKEN_LEN]>> = OnceLock::new();
static IPC_PATH_C: OnceLock<Option<CString>> = OnceLock::new();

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

struct HookGuard;
impl HookGuard {
    #[inline]
    fn enter() -> Option<Self> {
        IN_HOOK.with(|flag| {
            if flag.get() {
                None
            } else {
                flag.set(true);
                Some(Self)
            }
        })
    }
}
impl Drop for HookGuard {
    #[inline]
    fn drop(&mut self) {
        IN_HOOK.with(|flag| flag.set(false));
    }
}

/// RAII wrapper so raw Unix IPC file descriptors never leak on early returns.
struct FdGuard(libc::c_int);
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: closing our exclusively owned socket fd.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

unsafe fn dlsym_next<T>(symbol: &[u8]) -> Option<T> {
    // SAFETY: `symbol` is NUL-terminated; RTLD_NEXT resolves the next symbol in load order.
    let ptr = unsafe { libc::dlsym(libc::RTLD_NEXT, symbol.as_ptr().cast()) };
    if ptr.is_null() {
        None
    } else {
        // SAFETY: caller ensures `T` matches the C function pointer signature of `symbol`.
        Some(unsafe { mem::transmute_copy::<*mut libc::c_void, T>(&ptr) })
    }
}

#[inline]
fn real_connect_fn() -> Option<ConnectFn> {
    *REAL_CONNECT.get_or_init(|| {
        // SAFETY: `connect` matches `ConnectFn` ABI.
        unsafe { dlsym_next::<ConnectFn>(b"connect\0") }
    })
}

#[inline]
fn real_getaddrinfo_fn() -> Option<GetAddrInfoFn> {
    *REAL_GETADDRINFO.get_or_init(|| {
        // SAFETY: `getaddrinfo` matches `GetAddrInfoFn` ABI.
        unsafe { dlsym_next::<GetAddrInfoFn>(b"getaddrinfo\0") }
    })
}

#[inline]
fn real_freeaddrinfo_fn() -> Option<FreeAddrInfoFn> {
    *REAL_FREEADDRINFO.get_or_init(|| {
        // SAFETY: `freeaddrinfo` matches `FreeAddrInfoFn` ABI.
        unsafe { dlsym_next::<FreeAddrInfoFn>(b"freeaddrinfo\0") }
    })
}

#[inline]
fn real_getnameinfo_fn() -> Option<GetNameInfoFn> {
    *REAL_GETNAMEINFO.get_or_init(|| {
        // SAFETY: `getnameinfo` matches `GetNameInfoFn` ABI.
        unsafe { dlsym_next::<GetNameInfoFn>(b"getnameinfo\0") }
    })
}

#[inline]
fn parse_nonzero_port(raw: &str) -> Option<u16> {
    raw.parse::<u16>().ok().filter(|&p| p != 0)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_token(raw: &str) -> Option<[u8; BRIDGE_TOKEN_LEN]> {
    let (pairs, rem) = raw.as_bytes().as_chunks::<2>();
    if !rem.is_empty() || pairs.len() != BRIDGE_TOKEN_LEN {
        return None;
    }
    let mut out = [0u8; BRIDGE_TOKEN_LEN];
    for (dst, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn bridge_port_v4() -> Option<u16> {
    *BRIDGE_PORT_V4.get_or_init(|| {
        std::env::var("RUSTYCHAINS_BRIDGE_PORT")
            .ok()
            .and_then(|v| parse_nonzero_port(&v))
    })
}

#[inline]
fn bridge_port_v6() -> Option<u16> {
    *BRIDGE_PORT_V6.get_or_init(|| {
        std::env::var("RUSTYCHAINS_BRIDGE_PORT_V6")
            .ok()
            .and_then(|v| parse_nonzero_port(&v))
    })
}

#[inline]
fn bridge_token() -> Option<[u8; BRIDGE_TOKEN_LEN]> {
    *BRIDGE_TOKEN.get_or_init(|| {
        std::env::var("RUSTYCHAINS_BRIDGE_TOKEN")
            .ok()
            .and_then(|v| parse_hex_token(&v))
    })
}

#[inline]
fn ipc_path_c() -> Option<&'static CString> {
    IPC_PATH_C
        .get_or_init(|| {
            std::env::var("RUSTYCHAINS_IPC_PATH")
                .ok()
                .filter(|v| !v.is_empty())
                .and_then(|v| CString::new(v).ok())
        })
        .as_ref()
}

#[inline]
fn block_udp_enabled() -> bool {
    static BLOCK_UDP: OnceLock<bool> = OnceLock::new();
    *BLOCK_UDP.get_or_init(|| {
        std::env::var("RUSTYCHAINS_BLOCK_UDP")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    })
}

fn should_block_dgram_ip(family: libc::c_int, is_loopback: bool, is_unspecified: bool) -> bool {
    matches!(family, libc::AF_INET | libc::AF_INET6) && !is_loopback && !is_unspecified
}

fn should_block_dgram_addr(
    family: libc::c_int,
    addr: *const libc::sockaddr,
    addrlen: libc::socklen_t,
) -> bool {
    match family {
        libc::AF_INET => {
            // SAFETY: caller verified `addr` non-null and `addrlen >= size_of::<sockaddr_in>()`.
            let sa: libc::sockaddr_in = unsafe { ptr::read_unaligned(addr.cast()) };
            let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
            should_block_dgram_ip(family, ip.is_loopback(), ip.is_unspecified())
        }
        libc::AF_INET6 => {
            if (addrlen as usize) < mem::size_of::<libc::sockaddr_in6>() {
                return false;
            }
            // SAFETY: `addrlen >= size_of::<sockaddr_in6>()` verified above.
            let sa: libc::sockaddr_in6 = unsafe { ptr::read_unaligned(addr.cast()) };
            let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
            if let Some(v4) = ip.to_ipv4_mapped() {
                should_block_dgram_ip(family, v4.is_loopback(), v4.is_unspecified())
            } else {
                should_block_dgram_ip(family, ip.is_loopback(), ip.is_unspecified())
            }
        }
        _ => false,
    }
}

fn should_bypass_ip(is_loopback: bool, is_unspecified: bool, port: u16) -> bool {
    (is_loopback && port != 53) || is_unspecified
}

fn set_socket_timeouts(fd: libc::c_int, secs: libc::time_t) {
    let tv = libc::timeval {
        tv_sec: secs,
        tv_usec: 0,
    };
    let len = mem::size_of::<libc::timeval>() as libc::socklen_t;
    // SAFETY: `fd` is an open socket and `tv` is a valid `libc::timeval` of size `len`.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            len,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const tv).cast(),
            len,
        );
    }
}

/// Intercepts `connect()` for TCP IPv4/IPv6 non-loopback sockets (and loopback TCP DNS on port 53)
/// and redirects through the parent's transparent local TCP bridge with a zero-allocation stack
/// `[16-byte token | RC01]` header.
///
/// # Safety
/// Follows the POSIX `connect(2)` ABI contract for valid pointers and `addrlen`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn connect(
    sockfd: libc::c_int,
    addr: *const libc::sockaddr,
    addrlen: libc::socklen_t,
) -> libc::c_int {
    let Some(real_connect) = real_connect_fn() else {
        // SAFETY: `errno_ptr()` returns valid thread-local errno storage.
        unsafe {
            *errno_ptr() = libc::ENOSYS;
        }
        return -1;
    };

    let Some(_guard) = HookGuard::enter() else {
        // SAFETY: reentrant call forwarded directly to libc `connect`.
        return unsafe { real_connect(sockfd, addr, addrlen) };
    };

    if addr.is_null() || (addrlen as usize) < mem::size_of::<libc::sockaddr_in>() {
        // SAFETY: forwarding invalid/short address directly to libc `connect` for standard error handling.
        return unsafe { real_connect(sockfd, addr, addrlen) };
    }

    let mut sock_type: libc::c_int = 0;
    let mut opt_len = mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `sock_type` and `opt_len` are valid stack locals for `getsockopt(SO_TYPE)`.
    let rc = unsafe {
        libc::getsockopt(
            sockfd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut sock_type).cast(),
            &raw mut opt_len,
        )
    };
    if rc != 0 {
        // SAFETY: getsockopt failed; forward directly to libc `connect`.
        return unsafe { real_connect(sockfd, addr, addrlen) };
    }
    if sock_type == libc::SOCK_DGRAM && block_udp_enabled() {
        // SAFETY: `addr` is non-null and `addrlen >= size_of::<sockaddr_in>()` covers `sa_family`.
        let family = unsafe { ptr::read_unaligned(&raw const (*addr).sa_family) as libc::c_int };
        if should_block_dgram_addr(family, addr, addrlen) {
            // SAFETY: `errno_ptr()` returns valid thread-local errno storage.
            unsafe {
                *errno_ptr() = libc::ENETUNREACH;
            }
            return -1;
        }
        // SAFETY: loopback/local/non-IP UDP socket forwarded directly to libc `connect`.
        return unsafe { real_connect(sockfd, addr, addrlen) };
    }
    if sock_type != libc::SOCK_STREAM {
        // SAFETY: non-stream socket forwarded directly to libc `connect`.
        return unsafe { real_connect(sockfd, addr, addrlen) };
    }

    let mut header = [0u8; BRIDGE_TOKEN_LEN + 23];
    header[BRIDGE_TOKEN_LEN..BRIDGE_TOKEN_LEN + 4].copy_from_slice(b"RC01");

    // SAFETY: `addr` is non-null and `addrlen >= size_of::<sockaddr_in>()` covers `sa_family`.
    let family = unsafe { ptr::read_unaligned(&raw const (*addr).sa_family) as libc::c_int };
    let (header_len, is_v6) = match family {
        libc::AF_INET => {
            // SAFETY: addrlen >= size_of::<sockaddr_in>() verified above; read_unaligned avoids UB.
            let sa: libc::sockaddr_in = unsafe { ptr::read_unaligned(addr.cast()) };
            let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
            let port = u16::from_be(sa.sin_port);
            if should_bypass_ip(ip.is_loopback(), ip.is_unspecified(), port) {
                // SAFETY: bypassed IPv4 destination forwarded directly to libc `connect`.
                return unsafe { real_connect(sockfd, addr, addrlen) };
            }
            header[BRIDGE_TOKEN_LEN + 4] = 1; // IPv4
            header[BRIDGE_TOKEN_LEN + 5..BRIDGE_TOKEN_LEN + 9].copy_from_slice(&ip.octets());
            header[BRIDGE_TOKEN_LEN + 9..BRIDGE_TOKEN_LEN + 11]
                .copy_from_slice(&port.to_be_bytes());
            (BRIDGE_TOKEN_LEN + 11, false)
        }
        libc::AF_INET6 => {
            if (addrlen as usize) < mem::size_of::<libc::sockaddr_in6>() {
                // SAFETY: short IPv6 sockaddr forwarded to libc `connect` for standard EINVAL.
                return unsafe { real_connect(sockfd, addr, addrlen) };
            }
            // SAFETY: addrlen >= size_of::<sockaddr_in6>() verified above; read_unaligned avoids UB.
            let sa: libc::sockaddr_in6 = unsafe { ptr::read_unaligned(addr.cast()) };
            let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
            let port = u16::from_be(sa.sin6_port);
            if should_bypass_ip(ip.is_loopback(), ip.is_unspecified(), port) {
                // SAFETY: bypassed IPv6 destination forwarded directly to libc `connect`.
                return unsafe { real_connect(sockfd, addr, addrlen) };
            }
            if let Some(v4) = ip.to_ipv4_mapped() {
                if should_bypass_ip(v4.is_loopback(), v4.is_unspecified(), port) {
                    // SAFETY: bypassed IPv4-mapped IPv6 destination forwarded directly to libc `connect`.
                    return unsafe { real_connect(sockfd, addr, addrlen) };
                }
                header[BRIDGE_TOKEN_LEN + 4] = 1;
                header[BRIDGE_TOKEN_LEN + 5..BRIDGE_TOKEN_LEN + 9].copy_from_slice(&v4.octets());
                header[BRIDGE_TOKEN_LEN + 9..BRIDGE_TOKEN_LEN + 11]
                    .copy_from_slice(&port.to_be_bytes());
                (BRIDGE_TOKEN_LEN + 11, true)
            } else {
                header[BRIDGE_TOKEN_LEN + 4] = 4; // IPv6
                header[BRIDGE_TOKEN_LEN + 5..BRIDGE_TOKEN_LEN + 21].copy_from_slice(&ip.octets());
                header[BRIDGE_TOKEN_LEN + 21..BRIDGE_TOKEN_LEN + 23]
                    .copy_from_slice(&port.to_be_bytes());
                (BRIDGE_TOKEN_LEN + 23, true)
            }
        }
        _ => {
            // SAFETY: non-IP address family forwarded directly to libc `connect`.
            return unsafe { real_connect(sockfd, addr, addrlen) };
        }
    };

    let Some(bridge_port) = (if is_v6 {
        bridge_port_v6()
    } else {
        bridge_port_v4()
    }) else {
        // SAFETY: `errno_ptr()` returns valid thread-local errno storage.
        unsafe {
            *errno_ptr() = if is_v6 {
                libc::ENETUNREACH
            } else {
                libc::ECONNREFUSED
            };
        }
        return -1;
    };

    let Some(token) = bridge_token() else {
        // SAFETY: `errno_ptr()` returns valid thread-local errno storage.
        unsafe {
            *errno_ptr() = libc::ECONNREFUSED;
        }
        return -1;
    };
    header[..BRIDGE_TOKEN_LEN].copy_from_slice(&token);

    // SAFETY: querying socket flags via `fcntl(F_GETFL)` on `sockfd`.
    let orig_flags = unsafe { libc::fcntl(sockfd, libc::F_GETFL) };
    let was_nonblock = orig_flags >= 0 && (orig_flags & libc::O_NONBLOCK) != 0;
    if was_nonblock {
        // SAFETY: temporarily clearing `O_NONBLOCK` for synchronous bridge handshake.
        unsafe {
            libc::fcntl(sockfd, libc::F_SETFL, orig_flags & !libc::O_NONBLOCK);
        }
    }

    set_socket_timeouts(sockfd, 10);

    let connect_res = if is_v6 {
        // SAFETY: `libc::sockaddr_in6` is a POD C struct; zero-initialization is valid.
        let mut bridge_sa: libc::sockaddr_in6 = unsafe { mem::zeroed() };
        bridge_sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        bridge_sa.sin6_port = bridge_port.to_be();
        bridge_sa.sin6_addr.s6_addr = Ipv6Addr::LOCALHOST.octets();
        // SAFETY: `bridge_sa` is a fully initialized `sockaddr_in6` passed to `real_connect`.
        unsafe {
            real_connect(
                sockfd,
                (&raw const bridge_sa).cast(),
                mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    } else {
        // SAFETY: `libc::sockaddr_in` is a POD C struct; zero-initialization is valid.
        let mut bridge_sa: libc::sockaddr_in = unsafe { mem::zeroed() };
        bridge_sa.sin_family = libc::AF_INET as libc::sa_family_t;
        bridge_sa.sin_port = bridge_port.to_be();
        bridge_sa.sin_addr.s_addr = u32::from(Ipv4Addr::LOCALHOST).to_be();
        // SAFETY: `bridge_sa` is a fully initialized `sockaddr_in` passed to `real_connect`.
        unsafe {
            real_connect(
                sockfd,
                (&raw const bridge_sa).cast(),
                mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
    };

    if connect_res != 0 {
        if was_nonblock {
            // SAFETY: preserving `errno` across cleanup `fcntl(F_SETFL)` restore.
            unsafe {
                let saved_errno = *errno_ptr();
                libc::fcntl(sockfd, libc::F_SETFL, orig_flags);
                *errno_ptr() = saved_errno;
            }
        }
        return connect_res;
    }

    let written = write_all_fd(sockfd, &header[..header_len]);
    let mut ack = [0u8; 1];
    let ack_ok = written && read_exact_fd(sockfd, &mut ack) && ack[0] == 0x00;

    if was_nonblock {
        // SAFETY: preserving `errno` across cleanup `fcntl(F_SETFL)` restore.
        unsafe {
            let saved_errno = *errno_ptr();
            libc::fcntl(sockfd, libc::F_SETFL, orig_flags);
            *errno_ptr() = saved_errno;
        }
    }

    if !ack_ok {
        // SAFETY: `errno_ptr()` returns valid thread-local errno storage.
        unsafe {
            *errno_ptr() = libc::ECONNREFUSED;
        }
        return -1;
    }

    0
}

/// Intercepts `getaddrinfo()` and resolves hostnames via the parent's Fake-IP IPC server
/// so zero DNS packets leak to the host resolver (or Android's `/dev/socket/dnsproxyd`).
///
/// # Safety
/// Follows the POSIX `getaddrinfo(3)` ABI contract for valid C strings and output pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getaddrinfo(
    node: *const libc::c_char,
    service: *const libc::c_char,
    hints: *const libc::addrinfo,
    res: *mut *mut libc::addrinfo,
) -> libc::c_int {
    let Some(real_gai) = real_getaddrinfo_fn() else {
        return libc::EAI_FAIL;
    };

    let Some(_guard) = HookGuard::enter() else {
        // SAFETY: reentrant call forwarded directly to libc `getaddrinfo`.
        return unsafe { real_gai(node, service, hints, res) };
    };

    if node.is_null() || res.is_null() {
        // SAFETY: null `node` or `res` forwarded to libc `getaddrinfo` for standard handling.
        return unsafe { real_gai(node, service, hints, res) };
    }

    // SAFETY: `node` is non-null and valid NUL-terminated C string per `getaddrinfo` ABI.
    let node_str = unsafe { CStr::from_ptr(node) }.to_string_lossy();
    if node_str.eq_ignore_ascii_case("localhost")
        || node_str.contains('%')
        || node_str.parse::<Ipv4Addr>().is_ok()
        || node_str.parse::<Ipv6Addr>().is_ok()
    {
        // SAFETY: localhost, scoped IPv6 literals, and numeric IPs forwarded to libc `getaddrinfo`.
        return unsafe { real_gai(node, service, hints, res) };
    }
    // SAFETY: when `hints` is non-null, caller guarantees it points to a valid `libc::addrinfo`.
    let hints_ref = (!hints.is_null()).then(|| unsafe { &*hints });
    if hints_ref.is_some_and(|h| (h.ai_flags & libc::AI_NUMERICHOST) != 0) {
        // SAFETY: `AI_NUMERICHOST` queries forwarded directly to libc `getaddrinfo`.
        return unsafe { real_gai(node, service, hints, res) };
    }

    let want_family = hints_ref.map_or(libc::AF_UNSPEC, |h| h.ai_family);
    if want_family != libc::AF_UNSPEC
        && want_family != libc::AF_INET
        && want_family != libc::AF_INET6
    {
        return libc::EAI_FAMILY;
    }
    let want_v6 = want_family == libc::AF_INET6;

    let port = match try_resolve_service_port(service) {
        Ok(p) => p,
        Err(eai) => return eai,
    };

    let Some(fake_ip) = query_ipc_fake_ip(&node_str, want_v6) else {
        return libc::EAI_FAIL;
    };

    let socktype = hints_ref
        .filter(|h| h.ai_socktype != 0)
        .map_or(libc::SOCK_STREAM, |h| h.ai_socktype);
    let protocol = hints_ref.filter(|h| h.ai_protocol != 0).map_or_else(
        || {
            if socktype == libc::SOCK_DGRAM {
                libc::IPPROTO_UDP
            } else {
                libc::IPPROTO_TCP
            }
        },
        |h| h.ai_protocol,
    );
    let canonname = hints_ref
        .is_some_and(|h| (h.ai_flags & libc::AI_CANONNAME) != 0)
        .then_some(node);

    let ai_ptr = alloc_addrinfo(fake_ip, port, socktype, protocol, canonname);
    if ai_ptr.is_null() {
        return libc::EAI_MEMORY;
    }

    let mut guard = OWN_ADDRINFOS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .get_or_insert_with(HashSet::new)
        .insert(ai_ptr as usize);
    // SAFETY: `res` is non-null (checked above) and points to caller-owned output slot.
    unsafe {
        *res = ai_ptr;
    }
    0
}

/// # Safety
/// `res` must be null or a pointer previously returned by `getaddrinfo`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn freeaddrinfo(res: *mut libc::addrinfo) {
    if res.is_null() {
        return;
    }
    let is_ours = {
        let mut guard = OWN_ADDRINFOS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_mut()
            .is_some_and(|set| set.remove(&(res as usize)))
    };

    if is_ours {
        // SAFETY: `res` was allocated via `Box::into_raw` in `alloc_addrinfo` and removed from `OWN_ADDRINFOS`.
        unsafe {
            let ai = Box::from_raw(res);
            if !ai.ai_addr.is_null() {
                libc::free(ai.ai_addr.cast());
            }
            if !ai.ai_canonname.is_null() {
                libc::free(ai.ai_canonname.cast());
            }
        }
        return;
    }

    if let Some(real_free) = real_freeaddrinfo_fn() {
        // SAFETY: `res` was not allocated by us, so forward to libc `freeaddrinfo`.
        unsafe { real_free(res) };
    }
}

/// # Safety
/// Follows the POSIX/Bionic `getnameinfo(3)` ABI contract for valid buffers and lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getnameinfo(
    sa: *const libc::sockaddr,
    salen: libc::socklen_t,
    host: *mut libc::c_char,
    hostlen: GetNameInfoLen,
    serv: *mut libc::c_char,
    servlen: GetNameInfoLen,
    flags: libc::c_int,
) -> libc::c_int {
    let Some(real_gni) = real_getnameinfo_fn() else {
        return libc::EAI_FAIL;
    };
    // SAFETY: forwarding caller buffers to libc `getnameinfo` with `NI_NUMERICHOST` to avoid DNS leaks.
    unsafe {
        real_gni(
            sa,
            salen,
            host,
            hostlen,
            serv,
            servlen,
            flags | libc::NI_NUMERICHOST,
        )
    }
}

enum FakeIpResp {
    V4([u8; 4]),
    V6([u8; 16]),
}

fn query_ipc_fake_ip(host: &str, want_v6: bool) -> Option<FakeIpResp> {
    let c_path = ipc_path_c()?;
    let token = bridge_token()?;
    let real_connect = real_connect_fn()?;

    let name_bytes = host.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).ok()?;

    // SAFETY: opening a Unix domain socket; FdGuard guarantees close on every exit path.
    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return None;
    }
    let fd = FdGuard(raw_fd);
    set_socket_timeouts(fd.0, 10);

    // SAFETY: `libc::sockaddr_un` is a POD C struct; zero-initialization is valid.
    let mut addr: libc::sockaddr_un = unsafe { mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let path_bytes = c_path.as_bytes_with_nul();
    if path_bytes.len() > addr.sun_path.len() {
        return None;
    }
    // SAFETY: non-overlapping copy of NUL-terminated path into sun_path (avoids c_char cast lints on aarch64).
    unsafe {
        ptr::copy_nonoverlapping(
            path_bytes.as_ptr().cast::<libc::c_char>(),
            addr.sun_path.as_mut_ptr(),
            path_bytes.len(),
        );
    }

    // SAFETY: `fd.0` is an open Unix socket and `addr` is a valid `sockaddr_un`.
    let rc = unsafe {
        real_connect(
            fd.0,
            (&raw const addr).cast(),
            mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return None;
    }

    let mut req = Vec::with_capacity(BRIDGE_TOKEN_LEN + 4 + name_bytes.len());
    req.extend_from_slice(&token);
    req.push(1u8); // op = resolve
    req.push(u8::from(want_v6));
    req.extend_from_slice(&name_len.to_be_bytes());
    req.extend_from_slice(name_bytes);

    if !write_all_fd(fd.0, &req) {
        return None;
    }

    let mut hdr = [0u8; 2];
    if !read_exact_fd(fd.0, &mut hdr) || hdr[0] != 0 {
        return None;
    }

    match hdr[1] {
        1 => {
            let mut b = [0u8; 4];
            read_exact_fd(fd.0, &mut b).then_some(FakeIpResp::V4(b))
        }
        4 => {
            let mut b = [0u8; 16];
            read_exact_fd(fd.0, &mut b).then_some(FakeIpResp::V6(b))
        }
        _ => None,
    }
}

#[inline]
fn try_lookup_service_port(name: &str) -> Option<u16> {
    if let Ok(port) = name.parse::<u16>() {
        return Some(port);
    }
    COMMON_SERVICES
        .iter()
        .find(|&&(svc, _)| svc.eq_ignore_ascii_case(name))
        .map(|&(_, port)| port)
}

fn try_resolve_service_port(service: *const libc::c_char) -> Result<u16, libc::c_int> {
    if service.is_null() {
        return Ok(0);
    }
    // SAFETY: caller guarantees `service` is a valid NUL-terminated C string when non-null.
    let Ok(s) = unsafe { CStr::from_ptr(service) }.to_str() else {
        return Err(libc::EAI_SERVICE);
    };
    try_lookup_service_port(s).ok_or(libc::EAI_SERVICE)
}

fn alloc_addrinfo(
    ip: FakeIpResp,
    port: u16,
    socktype: libc::c_int,
    protocol: libc::c_int,
    canonname: Option<*const libc::c_char>,
) -> *mut libc::addrinfo {
    let (family, addr_ptr, addr_len) = match ip {
        FakeIpResp::V4(octets) => {
            let sz = mem::size_of::<libc::sockaddr_in>();
            // SAFETY: allocating zeroed sockaddr_in via libc::calloc.
            let p = unsafe { libc::calloc(1, sz) }.cast::<libc::sockaddr_in>();
            if p.is_null() {
                return ptr::null_mut();
            }
            // SAFETY: `p` is non-null, properly aligned, and exclusively owned.
            unsafe {
                (*p).sin_family = libc::AF_INET as libc::sa_family_t;
                (*p).sin_port = port.to_be();
                (*p).sin_addr.s_addr = u32::from_ne_bytes(octets);
            }
            (
                libc::AF_INET,
                p.cast::<libc::sockaddr>(),
                sz as libc::socklen_t,
            )
        }
        FakeIpResp::V6(octets) => {
            let sz = mem::size_of::<libc::sockaddr_in6>();
            // SAFETY: allocating zeroed sockaddr_in6 via libc::calloc.
            let p = unsafe { libc::calloc(1, sz) }.cast::<libc::sockaddr_in6>();
            if p.is_null() {
                return ptr::null_mut();
            }
            // SAFETY: `p` is non-null, properly aligned, and exclusively owned.
            unsafe {
                (*p).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*p).sin6_port = port.to_be();
                (*p).sin6_addr.s6_addr = octets;
            }
            (
                libc::AF_INET6,
                p.cast::<libc::sockaddr>(),
                sz as libc::socklen_t,
            )
        }
    };

    let ai_canonname = if let Some(node_ptr) = canonname {
        // SAFETY: `node_ptr` is a valid NUL-terminated C string when `AI_CANONNAME` is set.
        let dup = unsafe { libc::strdup(node_ptr) };
        if dup.is_null() {
            // SAFETY: `addr_ptr` was allocated via `libc::calloc` above and is not yet owned elsewhere.
            unsafe { libc::free(addr_ptr.cast()) };
            return ptr::null_mut();
        }
        dup
    } else {
        ptr::null_mut()
    };

    let ai = Box::new(libc::addrinfo {
        ai_flags: 0,
        ai_family: family,
        ai_socktype: socktype,
        ai_protocol: protocol,
        ai_addrlen: addr_len,
        ai_addr: addr_ptr,
        ai_canonname,
        ai_next: ptr::null_mut(),
    });
    Box::into_raw(ai)
}

fn write_all_fd(fd: libc::c_int, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        // SAFETY: sending valid slice over open stream socket with MSG_NOSIGNAL to prevent SIGPIPE.
        let n = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), libc::MSG_NOSIGNAL) };
        if n < 0 {
            // SAFETY: `errno_ptr()` returns valid thread-local errno storage.
            let err = unsafe { *errno_ptr() };
            if err == libc::EINTR {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        data = &data[n as usize..];
    }
    true
}

fn read_exact_fd(fd: libc::c_int, mut buf: &mut [u8]) -> bool {
    while !buf.is_empty() {
        // SAFETY: reading into valid mutable slice from open fd.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            // SAFETY: `errno_ptr()` returns valid thread-local errno storage.
            let err = unsafe { *errno_ptr() };
            if err == libc::EINTR {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        buf = &mut buf[n as usize..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_nonzero_port_rejects_zero_and_invalid() {
        assert_eq!(parse_nonzero_port("0"), None);
        assert_eq!(parse_nonzero_port(""), None);
        assert_eq!(parse_nonzero_port("abc"), None);
        assert_eq!(parse_nonzero_port("65536"), None);
        assert_eq!(parse_nonzero_port("1080"), Some(1080));
        assert_eq!(parse_nonzero_port("65535"), Some(65535));
    }

    #[test]
    fn parse_hex_token_accepts_valid_32_hex_and_rejects_bad() {
        let valid = "0123456789abcdefABCDEF0123456789";
        let parsed = parse_hex_token(valid);
        assert_eq!(
            parsed,
            Some([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45,
                0x67, 0x89,
            ])
        );
        assert_eq!(parse_hex_token(""), None);
        assert_eq!(parse_hex_token("0123456789abcdef"), None);
        assert_eq!(parse_hex_token("0123456789abcdef0123456789abcdef00"), None);
        assert_eq!(parse_hex_token("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"), None);
    }

    #[test]
    fn lookup_service_port_covers_iana_and_numeric() {
        assert_eq!(try_lookup_service_port("8080"), Some(8080));
        assert_eq!(try_lookup_service_port("http"), Some(80));
        assert_eq!(try_lookup_service_port("HTTPS"), Some(443));
        assert_eq!(try_lookup_service_port("www"), Some(80));
        assert_eq!(try_lookup_service_port("http-alt"), Some(8080));
        assert_eq!(try_lookup_service_port("ssh"), Some(22));
        assert_eq!(try_lookup_service_port("domain"), Some(53));
        assert_eq!(try_lookup_service_port("smtps"), Some(465));
        assert_eq!(try_lookup_service_port("submission"), Some(587));
        assert_eq!(try_lookup_service_port("git"), Some(9418));
        assert_eq!(try_lookup_service_port("postgres"), Some(5432));
        assert_eq!(try_lookup_service_port("postgresql"), Some(5432));
        assert_eq!(try_lookup_service_port("telnet"), Some(23));
        assert_eq!(try_lookup_service_port("tftp"), Some(69));
        assert_eq!(try_lookup_service_port("unknown-service-xyz"), None);
    }

    #[test]
    fn try_resolve_service_port_returns_eai_service_on_unknown() {
        assert_eq!(try_resolve_service_port(ptr::null()), Ok(0));
        let http = CString::new("http").expect("CString");
        assert_eq!(try_resolve_service_port(http.as_ptr()), Ok(80));
        let num = CString::new("8443").expect("CString");
        assert_eq!(try_resolve_service_port(num.as_ptr()), Ok(8443));
        let unknown = CString::new("unknown-service-xyz").expect("CString");
        assert_eq!(
            try_resolve_service_port(unknown.as_ptr()),
            Err(libc::EAI_SERVICE)
        );
    }

    #[test]
    fn should_bypass_ip_proxies_loopback_port_53() {
        assert!(!should_bypass_ip(true, false, 53));
        assert!(should_bypass_ip(true, false, 80));
        assert!(should_bypass_ip(true, false, 0));
        assert!(should_bypass_ip(false, true, 53));
        assert!(should_bypass_ip(false, true, 443));
        assert!(!should_bypass_ip(false, false, 443));
        assert!(!should_bypass_ip(false, false, 53));
    }

    #[test]
    fn alloc_addrinfo_canonname_and_freeaddrinfo_frees_cleanly() {
        let host = CString::new("example.com").expect("CString");
        let ai_ptr = alloc_addrinfo(
            FakeIpResp::V4([198, 18, 0, 1]),
            443,
            libc::SOCK_STREAM,
            libc::IPPROTO_TCP,
            Some(host.as_ptr()),
        );
        assert!(!ai_ptr.is_null());

        // SAFETY: `ai_ptr` was just allocated by `alloc_addrinfo` and is non-null.
        let canon = unsafe {
            let canon_ptr = (*ai_ptr).ai_canonname;
            assert!(!canon_ptr.is_null());
            CStr::from_ptr(canon_ptr).to_str().expect("utf8").to_owned()
        };
        assert_eq!(canon, "example.com");

        {
            let mut guard = OWN_ADDRINFOS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .get_or_insert_with(HashSet::new)
                .insert(ai_ptr as usize);
        }

        // SAFETY: `ai_ptr` is owned by `OWN_ADDRINFOS` and freed exactly once here.
        unsafe { freeaddrinfo(ai_ptr) };

        let still_present = OWN_ADDRINFOS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|set| set.contains(&(ai_ptr as usize)));
        assert!(!still_present);
    }

    #[test]
    fn should_block_dgram_ip_blocks_only_non_loopback_ip() {
        assert!(should_block_dgram_ip(libc::AF_INET, false, false));
        assert!(should_block_dgram_ip(libc::AF_INET6, false, false));
        assert!(!should_block_dgram_ip(libc::AF_INET, true, false));
        assert!(!should_block_dgram_ip(libc::AF_INET6, true, false));
        assert!(!should_block_dgram_ip(libc::AF_INET, false, true));
        assert!(!should_block_dgram_ip(libc::AF_UNIX, false, false));
    }
}
