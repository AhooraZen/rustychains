use crate::config::DnsMode;
use crate::error::{Result, RustyError};
use crate::proxy::TargetAddr;
use crate::proxy::chain::ProxyChain;
use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tracing::debug;

const MAX_FAKE_IP_ENTRIES: usize = 65_536;
const V4_POOL_SIZE: u32 = 131_070;
const FAKE_V6_PREFIX: u64 = 0xfd00_fafa_0000_0000;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;

/// Canonical UNIX domain socket paths for system DNS/mDNS resolver daemons.
pub const DNS_DAEMON_SOCKETS: &[&str] = &[
    "/run/systemd/resolve/io.systemd.Resolve",
    "/run/systemd/resolve/io.systemd.Resolve.Monitor",
    "/var/run/nscd/socket",
    "/run/avahi-daemon/socket",
    "/dev/socket/dnsproxyd",
    "/dev/socket/mdnsd",
];

/// Validates that a domain name contains no control chars, whitespace, or NUL bytes
/// (prevents HTTP CONNECT header injection and SOCKS4a NUL truncation).
pub fn validate_domain_name(domain: &str) -> Result<()> {
    if domain.is_empty() || domain.len() > 255 {
        return Err(RustyError::InvalidTarget(format!(
            "domain length out of bounds: {}",
            domain.len()
        )));
    }
    if domain
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b':'))
    {
        return Err(RustyError::InvalidTarget(
            "domain contains forbidden control or authority characters".to_string(),
        ));
    }
    Ok(())
}

/// Lock-free prefix fast-path + `RwLock` bidirectional Fake-IP <-> Domain table
/// using RFC 2544 (`198.18.0.0/15`) and `fd00:fafa::/64`.
#[derive(Debug)]
pub struct FakeIpTable {
    prefix_v4: u32,
    inner: RwLock<FakeIpInner>,
}

#[derive(Debug)]
struct FakeIpInner {
    next_v4: u32,
    next_v6: u64,
    v4_to_domain: HashMap<Ipv4Addr, String>,
    domain_to_v4: HashMap<String, Ipv4Addr>,
    v4_order: VecDeque<Ipv4Addr>,
    v6_to_domain: HashMap<Ipv6Addr, String>,
    domain_to_v6: HashMap<String, Ipv6Addr>,
    v6_order: VecDeque<Ipv6Addr>,
}

impl FakeIpTable {
    #[must_use]
    pub fn new(prefix_v4: Ipv4Addr) -> Arc<Self> {
        let base = u32::from(prefix_v4) & 0xFFFE_0000; // /15 mask
        Arc::new(Self {
            prefix_v4: base,
            inner: RwLock::new(FakeIpInner {
                next_v4: 0,
                next_v6: 0,
                v4_to_domain: HashMap::new(),
                domain_to_v4: HashMap::new(),
                v4_order: VecDeque::new(),
                v6_to_domain: HashMap::new(),
                domain_to_v6: HashMap::new(),
                v6_order: VecDeque::new(),
            }),
        })
    }

    #[inline]
    fn is_fake_v4(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & 0xFFFE_0000) == self.prefix_v4
    }

    #[inline]
    fn is_fake_v6(ip: Ipv6Addr) -> bool {
        ((u128::from(ip) >> 64) as u64) == FAKE_V6_PREFIX
    }

    /// Allocates or retrieves a deterministic Fake-IPv4 for `domain`.
    pub fn allocate_v4(&self, domain: &str) -> Ipv4Addr {
        let key = normalize_domain(domain);
        // Fast read-lock check
        if let Some(&ip) = self.inner.read().domain_to_v4.get(&key) {
            return ip;
        }
        let mut guard = self.inner.write();
        if let Some(&ip) = guard.domain_to_v4.get(&key) {
            return ip;
        }
        if guard.v4_order.len() >= MAX_FAKE_IP_ENTRIES
            && let Some(oldest) = guard.v4_order.pop_front()
            && let Some(old_dom) = guard.v4_to_domain.remove(&oldest)
        {
            guard.domain_to_v4.remove(&old_dom);
        }

        // Allocate next free offset in 1..=131_070 without wrap-around collision.
        let ip = loop {
            let offset = 1 + (guard.next_v4 % V4_POOL_SIZE);
            guard.next_v4 = guard.next_v4.wrapping_add(1);
            let candidate = Ipv4Addr::from(self.prefix_v4 | offset);
            if !guard.v4_to_domain.contains_key(&candidate) {
                break candidate;
            }
        };

        guard.v4_to_domain.insert(ip, key.clone());
        guard.domain_to_v4.insert(key, ip);
        guard.v4_order.push_back(ip);
        ip
    }

    /// Allocates or retrieves a deterministic Fake-IPv6 for `domain`.
    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        let key = normalize_domain(domain);
        if let Some(&ip) = self.inner.read().domain_to_v6.get(&key) {
            return ip;
        }
        let mut guard = self.inner.write();
        if let Some(&ip) = guard.domain_to_v6.get(&key) {
            return ip;
        }
        if guard.v6_order.len() >= MAX_FAKE_IP_ENTRIES
            && let Some(oldest) = guard.v6_order.pop_front()
            && let Some(old_dom) = guard.v6_to_domain.remove(&oldest)
        {
            guard.domain_to_v6.remove(&old_dom);
        }

        let ip = loop {
            guard.next_v6 = guard.next_v6.wrapping_add(1);
            let host = guard.next_v6.max(1);
            let raw = (u128::from(FAKE_V6_PREFIX) << 64) | u128::from(host);
            let candidate = Ipv6Addr::from(raw);
            if !guard.v6_to_domain.contains_key(&candidate) {
                break candidate;
            }
        };

        guard.v6_to_domain.insert(ip, key.clone());
        guard.domain_to_v6.insert(key, ip);
        guard.v6_order.push_back(ip);
        ip
    }

    /// Resolves a Fake-IP back to its original domain name, using a lock-free prefix fast-path.
    #[inline]
    #[must_use]
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let ip = crate::bypass::unmap_ipv4(ip);
        match ip {
            IpAddr::V4(v4) => {
                if !self.is_fake_v4(v4) {
                    return None;
                }
                self.inner.read().v4_to_domain.get(&v4).cloned()
            }
            IpAddr::V6(v6) => {
                if !Self::is_fake_v6(v6) {
                    return None;
                }
                self.inner.read().v6_to_domain.get(&v6).cloned()
            }
        }
    }

    /// Converts a destination `SocketAddr` into a `TargetAddr::Domain` if the IP is a Fake-IP,
    /// or `TargetAddr::Ip` otherwise.
    #[inline]
    #[must_use]
    pub fn resolve_target(&self, dst: SocketAddr) -> TargetAddr {
        if let Some(domain) = self.lookup(dst.ip()) {
            TargetAddr::Domain(domain, dst.port())
        } else {
            TargetAddr::Ip(dst)
        }
    }
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Parsed first question from a DNS query packet.
#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub tx_id: u16,
    pub flags: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

/// Parses the header and first question of an RFC 1035 DNS wire packet.
pub fn parse_dns_query(packet: &[u8]) -> Result<DnsQuestion> {
    if packet.len() < 12 {
        return Err(RustyError::Dns(
            "DNS packet shorter than 12 bytes".to_string(),
        ));
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return Err(RustyError::Dns("DNS query has QDCOUNT=0".to_string()));
    }

    let (name, mut offset) = parse_qname(packet, 12)?;
    if offset + 4 > packet.len() {
        return Err(RustyError::Dns(
            "truncated DNS question section".to_string(),
        ));
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    offset += 4;

    Ok(DnsQuestion {
        tx_id,
        flags,
        name,
        qtype,
        qclass,
        question_end: offset,
    })
}

fn parse_qname(packet: &[u8], start: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = start;
    let mut hops = 0usize;
    let mut wire_len = 0usize;

    loop {
        if pos >= packet.len() {
            return Err(RustyError::Dns("unexpected EOF in DNS QNAME".to_string()));
        }
        let len = packet[pos];
        if len == 0 {
            wire_len += 1;
            if wire_len > 255 {
                return Err(RustyError::Dns(
                    "DNS QNAME exceeds 255-byte wire limit".to_string(),
                ));
            }
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err(RustyError::Dns(
                    "truncated DNS compression pointer".to_string(),
                ));
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            let ptr = usize::from(u16::from_be_bytes([len & 0x3F, packet[pos + 1]]));
            if ptr < 12 || ptr >= pos {
                return Err(RustyError::Dns(
                    "invalid DNS compression pointer offset".to_string(),
                ));
            }
            pos = ptr;
            hops += 1;
            if hops > 32 {
                return Err(RustyError::Dns("DNS pointer loop detected".to_string()));
            }
        } else {
            if (len & 0xC0) != 0 {
                return Err(RustyError::Dns(format!(
                    "unsupported DNS label type byte 0x{len:02x}"
                )));
            }
            let label_len = usize::from(len);
            wire_len += 1 + label_len;
            if wire_len >= 255 {
                return Err(RustyError::Dns(
                    "DNS QNAME exceeds 255-byte wire limit".to_string(),
                ));
            }
            pos += 1;
            if pos + label_len > packet.len() {
                return Err(RustyError::Dns("truncated DNS label".to_string()));
            }
            let raw_label = &packet[pos..pos + label_len];
            if raw_label
                .iter()
                .any(|&b| !b.is_ascii() || b.is_ascii_control())
            {
                return Err(RustyError::Dns(
                    "DNS label contains non-ASCII or control bytes".to_string(),
                ));
            }
            let label = std::str::from_utf8(raw_label)
                .map_err(|_| RustyError::Dns("invalid UTF-8 in DNS label".to_string()))?;
            labels.push(label.to_string());
            pos += label_len;
        }
    }

    Ok((labels.join("."), end_pos))
}

/// Synthesizes a valid RFC 1035 DNS response for an `A` or `AAAA` query.
#[must_use]
pub fn build_ip_response(query: &[u8], q: &DnsQuestion, ip: IpAddr) -> Vec<u8> {
    let rd_len: u16 = match ip {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 16,
    };
    let mut resp = Vec::with_capacity(q.question_end + 16 + usize::from(rd_len));
    let rd = q.flags & 0x0100;
    let resp_flags = 0x8080 | rd;
    resp.extend_from_slice(&q.tx_id.to_be_bytes());
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    resp.extend_from_slice(&query[12..q.question_end]);

    // Answer RR: pointer to offset 12 (0xC00C)
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&q.qtype.to_be_bytes());
    resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL = 60s
    resp.extend_from_slice(&rd_len.to_be_bytes());
    match ip {
        IpAddr::V4(v4) => resp.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => resp.extend_from_slice(&v6.octets()),
    }
    resp
}

/// Builds a SERVFAIL response when upstream resolution fails.
#[must_use]
pub fn build_servfail_response(query: &[u8], q: &DnsQuestion) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.question_end);
    let rd = q.flags & 0x0100;
    let resp_flags = 0x8082 | rd; // QR=1, RA=1, RCODE=2 (SERVFAIL)
    resp.extend_from_slice(&q.tx_id.to_be_bytes());
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query[12..q.question_end]);
    resp
}

/// Handles an intercepted raw DNS wire query according to `DnsMode`.
pub async fn handle_dns_query(
    query: &[u8],
    chain: &Arc<ProxyChain>,
    fake_ips: &Arc<FakeIpTable>,
) -> Result<Vec<u8>> {
    chain.stats().inc_dns();
    let q = parse_dns_query(query)?;

    let norm = normalize_domain(&q.name);
    if norm == "localhost" {
        if q.qtype == QTYPE_A {
            return Ok(build_ip_response(
                query,
                &q,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ));
        }
        if q.qtype == QTYPE_AAAA {
            return Ok(build_ip_response(
                query,
                &q,
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ));
        }
    }

    if chain.config().dns_mode == DnsMode::FakeIp && q.qclass == QCLASS_IN {
        if validate_domain_name(&q.name).is_err() {
            return Ok(build_servfail_response(query, &q));
        }
        if q.qtype == QTYPE_A {
            let fake = fake_ips.allocate_v4(&q.name);
            chain.stats().inc_dns_fake_ip();
            debug!("DNS Fake-IP A: {} -> {fake}", q.name);
            return Ok(build_ip_response(query, &q, IpAddr::V4(fake)));
        }
        if q.qtype == QTYPE_AAAA {
            let fake = fake_ips.allocate_v6(&q.name);
            chain.stats().inc_dns_fake_ip();
            debug!("DNS Fake-IP AAAA: {} -> {fake}", q.name);
            return Ok(build_ip_response(query, &q, IpAddr::V6(fake)));
        }
    }

    debug!(
        "DNS proxy forward: {} (qtype={}) -> {}",
        q.name,
        q.qtype,
        chain.config().upstream_dns
    );
    match forward_dns_over_proxy_tcp(query, q.tx_id, chain).await {
        Ok(resp) => Ok(resp),
        Err(tcp_err) => {
            if let Ok(resp) = forward_dns_over_socks5_udp(query, q.tx_id, chain).await {
                return Ok(resp);
            }
            debug!("DNS upstream forwarding failed: {tcp_err}");
            Ok(build_servfail_response(query, &q))
        }
    }
}

fn validate_dns_response(resp: &[u8], expected_tx_id: u16) -> Result<()> {
    if resp.len() < 12 {
        return Err(RustyError::Dns(format!(
            "upstream DNS response too short: {} bytes",
            resp.len()
        )));
    }
    let resp_tx_id = u16::from_be_bytes([resp[0], resp[1]]);
    if resp_tx_id != expected_tx_id {
        return Err(RustyError::Dns(format!(
            "upstream DNS tx_id mismatch: expected 0x{expected_tx_id:04x}, got 0x{resp_tx_id:04x}"
        )));
    }
    Ok(())
}

async fn forward_dns_over_proxy_tcp(
    query: &[u8],
    expected_tx_id: u16,
    chain: &Arc<ProxyChain>,
) -> Result<Vec<u8>> {
    let upstream = parse_upstream_dns(&chain.config().upstream_dns)?;
    let io_timeout = chain.config().io_timeout;
    let mut stream = chain.dial_tcp(&upstream).await?;
    let len = u16::try_from(query.len())
        .map_err(|_| RustyError::Dns("DNS query exceeds 65535 bytes".to_string()))?;

    let io_fut = async {
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(query).await?;
        stream.flush().await?;

        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        Ok::<Vec<u8>, std::io::Error>(resp)
    };

    let resp = timeout(io_timeout, io_fut)
        .await
        .map_err(|_| RustyError::Timeout(io_timeout.as_millis() as u64))?
        .map_err(RustyError::Io)?;
    validate_dns_response(&resp, expected_tx_id)?;
    Ok(resp)
}

async fn forward_dns_over_socks5_udp(
    query: &[u8],
    expected_tx_id: u16,
    chain: &Arc<ProxyChain>,
) -> Result<Vec<u8>> {
    let upstream = parse_upstream_dns(&chain.config().upstream_dns)?;
    let relay = chain.dial_udp_associate().await?;
    relay.send_to(&upstream, query).await?;
    let mut buf = vec![0u8; 4096];
    let (_, n) = timeout(chain.config().io_timeout, relay.recv_from(&mut buf))
        .await
        .map_err(|_| RustyError::Timeout(chain.config().io_timeout.as_millis() as u64))??;
    buf.truncate(n);
    validate_dns_response(&buf, expected_tx_id)?;
    Ok(buf)
}

/// Parses an upstream DNS server specification (`ip`, `ip:port`, `[ipv6]:port`, `host`, or `host:port`).
pub fn parse_upstream_dns(spec: &str) -> Result<TargetAddr> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err(RustyError::Config(
            "upstream_dns must not be empty".to_string(),
        ));
    }
    if let Ok(sa) = spec.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err(RustyError::Config(
                "upstream_dns port 0 is not allowed".to_string(),
            ));
        }
        return Ok(TargetAddr::Ip(sa));
    }
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return Ok(TargetAddr::Ip(SocketAddr::new(ip, 53)));
    }
    if let Some(after_open) = spec.strip_prefix('[') {
        let (ip_str, rest) = after_open.split_once(']').ok_or_else(|| {
            RustyError::Config(format!("unclosed IPv6 bracket in upstream_dns '{spec}'"))
        })?;
        let ip: Ipv6Addr = ip_str.parse().map_err(|_| {
            RustyError::Config(format!("invalid IPv6 address in upstream_dns '{spec}'"))
        })?;
        let port = if rest.is_empty() {
            53
        } else if let Some(port_str) = rest.strip_prefix(':') {
            let p = port_str.parse::<u16>().map_err(|_| {
                RustyError::Config(format!("invalid port in upstream_dns '{spec}'"))
            })?;
            if p == 0 {
                return Err(RustyError::Config(
                    "upstream_dns port 0 is not allowed".to_string(),
                ));
            }
            p
        } else {
            return Err(RustyError::Config(format!("invalid upstream_dns '{spec}'")));
        };
        return Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)));
    }

    let (host, port) = match spec.rsplit_once(':') {
        Some((h, port_str)) => {
            if h.contains(':') {
                return Err(RustyError::Config(format!(
                    "IPv6 upstream_dns must be bracketed: '{spec}'"
                )));
            }
            let p = port_str.parse::<u16>().map_err(|_| {
                RustyError::Config(format!("invalid port in upstream_dns '{spec}'"))
            })?;
            if p == 0 {
                return Err(RustyError::Config(
                    "upstream_dns port 0 is not allowed".to_string(),
                ));
            }
            (h, p)
        }
        None => (spec, 53),
    };

    if host.is_empty() || host.contains('[') || host.contains(']') {
        return Err(RustyError::Config(format!(
            "invalid host in upstream_dns '{spec}'"
        )));
    }
    validate_domain_name(host)?;
    Ok(TargetAddr::Domain(host.to_string(), port))
}

/// Builds a minimal RFC 1035 DNS query packet for `A` (`want_v6 == false`) or `AAAA` (`want_v6 == true`).
pub fn build_dns_query(tx_id: u16, host: &str, want_v6: bool) -> Result<Vec<u8>> {
    validate_domain_name(host)?;
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(RustyError::Dns(format!("invalid DNS label in '{host}'")));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    let qtype = if want_v6 { QTYPE_AAAA } else { QTYPE_A };
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(pkt)
}

/// Parses the first matching `A` or `AAAA` answer record from an RFC 1035 DNS wire response.
pub fn parse_first_ip_answer(resp: &[u8], want_v6: bool) -> Result<Option<IpAddr>> {
    if resp.len() < 12 {
        return Err(RustyError::Dns(
            "DNS response shorter than 12 bytes".to_string(),
        ));
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (_, next) = parse_qname(resp, offset)?;
        if next + 4 > resp.len() {
            return Err(RustyError::Dns(
                "truncated DNS question in response".to_string(),
            ));
        }
        offset = next + 4;
    }
    let want_type = if want_v6 { QTYPE_AAAA } else { QTYPE_A };
    for _ in 0..ancount {
        let (_, next) = parse_qname(resp, offset)?;
        if next + 10 > resp.len() {
            return Err(RustyError::Dns("truncated DNS answer RR".to_string()));
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rclass = u16::from_be_bytes([resp[next + 2], resp[next + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([resp[next + 8], resp[next + 9]]));
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > resp.len() {
            return Err(RustyError::Dns("truncated DNS RDATA".to_string()));
        }
        if rclass == QCLASS_IN && rtype == want_type {
            if !want_v6 && rdlen == 4 {
                return Ok(Some(IpAddr::V4(Ipv4Addr::new(
                    resp[rdata_start],
                    resp[rdata_start + 1],
                    resp[rdata_start + 2],
                    resp[rdata_start + 3],
                ))));
            }
            if want_v6 && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&resp[rdata_start..rdata_end]);
                return Ok(Some(IpAddr::V6(Ipv6Addr::from(octets))));
            }
        }
        offset = rdata_end;
    }
    Ok(None)
}

/// Resolves a hostname to a real IPv4/IPv6 address through the proxy chain (`DnsMode::Proxy`).
pub async fn resolve_host_via_proxy(
    host: &str,
    want_v6: bool,
    chain: &Arc<ProxyChain>,
) -> Result<Option<IpAddr>> {
    let tx_id: u16 = rand::random();
    let query = build_dns_query(tx_id, host, want_v6)?;
    let resp = match forward_dns_over_proxy_tcp(&query, tx_id, chain).await {
        Ok(r) => r,
        Err(_) => forward_dns_over_socks5_udp(&query, tx_id, chain).await?,
    };
    parse_first_ip_answer(&resp, want_v6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_allocation_and_lookup() {
        let table = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));
        let ip1 = table.allocate_v4("secret.internal");
        let ip2 = table.allocate_v4("SECRET.INTERNAL.");
        assert_eq!(ip1, ip2);
        assert_eq!(ip1.octets()[0], 198);
        assert_eq!(
            table.lookup(IpAddr::V4(ip1)).as_deref(),
            Some("secret.internal")
        );
        // Fast-path non-fake IP returns None without locking
        assert_eq!(table.lookup(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))), None);

        let ip6 = table.allocate_v6("v6.internal");
        assert_eq!(
            table.lookup(IpAddr::V6(ip6)).as_deref(),
            Some("v6.internal")
        );
    }

    #[test]
    fn domain_validation_rejects_injection() {
        assert!(validate_domain_name("example.com").is_ok());
        assert!(validate_domain_name("evil.com\r\nX-Injected: 1").is_err());
        assert!(validate_domain_name("evil.com\0ignored").is_err());
    }

    #[test]
    fn parse_and_synthesize_dns_a_query() {
        let query: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let q = parse_dns_query(&query).expect("parse");
        assert_eq!(q.tx_id, 0x1234);
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, QTYPE_A);

        let fake = Ipv4Addr::new(198, 18, 0, 42);
        let resp = build_ip_response(&query, &q, IpAddr::V4(fake));
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(&resp[resp.len() - 4..], &[198, 18, 0, 42]);
    }

    #[test]
    fn compression_pointer_loop_rejected() {
        let bad = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_query(&bad).is_err());
    }

    #[test]
    fn lookup_unmaps_ipv4_mapped_ipv6() {
        let table = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));
        let ip4 = table.allocate_v4("mapped.internal");
        let mapped = IpAddr::V6(ip4.to_ipv6_mapped());
        assert_eq!(table.lookup(mapped).as_deref(), Some("mapped.internal"));
    }

    #[test]
    fn parse_qname_hardening() {
        // Invalid label type (0x41)
        let bad_label_type = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x41, b'a',
            0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_query(&bad_label_type).is_err());

        // Pointer into header (< 12)
        let ptr_header = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x02,
            0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_query(&ptr_header).is_err());

        // Forward pointer (>= pos)
        let ptr_forward = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0E,
            0x01, b'a', 0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_query(&ptr_forward).is_err());

        // Non-ASCII byte in label
        let non_ascii = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xFF,
            0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_query(&non_ascii).is_err());

        // Wire length > 255 bytes (four 63-byte labels = 4 * 64 = 256 + 1 = 257 > 255)
        let mut too_long = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for _ in 0..4 {
            too_long.push(63);
            too_long.extend_from_slice(&[b'a'; 63]);
        }
        too_long.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
        assert!(parse_dns_query(&too_long).is_err());
    }

    #[test]
    fn validate_dns_response_checks_len_and_tx_id() {
        assert!(validate_dns_response(&[0u8; 11], 0x1234).is_err());
        let mut resp = vec![0u8; 12];
        resp[0] = 0x12;
        resp[1] = 0x35;
        assert!(validate_dns_response(&resp, 0x1234).is_err());
        resp[1] = 0x34;
        assert!(validate_dns_response(&resp, 0x1234).is_ok());
    }

    #[test]
    fn parse_upstream_dns_validation() {
        assert_eq!(
            parse_upstream_dns("1.1.1.1").expect("ip"),
            TargetAddr::Ip("1.1.1.1:53".parse().expect("sa"))
        );
        assert_eq!(
            parse_upstream_dns("[2606:4700:4700::1111]:5353").expect("v6"),
            TargetAddr::Ip("[2606:4700:4700::1111]:5353".parse().expect("sa"))
        );
        assert_eq!(
            parse_upstream_dns("dns.quad9.net:853").expect("domain"),
            TargetAddr::Domain("dns.quad9.net".to_string(), 853)
        );
        assert!(parse_upstream_dns("").is_err());
        assert!(parse_upstream_dns(":53").is_err());
        assert!(parse_upstream_dns("1.1.1.1:0").is_err());
        assert!(parse_upstream_dns("dns.quad9.net:0").is_err());
        assert!(parse_upstream_dns("dns.quad9.net:abc").is_err());
        assert!(parse_upstream_dns("bad host/path:53").is_err());
    }

    #[test]
    fn build_query_and_parse_first_ip_answer_v4_and_v6() {
        let q4 = build_dns_query(0x1234, "example.com", false).expect("q4");
        let parsed4 = parse_dns_query(&q4).expect("parse q4");
        let resp4 = build_ip_response(&q4, &parsed4, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(
            parse_first_ip_answer(&resp4, false).expect("ans4"),
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );

        let q6 = build_dns_query(0x5678, "example.com", true).expect("q6");
        let parsed6 = parse_dns_query(&q6).expect("parse q6");
        let target_v6: Ipv6Addr = "2606:2800:220:1::1".parse().expect("v6");
        let resp6 = build_ip_response(&q6, &parsed6, IpAddr::V6(target_v6));
        assert_eq!(
            parse_first_ip_answer(&resp6, true).expect("ans6"),
            Some(IpAddr::V6(target_v6))
        );
    }
}
