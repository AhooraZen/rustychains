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

    loop {
        if pos >= packet.len() {
            return Err(RustyError::Dns("unexpected EOF in DNS QNAME".to_string()));
        }
        let len = packet[pos];
        if len == 0 {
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
            pos = ptr;
            hops += 1;
            if hops > 32 {
                return Err(RustyError::Dns("DNS pointer loop detected".to_string()));
            }
        } else {
            let label_len = usize::from(len);
            pos += 1;
            if pos + label_len > packet.len() {
                return Err(RustyError::Dns("truncated DNS label".to_string()));
            }
            labels.push(String::from_utf8_lossy(&packet[pos..pos + label_len]).into_owned());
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
    match forward_dns_over_proxy_tcp(query, chain).await {
        Ok(resp) => Ok(resp),
        Err(tcp_err) => {
            if let Ok(resp) = forward_dns_over_socks5_udp(query, chain).await {
                return Ok(resp);
            }
            debug!("DNS upstream forwarding failed: {tcp_err}");
            Ok(build_servfail_response(query, &q))
        }
    }
}

async fn forward_dns_over_proxy_tcp(query: &[u8], chain: &Arc<ProxyChain>) -> Result<Vec<u8>> {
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

    timeout(io_timeout, io_fut)
        .await
        .map_err(|_| RustyError::Timeout(io_timeout.as_millis() as u64))?
        .map_err(RustyError::Io)
}

async fn forward_dns_over_socks5_udp(query: &[u8], chain: &Arc<ProxyChain>) -> Result<Vec<u8>> {
    let upstream = parse_upstream_dns(&chain.config().upstream_dns)?;
    let relay = chain.dial_udp_associate().await?;
    relay.send_to(&upstream, query).await?;
    let mut buf = vec![0u8; 4096];
    let (_, n) = timeout(chain.config().io_timeout, relay.recv_from(&mut buf))
        .await
        .map_err(|_| RustyError::Timeout(chain.config().io_timeout.as_millis() as u64))??;
    buf.truncate(n);
    Ok(buf)
}

fn parse_upstream_dns(spec: &str) -> Result<TargetAddr> {
    if let Ok(sa) = spec.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(sa));
    }
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return Ok(TargetAddr::Ip(SocketAddr::new(ip, 53)));
    }
    if let Some((host, port_str)) = spec.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return Ok(TargetAddr::Domain(
            host.trim_matches(|c| c == '[' || c == ']').to_string(),
            port,
        ));
    }
    Ok(TargetAddr::Domain(spec.to_string(), 53))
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
}
