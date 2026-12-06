use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// Parsed IPv4/IPv6 transport header summary for fast packet demultiplexing.
#[derive(Debug, Clone)]
pub enum ParsedPacket<'a> {
    Tcp {
        src: SocketAddr,
        dst: SocketAddr,
        flags: u8,
    },
    Udp {
        src: SocketAddr,
        dst: SocketAddr,
        payload: &'a [u8],
    },
    Other,
}

/// Parses an IPv4 or IPv6 raw L3 packet from the TUN device.
#[must_use]
pub fn parse_ip_packet(pkt: &[u8]) -> ParsedPacket<'_> {
    if pkt.is_empty() {
        return ParsedPacket::Other;
    }
    match pkt[0] >> 4 {
        4 => parse_ipv4(pkt),
        6 => parse_ipv6(pkt),
        _ => ParsedPacket::Other,
    }
}

fn parse_ipv4(pkt: &[u8]) -> ParsedPacket<'_> {
    if pkt.len() < 20 {
        return ParsedPacket::Other;
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return ParsedPacket::Other;
    }
    // Reject non-initial or more-fragments IPv4 packets (MF=0x2000 or fragment offset != 0).
    let frag_field = u16::from_be_bytes([pkt[6], pkt[7]]);
    if (frag_field & 0x3FFF) != 0 {
        return ParsedPacket::Other;
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total_len < ihl || total_len > pkt.len() {
        return ParsedPacket::Other;
    }
    let proto = pkt[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
    parse_l4(proto, src_ip, dst_ip, &pkt[ihl..total_len])
}

fn parse_ipv6(pkt: &[u8]) -> ParsedPacket<'_> {
    if pkt.len() < 40 {
        return ParsedPacket::Other;
    }
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let end = 40 + payload_len;
    if end > pkt.len() {
        return ParsedPacket::Other;
    }
    let next_hdr = pkt[6];
    let mut src_octets = [0u8; 16];
    let mut dst_octets = [0u8; 16];
    src_octets.copy_from_slice(&pkt[8..24]);
    dst_octets.copy_from_slice(&pkt[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_octets));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octets));
    parse_l4(next_hdr, src_ip, dst_ip, &pkt[40..end])
}

fn parse_l4(proto: u8, src_ip: IpAddr, dst_ip: IpAddr, l4: &[u8]) -> ParsedPacket<'_> {
    match proto {
        IPPROTO_TCP => {
            if l4.len() < 20 {
                return ParsedPacket::Other;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let flags = l4[13];
            ParsedPacket::Tcp {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
                flags,
            }
        }
        IPPROTO_UDP => {
            if l4.len() < 8 {
                return ParsedPacket::Other;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
            if udp_len < 8 || udp_len > l4.len() {
                return ParsedPacket::Other;
            }
            ParsedPacket::Udp {
                src: SocketAddr::new(src_ip, src_port),
                dst: SocketAddr::new(dst_ip, dst_port),
                payload: &l4[8..udp_len],
            }
        }
        _ => ParsedPacket::Other,
    }
}

/// Builds a complete checksummed IPv4 or IPv6 + UDP packet ready to write to the TUN fd.
#[must_use]
pub fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            let udp_len = u16::try_from(8 + payload.len()).ok()?;
            let total_len = u16::try_from(20 + usize::from(udp_len)).ok()?;
            let mut pkt = Vec::with_capacity(usize::from(total_len));

            // IPv4 Header (20 bytes)
            pkt.push(0x45); // Version=4, IHL=5
            pkt.push(0x00); // DSCP/ECN
            pkt.extend_from_slice(&total_len.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes()); // Identification
            pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // DF flag
            pkt.push(64); // TTL
            pkt.push(IPPROTO_UDP);
            pkt.extend_from_slice(&[0, 0]); // Header checksum placeholder
            pkt.extend_from_slice(&s.ip().octets());
            pkt.extend_from_slice(&d.ip().octets());

            let ip_cksum = internet_checksum(&pkt[0..20]);
            pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

            // UDP Header (8 bytes)
            pkt.extend_from_slice(&s.port().to_be_bytes());
            pkt.extend_from_slice(&d.port().to_be_bytes());
            pkt.extend_from_slice(&udp_len.to_be_bytes());
            pkt.extend_from_slice(&[0, 0]); // UDP checksum placeholder
            pkt.extend_from_slice(payload);

            let udp_cksum = udp_checksum_v4(*s.ip(), *d.ip(), &pkt[20..]);
            pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());
            Some(pkt)
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            let udp_len = u16::try_from(8 + payload.len()).ok()?;
            let mut pkt = Vec::with_capacity(40 + usize::from(udp_len));

            // IPv6 Header (40 bytes)
            pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // Version=6
            pkt.extend_from_slice(&udp_len.to_be_bytes());
            pkt.push(IPPROTO_UDP);
            pkt.push(64); // Hop limit
            pkt.extend_from_slice(&s.ip().octets());
            pkt.extend_from_slice(&d.ip().octets());

            // UDP Header (8 bytes)
            pkt.extend_from_slice(&s.port().to_be_bytes());
            pkt.extend_from_slice(&d.port().to_be_bytes());
            pkt.extend_from_slice(&udp_len.to_be_bytes());
            pkt.extend_from_slice(&[0, 0]);
            pkt.extend_from_slice(payload);

            let udp_cksum = udp_checksum_v6(*s.ip(), *d.ip(), &pkt[40..]);
            pkt[46..48].copy_from_slice(&udp_cksum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

fn sum_bytes(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&rem) = remainder.first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    sum
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn internet_checksum(data: &[u8]) -> u16 {
    fold_checksum(sum_bytes(data))
}

fn udp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum = sum_bytes(&src.octets());
    sum += sum_bytes(&dst.octets());
    sum += u32::from(IPPROTO_UDP);
    sum += udp_segment.len() as u32;
    sum += sum_bytes(udp_segment);
    let c = fold_checksum(sum);
    if c == 0 { 0xFFFF } else { c }
}

fn udp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, udp_segment: &[u8]) -> u16 {
    let mut sum = sum_bytes(&src.octets());
    sum += sum_bytes(&dst.octets());
    sum += udp_segment.len() as u32;
    sum += u32::from(IPPROTO_UDP);
    sum += sum_bytes(udp_segment);
    let c = fold_checksum(sum);
    if c == 0 { 0xFFFF } else { c }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_and_parse_udp_v4_and_v6() {
        let s4: SocketAddr = "10.254.0.1:53".parse().expect("s4");
        let d4: SocketAddr = "10.254.0.2:45123".parse().expect("d4");
        let pkt4 = build_udp_packet(s4, d4, b"dns-reply").expect("pkt4");
        match parse_ip_packet(&pkt4) {
            ParsedPacket::Udp { src, dst, payload } => {
                assert_eq!(src, s4);
                assert_eq!(dst, d4);
                assert_eq!(payload, b"dns-reply");
            }
            _ => panic!("expected UDP v4 packet"),
        }

        let s6: SocketAddr = "[fd00:7273::1]:53".parse().expect("s6");
        let d6: SocketAddr = "[fd00:7273::2]:45124".parse().expect("d6");
        let pkt6 = build_udp_packet(s6, d6, b"dns6-reply").expect("pkt6");
        match parse_ip_packet(&pkt6) {
            ParsedPacket::Udp { src, dst, payload } => {
                assert_eq!(src, s6);
                assert_eq!(dst, d6);
                assert_eq!(payload, b"dns6-reply");
            }
            _ => panic!("expected UDP v6 packet"),
        }
    }

    #[test]
    fn rejects_ipv4_fragments_and_truncated_packets() {
        let s4: SocketAddr = "10.254.0.1:53".parse().expect("s4");
        let d4: SocketAddr = "10.254.0.2:45123".parse().expect("d4");
        let base_v4 = build_udp_packet(s4, d4, b"hello").expect("pkt4");

        // MF flag set (0x2000)
        let mut mf_pkt = base_v4.clone();
        mf_pkt[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(matches!(parse_ip_packet(&mf_pkt), ParsedPacket::Other));

        // Non-zero fragment offset (0x0001)
        let mut off_pkt = base_v4.clone();
        off_pkt[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        assert!(matches!(parse_ip_packet(&off_pkt), ParsedPacket::Other));

        // Truncated IPv4 (total_len > pkt.len())
        let trunc_v4 = &base_v4[..base_v4.len() - 1];
        assert!(matches!(parse_ip_packet(trunc_v4), ParsedPacket::Other));

        // Truncated IPv6 (40 + payload_len > pkt.len())
        let s6: SocketAddr = "[fd00:7273::1]:53".parse().expect("s6");
        let d6: SocketAddr = "[fd00:7273::2]:45124".parse().expect("d6");
        let base_v6 = build_udp_packet(s6, d6, b"hello").expect("pkt6");
        let trunc_v6 = &base_v6[..base_v6.len() - 1];
        assert!(matches!(parse_ip_packet(trunc_v6), ParsedPacket::Other));

        // Truncated UDP (udp_len > l4.len())
        let mut bad_udp = base_v4.clone();
        bad_udp[24..26].copy_from_slice(&999u16.to_be_bytes());
        assert!(matches!(parse_ip_packet(&bad_udp), ParsedPacket::Other));

        // TCP header shorter than 20 bytes
        let mut short_tcp = vec![0u8; 20 + 19];
        short_tcp[0] = 0x45;
        short_tcp[2..4].copy_from_slice(&(39u16).to_be_bytes());
        short_tcp[9] = IPPROTO_TCP;
        assert!(matches!(parse_ip_packet(&short_tcp), ParsedPacket::Other));
    }
}
