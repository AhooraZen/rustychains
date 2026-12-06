use crate::config::ProxyHop;
use crate::error::{Result, RustyError};
use crate::proxy::{BoxedStream, TargetAddr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

const SOCKS5_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Performs SOCKS5 authentication + `CONNECT` handshake on an existing stream.
pub async fn handshake_connect(
    stream: &mut BoxedStream,
    hop: &ProxyHop,
    target: &TargetAddr,
) -> Result<()> {
    let hop_name = hop.display_addr();
    authenticate(stream, hop, &hop_name).await?;

    let mut req = Vec::with_capacity(32);
    req.push(SOCKS5_VERSION);
    req.push(CMD_CONNECT);
    req.push(0x00); // RSV
    encode_target_addr(&mut req, target, &hop_name)?;
    stream.write_all(&req).await?;
    stream.flush().await?;

    let _bound = read_reply(stream, &hop_name).await?;
    Ok(())
}

/// An active SOCKS5 UDP ASSOCIATE session.
/// Dropping this struct closes the TCP control connection, terminating the relay cleanly.
pub struct Socks5UdpRelay {
    _control_stream: parking_lot::Mutex<BoxedStream>,
    pub udp_socket: UdpSocket,
    pub relay_addr: SocketAddr,
}

impl Socks5UdpRelay {
    /// Sends a UDP datagram to `target` through the SOCKS5 UDP relay.
    pub async fn send_to(&self, target: &TargetAddr, payload: &[u8]) -> Result<()> {
        let packet = encode_udp_datagram(target, payload)?;
        self.udp_socket.send_to(&packet, self.relay_addr).await?;
        Ok(())
    }

    /// Receives a UDP datagram from the SOCKS5 UDP relay, returning `(source_target, payload)`.
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(TargetAddr, usize)> {
        let (n, _) = self.udp_socket.recv_from(buf).await?;
        let (src, data_offset) = decode_udp_datagram(&buf[..n])?;
        let payload_len = n - data_offset;
        buf.copy_within(data_offset..n, 0);
        Ok((src, payload_len))
    }
}

/// Performs SOCKS5 `UDP ASSOCIATE` over `control_stream` and binds a local UDP socket.
pub async fn handshake_udp_associate(
    mut control_stream: BoxedStream,
    hop: &ProxyHop,
    proxy_peer_ip: IpAddr,
) -> Result<Socks5UdpRelay> {
    let hop_name = hop.display_addr();
    authenticate(&mut control_stream, hop, &hop_name).await?;

    // Request UDP ASSOCIATE with 0.0.0.0:0 (or [::]:0)
    let mut req = Vec::with_capacity(22);
    req.push(SOCKS5_VERSION);
    req.push(CMD_UDP_ASSOCIATE);
    req.push(0x00);
    match proxy_peer_ip {
        IpAddr::V4(_) => {
            req.push(ATYP_IPV4);
            req.extend_from_slice(&[0, 0, 0, 0]);
        }
        IpAddr::V6(_) => {
            req.push(ATYP_IPV6);
            req.extend_from_slice(&[0u8; 16]);
        }
    }
    req.extend_from_slice(&0u16.to_be_bytes());
    control_stream.write_all(&req).await?;
    control_stream.flush().await?;

    let bound = read_reply(&mut control_stream, &hop_name).await?;
    let relay_addr = match bound {
        TargetAddr::Ip(mut sa) => {
            if sa.ip().is_unspecified() {
                sa.set_ip(proxy_peer_ip);
            }
            sa
        }
        TargetAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), port))
            .await?
            .next()
            .ok_or_else(|| RustyError::ProxyProtocol {
                hop: hop_name.clone(),
                message: format!("unable to resolve UDP relay domain '{host}'"),
            })?,
    };

    let bind_addr = match relay_addr {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let udp_socket = UdpSocket::bind(bind_addr).await?;

    Ok(Socks5UdpRelay {
        _control_stream: parking_lot::Mutex::new(control_stream),
        udp_socket,
        relay_addr,
    })
}

async fn authenticate(stream: &mut BoxedStream, hop: &ProxyHop, hop_name: &str) -> Result<()> {
    let mut methods = vec![AUTH_NONE];
    if hop.auth.is_some() {
        methods.push(AUTH_USERPASS);
    }

    let mut greeting = Vec::with_capacity(2 + methods.len());
    greeting.push(SOCKS5_VERSION);
    greeting.push(methods.len() as u8);
    greeting.extend_from_slice(&methods);
    stream.write_all(&greeting).await?;
    stream.flush().await?;

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != SOCKS5_VERSION {
        return Err(RustyError::ProxyProtocol {
            hop: hop_name.to_string(),
            message: format!("unexpected SOCKS version {}", resp[0]),
        });
    }

    match resp[1] {
        AUTH_NONE => Ok(()),
        AUTH_USERPASS => {
            let auth = hop.auth.as_ref().ok_or_else(|| RustyError::ProxyAuth {
                hop: hop_name.to_string(),
            })?;
            let user = auth.username.as_bytes();
            let pass = auth.password.as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                return Err(RustyError::ProxyProtocol {
                    hop: hop_name.to_string(),
                    message: "SOCKS5 username or password exceeds 255 bytes".to_string(),
                });
            }
            let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
            auth_req.push(0x01); // subnegotiation version
            auth_req.push(user.len() as u8);
            auth_req.extend_from_slice(user);
            auth_req.push(pass.len() as u8);
            auth_req.extend_from_slice(pass);
            stream.write_all(&auth_req).await?;
            stream.flush().await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(RustyError::ProxyAuth {
                    hop: hop_name.to_string(),
                });
            }
            Ok(())
        }
        AUTH_NO_ACCEPTABLE => Err(RustyError::ProxyAuth {
            hop: hop_name.to_string(),
        }),
        other => Err(RustyError::ProxyProtocol {
            hop: hop_name.to_string(),
            message: format!("unsupported SOCKS5 auth method {other:#x}"),
        }),
    }
}

fn encode_target_addr(buf: &mut Vec<u8>, target: &TargetAddr, hop_name: &str) -> Result<()> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(domain, port) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err(RustyError::ProxyProtocol {
                    hop: hop_name.to_string(),
                    message: format!("invalid SOCKS5 domain length: {}", bytes.len()),
                });
            }
            buf.push(ATYP_DOMAIN);
            buf.push(bytes.len() as u8);
            buf.extend_from_slice(bytes);
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn read_reply(stream: &mut BoxedStream, hop_name: &str) -> Result<TargetAddr> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS5_VERSION {
        return Err(RustyError::ProxyProtocol {
            hop: hop_name.to_string(),
            message: format!("invalid SOCKS5 reply version {}", header[0]),
        });
    }
    if header[1] != 0x00 {
        let reason = match header[1] {
            0x01 => "general SOCKS server failure",
            0x02 => "connection not allowed by ruleset",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "connection refused",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            _ => "unknown SOCKS5 error",
        };
        return Err(RustyError::ProxyProtocol {
            hop: hop_name.to_string(),
            message: format!("{reason} (rep={:#x})", header[1]),
        });
    }

    match header[3] {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            stream.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            stream.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let len = usize::from(len_buf[0]);
            let mut buf = vec![0u8; len + 2];
            stream.read_exact(&mut buf).await?;
            let domain = String::from_utf8_lossy(&buf[..len]).into_owned();
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            Ok(TargetAddr::Domain(domain, port))
        }
        other => Err(RustyError::ProxyProtocol {
            hop: hop_name.to_string(),
            message: format!("unknown SOCKS5 reply ATYP {other:#x}"),
        }),
    }
}

/// Encodes an RFC 1928 SOCKS5 UDP request datagram.
pub fn encode_udp_datagram(target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2), FRAG=0
    encode_target_addr(&mut out, target, "socks5-udp")?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes an RFC 1928 SOCKS5 UDP response datagram, returning `(source_addr, payload_offset)`.
pub fn decode_udp_datagram(packet: &[u8]) -> Result<(TargetAddr, usize)> {
    if packet.len() < 4 {
        return Err(RustyError::ProxyProtocol {
            hop: "socks5-udp".to_string(),
            message: "UDP packet shorter than 4 bytes".to_string(),
        });
    }
    if packet[2] != 0x00 {
        return Err(RustyError::ProxyProtocol {
            hop: "socks5-udp".to_string(),
            message: "fragmented SOCKS5 UDP datagrams are not supported".to_string(),
        });
    }
    match packet[3] {
        ATYP_IPV4 => {
            if packet.len() < 10 {
                return Err(RustyError::ProxyProtocol {
                    hop: "socks5-udp".to_string(),
                    message: "truncated IPv4 SOCKS5 UDP header".to_string(),
                });
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 10))
        }
        ATYP_IPV6 => {
            if packet.len() < 22 {
                return Err(RustyError::ProxyProtocol {
                    hop: "socks5-udp".to_string(),
                    message: "truncated IPv6 SOCKS5 UDP header".to_string(),
                });
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 22))
        }
        ATYP_DOMAIN => {
            if packet.len() < 5 {
                return Err(RustyError::ProxyProtocol {
                    hop: "socks5-udp".to_string(),
                    message: "truncated domain SOCKS5 UDP header".to_string(),
                });
            }
            let dlen = usize::from(packet[4]);
            let end = 5 + dlen + 2;
            if packet.len() < end {
                return Err(RustyError::ProxyProtocol {
                    hop: "socks5-udp".to_string(),
                    message: "truncated domain SOCKS5 UDP payload".to_string(),
                });
            }
            let domain = String::from_utf8_lossy(&packet[5..5 + dlen]).into_owned();
            let port = u16::from_be_bytes([packet[5 + dlen], packet[6 + dlen]]);
            Ok((TargetAddr::Domain(domain, port), end))
        }
        other => Err(RustyError::ProxyProtocol {
            hop: "socks5-udp".to_string(),
            message: format!("invalid SOCKS5 UDP ATYP {other:#x}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_datagram_roundtrip_v4_v6_domain() {
        let targets = vec![
            TargetAddr::Ip("1.2.3.4:53".parse().expect("v4")),
            TargetAddr::Ip("[2001:db8::1]:8053".parse().expect("v6")),
            TargetAddr::Domain("example.internal".to_string(), 9999),
        ];
        for t in targets {
            let pkt = encode_udp_datagram(&t, b"hello-udp").expect("encode");
            let (decoded, off) = decode_udp_datagram(&pkt).expect("decode");
            assert_eq!(decoded, t);
            assert_eq!(&pkt[off..], b"hello-udp");
        }
    }
}
