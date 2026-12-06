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
        loop {
            let (n, peer) = self.udp_socket.recv_from(buf).await?;
            if peer != self.relay_addr {
                continue;
            }
            let Ok((src, data_offset)) = decode_udp_datagram(&buf[..n]) else {
                continue;
            };
            let payload_len = n - data_offset;
            buf.copy_within(data_offset..n, 0);
            return Ok((src, payload_len));
        }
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

pub(crate) async fn authenticate(
    stream: &mut BoxedStream,
    hop: &ProxyHop,
    hop_name: &str,
) -> Result<()> {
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

    #[tokio::test]
    async fn socks5_connect_auth_and_error_cases() {
        let target = TargetAddr::Domain("example.com".to_string(), 443);

        // 1. No-auth happy path
        let hop_noauth = ProxyHop::parse_uri("socks5://127.0.0.1:1080", false).expect("hop");
        let (c1, mut s1) = tokio::io::duplex(128);
        let mut st1: BoxedStream = Box::new(c1);
        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let _ = s1.read(&mut buf).await.expect("greeting");
            s1.write_all(&[0x05, 0x00]).await.expect("method");
            let _ = s1.read(&mut buf).await.expect("connect");
            s1.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .await
                .expect("reply");
        });
        handshake_connect(&mut st1, &hop_noauth, &target)
            .await
            .expect("no-auth connect");
        t1.await.expect("join");

        // 2. RFC 1929 username/password happy path
        let hop_auth =
            ProxyHop::parse_uri("socks5://user1:pass1@127.0.0.1:1080", false).expect("hop");
        let (c2, mut s2) = tokio::io::duplex(128);
        let mut st2: BoxedStream = Box::new(c2);
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let _ = s2.read(&mut buf).await.expect("greeting");
            s2.write_all(&[0x05, 0x02]).await.expect("method userpass");
            let n = s2.read(&mut buf).await.expect("auth");
            assert_eq!(&buf[..n], b"\x01\x05user1\x05pass1");
            s2.write_all(&[0x01, 0x00]).await.expect("auth ok");
            let _ = s2.read(&mut buf).await.expect("connect");
            s2.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .expect("reply");
        });
        handshake_connect(&mut st2, &hop_auth, &target)
            .await
            .expect("rfc1929 connect");
        t2.await.expect("join");

        // 3. Auth failure (server rejects credentials)
        let (c3, mut s3) = tokio::io::duplex(128);
        let mut st3: BoxedStream = Box::new(c3);
        let t3 = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let _ = s3.read(&mut buf).await.expect("greeting");
            s3.write_all(&[0x05, 0x02]).await.expect("method");
            let _ = s3.read(&mut buf).await.expect("auth");
            s3.write_all(&[0x01, 0x01]).await.expect("auth fail");
        });
        let err = handshake_connect(&mut st3, &hop_auth, &target)
            .await
            .expect_err("expected auth failure");
        assert!(matches!(err, RustyError::ProxyAuth { .. }));
        t3.await.expect("join");

        // 4. Error reply (0x05 connection refused)
        let (c4, mut s4) = tokio::io::duplex(128);
        let mut st4: BoxedStream = Box::new(c4);
        let t4 = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let _ = s4.read(&mut buf).await.expect("greeting");
            s4.write_all(&[0x05, 0x00]).await.expect("method");
            let _ = s4.read(&mut buf).await.expect("connect");
            s4.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .expect("reply");
        });
        let err = handshake_connect(&mut st4, &hop_noauth, &target)
            .await
            .expect_err("expected connection refused");
        assert!(matches!(err, RustyError::ProxyProtocol { .. }));
        t4.await.expect("join");
    }

    #[tokio::test]
    async fn socks5_udp_associate_0000_fallback_and_ignores_stray_peers() {
        let real_relay = UdpSocket::bind("127.0.0.1:0").await.expect("bind real");
        let real_port = real_relay.local_addr().expect("addr").port();
        let stray_peer = UdpSocket::bind("127.0.0.1:0").await.expect("bind stray");

        let hop = ProxyHop::parse_uri("socks5://127.0.0.1:1080", false).expect("hop");
        let (client, mut srv) = tokio::io::duplex(128);
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let _ = srv.read(&mut buf).await.expect("greeting");
            srv.write_all(&[0x05, 0x00]).await.expect("method");
            let _ = srv.read(&mut buf).await.expect("udp associate");
            // Return 0.0.0.0:<real_port> to exercise unspecified-IP fallback.
            let p = real_port.to_be_bytes();
            srv.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, p[0], p[1]])
                .await
                .expect("reply");
            let _ = srv.read(&mut buf).await;
        });

        let relay =
            handshake_udp_associate(Box::new(client), &hop, IpAddr::V4(Ipv4Addr::LOCALHOST))
                .await
                .expect("udp associate");
        assert_eq!(
            relay.relay_addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), real_port)
        );

        let local_client_addr = relay.udp_socket.local_addr().expect("client udp addr");
        // Send a stray/malformed packet from an unexpected peer; must be ignored.
        stray_peer
            .send_to(b"SPOOFED-JUNK", local_client_addr)
            .await
            .expect("send stray");
        // Send a valid SOCKS5 UDP datagram from the real relay.
        let src_target = TargetAddr::Ip("8.8.8.8:53".parse().expect("v4"));
        let valid_pkt = encode_udp_datagram(&src_target, b"LEGIT").expect("encode");
        real_relay
            .send_to(&valid_pkt, local_client_addr)
            .await
            .expect("send legit");

        let mut buf = [0u8; 256];
        let (got_src, got_len) = relay.recv_from(&mut buf).await.expect("recv_from");
        assert_eq!(got_src, src_target);
        assert_eq!(&buf[..got_len], b"LEGIT");

        drop(relay);
        srv_task.await.expect("join");
    }
}
