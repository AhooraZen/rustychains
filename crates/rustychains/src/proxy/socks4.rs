use crate::config::ProxyHop;
use crate::dns::validate_domain_name;
use crate::error::{Result, RustyError};
use crate::proxy::{BoxedStream, TargetAddr};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SOCKS4_VERSION: u8 = 0x04;
const CMD_CONNECT: u8 = 0x01;
const REPLY_GRANTED: u8 = 0x5A;

/// Performs SOCKS4 / SOCKS4a `CONNECT` handshake on an existing stream.
pub async fn handshake_connect(
    stream: &mut BoxedStream,
    hop: &ProxyHop,
    target: &TargetAddr,
) -> Result<()> {
    let hop_name = hop.display_addr();
    let user_id = hop
        .auth
        .as_ref()
        .map(|a| a.username.as_bytes())
        .unwrap_or(b"");

    let mut req = Vec::with_capacity(64);
    req.push(SOCKS4_VERSION);
    req.push(CMD_CONNECT);

    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            req.extend_from_slice(&v4.port().to_be_bytes());
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(user_id);
            req.push(0x00);
        }
        TargetAddr::Ip(SocketAddr::V6(_)) => {
            return Err(RustyError::ProxyProtocol {
                hop: hop_name,
                message: "SOCKS4/4a does not support IPv6 targets".to_string(),
            });
        }
        TargetAddr::Domain(domain, port) => {
            validate_domain_name(domain)?;
            req.extend_from_slice(&port.to_be_bytes());
            req.extend_from_slice(&[0, 0, 0, 1]);
            req.extend_from_slice(user_id);
            req.push(0x00);
            req.extend_from_slice(domain.as_bytes());
            req.push(0x00);
        }
    }

    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut resp = [0u8; 8];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x00 {
        return Err(RustyError::ProxyProtocol {
            hop: hop_name,
            message: format!("unexpected SOCKS4 reply VN={:#x}", resp[0]),
        });
    }
    if resp[1] != REPLY_GRANTED {
        let reason = match resp[1] {
            0x5B => "request rejected or failed",
            0x5C => "client not running identd",
            0x5D => "identd user-id mismatch",
            _ => "unknown SOCKS4 error",
        };
        return Err(RustyError::ProxyProtocol {
            hop: hop_name,
            message: format!("{reason} (cd={:#x})", resp[1]),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn socks4_rejects_ipv6_and_error_codes() {
        let hop = ProxyHop::parse_uri("socks4a://127.0.0.1:1080", false).expect("hop");
        let (client, _srv) = tokio::io::duplex(64);
        let mut s: BoxedStream = Box::new(client);
        let v6_target = TargetAddr::Ip("[2001:db8::1]:80".parse().expect("v6"));
        assert!(handshake_connect(&mut s, &hop, &v6_target).await.is_err());

        let (client2, mut srv2) = tokio::io::duplex(64);
        let mut s2: BoxedStream = Box::new(client2);
        let t = tokio::spawn(async move {
            let mut req = [0u8; 64];
            let _ = srv2.read(&mut req).await;
            srv2.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0])
                .await
                .expect("write");
        });
        let v4_target = TargetAddr::Ip("1.2.3.4:80".parse().expect("v4"));
        assert!(handshake_connect(&mut s2, &hop, &v4_target).await.is_err());
        t.await.expect("join");
    }
}
