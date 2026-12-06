pub mod chain;
pub mod http;
pub mod socks4;
pub mod socks5;

use crate::config::ProxyHop;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncRead, AsyncWrite};

/// Marker trait for boxed bidirectional async streams used for multi-hop tunneling.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;

/// Destination address for a proxied TCP or UDP flow.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    #[must_use]
    pub fn from_hop(hop: &ProxyHop) -> Self {
        if let Ok(ip) = hop.host.parse::<IpAddr>() {
            Self::Ip(SocketAddr::new(ip, hop.port))
        } else {
            Self::Domain(hop.host.clone(), hop.port)
        }
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, port) => *port,
        }
    }

    #[must_use]
    pub fn host_string(&self) -> String {
        match self {
            Self::Ip(sa) => sa.ip().to_string(),
            Self::Domain(d, _) => d.clone(),
        }
    }

    #[must_use]
    pub fn host_port_string(&self) -> String {
        match self {
            Self::Ip(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            Self::Ip(SocketAddr::V4(v4)) => format!("{}:{}", v4.ip(), v4.port()),
            Self::Domain(d, port) => format!("{d}:{port}"),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.host_port_string())
    }
}
