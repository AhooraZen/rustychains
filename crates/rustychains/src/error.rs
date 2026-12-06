use std::net::SocketAddr;
use thiserror::Error;

/// Core error type for RustyChains operations.
#[derive(Debug, Error)]
pub enum RustyError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("proxy protocol error ({hop}): {message}")]
    ProxyProtocol { hop: String, message: String },

    #[error("proxy authentication failed ({hop})")]
    ProxyAuth { hop: String },

    #[error("all proxy hops failed: {0}")]
    ChainExhausted(String),

    #[error("connection timed out after {0}ms")]
    Timeout(u64),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("DNS error: {0}")]
    Dns(String),

    #[error("namespace/TUN setup failed: {0}")]
    Namespace(String),

    #[error("ptrace engine error: {0}")]
    Ptrace(String),

    #[error("preload engine error: {0}")]
    Preload(String),

    #[error("UDP proxying is not supported by the configured proxy chain")]
    UdpUnsupported,

    #[error("invalid target address: {0}")]
    InvalidTarget(String),

    #[error("connection to {addr} refused or unreachable: {reason}")]
    ConnectFailed { addr: SocketAddr, reason: String },
}

pub type Result<T> = std::result::Result<T, RustyError>;
