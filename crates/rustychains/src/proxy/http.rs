use crate::config::{ProxyHop, ProxyProtocol};
use crate::dns::validate_domain_name;
use crate::error::{Result, RustyError};
use crate::proxy::{BoxedStream, TargetAddr};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsConnector;

const MAX_HEADER_BYTES: usize = 16 * 1024;

static TLS_CONFIG_VERIFIED: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static TLS_CONFIG_INSECURE: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static TLS_CONFIG_CUSTOM_CA: OnceLock<parking_lot::Mutex<HashMap<PathBuf, Arc<ClientConfig>>>> =
    OnceLock::new();

/// Stream wrapper that replays any trailing tunneled bytes read alongside the HTTP response header.
struct PrefixedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: BoxedStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let rem = &self.prefix[self.offset..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Performs HTTP CONNECT or HTTPS (TLS-wrapped) CONNECT handshake.
/// Uses cached `ClientConfig` (with TLS session resumption) and chunked header reads.
/// When `ca_cert` is `Some(path)`, loads custom PEM CA certificates alongside `webpki-roots`.
pub async fn handshake_connect(
    mut stream: BoxedStream,
    hop: &ProxyHop,
    target: &TargetAddr,
    ca_cert: Option<&Path>,
) -> Result<BoxedStream> {
    if let TargetAddr::Domain(dom, _) = target {
        validate_domain_name(dom)?;
    }

    let hop_name = hop.display_addr();

    if hop.protocol == ProxyProtocol::Https {
        let tls_cfg = get_tls_config(hop.insecure_tls, ca_cert)?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::try_from(hop.host.clone())
            .map_err(|e| RustyError::Tls(format!("invalid TLS server name '{}': {e}", hop.host)))?;
        let tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| RustyError::Tls(format!("TLS handshake with {hop_name} failed: {e}")))?;
        stream = Box::new(tls_stream);
    }

    let authority = target.host_port_string();
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(auth) = &hop.auth {
        let encoded = BASE64.encode(format!("{}:{}", auth.username, auth.password));
        req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    // Read response header in 1 KiB chunks instead of 1 byte at a time.
    let mut header_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(RustyError::ProxyProtocol {
                hop: hop_name,
                message: "EOF while reading HTTP CONNECT response".to_string(),
            });
        }
        header_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&header_buf) {
            break pos;
        }
        if header_buf.len() >= MAX_HEADER_BYTES {
            return Err(RustyError::ProxyProtocol {
                hop: hop_name,
                message: "HTTP CONNECT response header exceeded 16 KiB".to_string(),
            });
        }
    };

    let header_str = String::from_utf8_lossy(&header_buf[..header_end]);
    let status_line = header_str.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| RustyError::ProxyProtocol {
            hop: hop_name.clone(),
            message: format!("malformed HTTP CONNECT status line: '{status_line}'"),
        })?;

    if status_code == 407 {
        return Err(RustyError::ProxyAuth { hop: hop_name });
    }
    if !(200..300).contains(&status_code) {
        return Err(RustyError::ProxyProtocol {
            hop: hop_name,
            message: format!("HTTP CONNECT rejected with status {status_code}: {status_line}"),
        });
    }

    if header_end < header_buf.len() {
        let leftover = header_buf[header_end..].to_vec();
        Ok(Box::new(PrefixedStream {
            prefix: leftover,
            offset: 0,
            inner: stream,
        }))
    } else {
        Ok(stream)
    }
}

#[inline]
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// Reads and parses all PEM-encoded X.509 certificates from `path`.
pub fn load_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let data = std::fs::read(path).map_err(|e| {
        RustyError::Tls(format!(
            "failed to read custom CA bundle '{}': {e}",
            path.display()
        ))
    })?;

    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(&data) {
        let cert = item.map_err(|e| {
            RustyError::Tls(format!(
                "invalid PEM certificate in '{}': {e}",
                path.display()
            ))
        })?;
        certs.push(cert);
    }

    if certs.is_empty() {
        return Err(RustyError::Tls(format!(
            "custom CA bundle '{}' contains no PEM certificates",
            path.display()
        )));
    }

    Ok(certs)
}

fn get_tls_config(insecure: bool, ca_cert: Option<&Path>) -> Result<Arc<ClientConfig>> {
    if insecure {
        if let Some(cfg) = TLS_CONFIG_INSECURE.get() {
            return Ok(Arc::clone(cfg));
        }
        let cfg = build_tls_config(true, None)?;
        let _ = TLS_CONFIG_INSECURE.set(Arc::clone(&cfg));
        return Ok(cfg);
    }

    if let Some(path) = ca_cert {
        let cache = TLS_CONFIG_CUSTOM_CA.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
        {
            let guard = cache.lock();
            if let Some(cfg) = guard.get(path) {
                return Ok(Arc::clone(cfg));
            }
        }
        let cfg = build_tls_config(false, Some(path))?;
        let mut guard = cache.lock();
        let entry = guard
            .entry(path.to_path_buf())
            .or_insert_with(|| Arc::clone(&cfg));
        return Ok(Arc::clone(entry));
    }

    if let Some(cfg) = TLS_CONFIG_VERIFIED.get() {
        return Ok(Arc::clone(cfg));
    }
    let cfg = build_tls_config(false, None)?;
    let _ = TLS_CONFIG_VERIFIED.set(Arc::clone(&cfg));
    Ok(cfg)
}

/// Builds a `rustls::ClientConfig`, optionally disabling verification (`insecure`)
/// or adding custom PEM CA certificates from `ca_cert` alongside `webpki-roots`.
pub fn build_tls_config(insecure: bool, ca_cert: Option<&Path>) -> Result<Arc<ClientConfig>> {
    // Using `ring` avoids requiring CMake/NASM for aws-lc-rs while keeping zero OpenSSL runtime deps.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    if insecure {
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| RustyError::Tls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier))
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    } else {
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(ca_path) = ca_cert {
            let certs = load_pem_certs(ca_path)?;
            let (added, ignored) = roots.add_parsable_certificates(certs);
            if added == 0 {
                return Err(RustyError::Tls(format!(
                    "custom CA bundle '{}' contains no valid X.509 certificates (ignored: {ignored})",
                    ca_path.display()
                )));
            }
        }
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| RustyError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    }
}

#[derive(Debug)]
struct InsecureCertVerifier;

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http_connect_preserves_pipelined_payload_and_handles_407() {
        let hop = ProxyHop::parse_uri("http://127.0.0.1:8080", false).expect("hop");
        let target = TargetAddr::Domain("example.com".to_string(), 443);

        // 1. 200 OK + trailing pipelined bytes in the same read
        let (client, mut server) = tokio::io::duplex(1024);
        let srv = tokio::spawn(async move {
            let mut req = [0u8; 256];
            let _ = server.read(&mut req).await;
            server
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nEXTRA-DATA")
                .await
                .expect("write");
        });
        let mut s = handshake_connect(Box::new(client), &hop, &target, None)
            .await
            .expect("connect");
        let mut got = [0u8; 10];
        s.read_exact(&mut got).await.expect("read extra");
        assert_eq!(&got, b"EXTRA-DATA");
        srv.await.expect("join");

        // 2. 407 ProxyAuth error
        let (client2, mut server2) = tokio::io::duplex(1024);
        let srv2 = tokio::spawn(async move {
            let mut req = [0u8; 256];
            let _ = server2.read(&mut req).await;
            server2
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .expect("write");
        });
        let err = handshake_connect(Box::new(client2), &hop, &target, None)
            .await
            .err()
            .expect("expected 407");
        assert!(matches!(err, RustyError::ProxyAuth { .. }));
        srv2.await.expect("join");

        // 3. Domain injection rejected
        let (client3, _server3) = tokio::io::duplex(256);
        let bad_target = TargetAddr::Domain("evil.com\r\nX-Bad: 1".to_string(), 80);
        let err = handshake_connect(Box::new(client3), &hop, &bad_target, None)
            .await
            .err()
            .expect("expected invalid target");
        assert!(matches!(err, RustyError::InvalidTarget(_)));
    }

    #[test]
    fn custom_ca_tls_config_is_cached_by_path() {
        use std::io::Write as _;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate self-signed cert");
        let mut ca_file = tempfile::NamedTempFile::new().expect("temp");
        ca_file
            .write_all(cert.cert.pem().as_bytes())
            .expect("write pem");

        let cfg1 = get_tls_config(false, Some(ca_file.path())).expect("first load");
        let cfg2 = get_tls_config(false, Some(ca_file.path())).expect("cached load");
        assert!(Arc::ptr_eq(&cfg1, &cfg2));
    }
}
