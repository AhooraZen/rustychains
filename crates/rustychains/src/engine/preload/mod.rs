use crate::dns::{FakeIpTable, validate_domain_name};
use crate::error::{Result, RustyError};
use crate::proxy::chain::ProxyChain;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::process::Command;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::Semaphore;
use tracing::{debug, trace, warn};

const EMBEDDED_PRELOAD_SO: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/librustychains_preload.so"));
const COPY_BUF_SIZE: usize = 64 * 1024;
const BRIDGE_TOKEN_LEN: usize = 16;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_CONNS: usize = 512;

struct SocketCleanup(PathBuf);

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Checks if the embedded `LD_PRELOAD` shared library is available and can be materialized.
#[must_use]
pub fn probe_preload_available() -> (bool, String) {
    if EMBEDDED_PRELOAD_SO.is_empty() {
        return (
            false,
            "embedded librustychains_preload.so is empty (rebuild with preload .so)".to_string(),
        );
    }
    match choose_runtime_dir() {
        Some(dir) => (
            true,
            format!(
                "embedded cdylib ({} KiB) ready in {}",
                EMBEDDED_PRELOAD_SO.len() / 1024,
                dir.display()
            ),
        ),
        None => (
            false,
            "no writable directory for LD_PRELOAD .so".to_string(),
        ),
    }
}

/// Runs a command under `LD_PRELOAD` with an in-process TCP bridge + Unix IPC Fake-IP DNS server.
pub fn run(command: &[String], chain: Arc<ProxyChain>, fake_ips: Arc<FakeIpTable>) -> Result<i32> {
    if command.is_empty() {
        return Err(RustyError::Config(
            "no target command specified".to_string(),
        ));
    }
    if EMBEDDED_PRELOAD_SO.is_empty() {
        return Err(RustyError::Preload(
            "embedded librustychains_preload.so is missing".to_string(),
        ));
    }

    let so_path = materialize_preload_so()?;
    let ipc_dir = choose_runtime_dir()
        .ok_or_else(|| RustyError::Preload("no writable runtime dir for IPC socket".to_string()))?;
    let ipc_path = ipc_dir.join(format!("rc-{}.sock", std::process::id()));
    let _ = fs::remove_file(&ipc_path);
    let ipc_cleanup = SocketCleanup(ipc_path);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| RustyError::Preload(format!("failed to build Tokio runtime: {e}")))?;

    rt.block_on(async move {
        let _ipc_guard = ipc_cleanup;
        let ipc_path = &_ipc_guard.0;
        let bridge_token: [u8; BRIDGE_TOKEN_LEN] = rand::random();

        let v4_listener = TcpListener::bind("127.0.0.1:0").await?;
        let bridge_port_v4 = v4_listener.local_addr()?.port();
        // Bind IPv6 independently on an ephemeral port so port collisions never break AF_INET6.
        let v6_listener = TcpListener::bind("[::1]:0").await.ok();
        let bridge_port_v6 = v6_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port());

        let unix_listener = UnixListener::bind(ipc_path).map_err(|e| {
            RustyError::Preload(format!(
                "failed to bind IPC socket {}: {e}",
                ipc_path.display()
            ))
        })?;
        // Restrict IPC socket to owner-only (0o600).
        fs::set_permissions(ipc_path, fs::Permissions::from_mode(0o600))?;

        let bridge_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
        let ipc_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

        let c1 = Arc::clone(&chain);
        let f1 = Arc::clone(&fake_ips);
        let s1 = Arc::clone(&bridge_sem);
        let v4_task = tokio::spawn(async move {
            loop {
                let stream = match v4_listener.accept().await {
                    Ok((stream, _)) => stream,
                    Err(e) => {
                        warn!("preload v4 accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&s1).acquire_owned().await else {
                    break;
                };
                let c = Arc::clone(&c1);
                let f = Arc::clone(&f1);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_bridge_conn(stream, c, f, bridge_token).await;
                });
            }
        });

        let v6_task = v6_listener.map(|l| {
            let c2 = Arc::clone(&chain);
            let f2 = Arc::clone(&fake_ips);
            let s2 = Arc::clone(&bridge_sem);
            tokio::spawn(async move {
                loop {
                    let stream = match l.accept().await {
                        Ok((stream, _)) => stream,
                        Err(e) => {
                            warn!("preload v6 accept error: {e}");
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = Arc::clone(&s2).acquire_owned().await else {
                        break;
                    };
                    let c = Arc::clone(&c2);
                    let f = Arc::clone(&f2);
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_bridge_conn(stream, c, f, bridge_token).await;
                    });
                }
            })
        });

        let f3 = Arc::clone(&fake_ips);
        let c3 = Arc::clone(&chain);
        let s3 = Arc::clone(&ipc_sem);
        let ipc_task = tokio::spawn(async move {
            loop {
                let stream = match unix_listener.accept().await {
                    Ok((stream, _)) => stream,
                    Err(e) => {
                        warn!("preload ipc accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&s3).acquire_owned().await else {
                    break;
                };
                let f = Arc::clone(&f3);
                let c = Arc::clone(&c3);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_ipc_conn(stream, f, c, bridge_token).await;
                });
            }
        });

        let so_str = so_path.to_string_lossy().into_owned();
        let mut entries = vec![so_str.clone()];
        if let Ok(existing) = std::env::var("LD_PRELOAD") {
            for item in existing.split([':', ' ']).filter(|s| !s.is_empty()) {
                if item != so_str {
                    entries.push(item.to_string());
                }
            }
        }
        let ld_preload = entries.join(":");

        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..])
            .env("LD_PRELOAD", ld_preload)
            .env("RUSTYCHAINS_BRIDGE_PORT", bridge_port_v4.to_string())
            .env("RUSTYCHAINS_BRIDGE_TOKEN", encode_hex_token(&bridge_token))
            .env("RUSTYCHAINS_IPC_PATH", ipc_path);
        if let Some(p6) = bridge_port_v6 {
            cmd.env("RUSTYCHAINS_BRIDGE_PORT_V6", p6.to_string());
        } else {
            cmd.env_remove("RUSTYCHAINS_BRIDGE_PORT_V6");
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| RustyError::Preload(format!("failed to spawn '{}': {e}", command[0])))?;

        let child_pid = child.id().map(|p| p as libc::pid_t);
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigwinch = signal(SignalKind::window_change())?;

        let status = tokio::select! {
            res = child.wait() => res?,
            _ = async {
                loop {
                    tokio::select! {
                        _ = sigint.recv() => {
                            if let Some(pid) = child_pid {
                                // SAFETY: forwarding SIGINT to child process.
                                unsafe { libc::kill(pid, libc::SIGINT) };
                            }
                        }
                        _ = sigterm.recv() => {
                            if let Some(pid) = child_pid {
                                // SAFETY: forwarding SIGTERM to child process.
                                unsafe { libc::kill(pid, libc::SIGTERM) };
                            }
                        }
                        _ = sigwinch.recv() => {
                            if let Some(pid) = child_pid {
                                // SAFETY: forwarding SIGWINCH to child process.
                                unsafe { libc::kill(pid, libc::SIGWINCH) };
                            }
                        }
                    }
                }
            } => unreachable!(),
        };

        v4_task.abort();
        if let Some(t) = v6_task {
            t.abort();
        }
        ipc_task.abort();

        let code = status
            .code()
            .or_else(|| status.signal().map(|s| 128 + s))
            .unwrap_or(1);
        Ok(code)
    })
}

async fn read_exact_with_timeout<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    dur: Duration,
) -> bool {
    matches!(
        tokio::time::timeout(dur, reader.read_exact(buf)).await,
        Ok(Ok(_))
    )
}

async fn read_exact_timeout<R: AsyncReadExt + Unpin>(reader: &mut R, buf: &mut [u8]) -> bool {
    read_exact_with_timeout(reader, buf, HANDSHAKE_TIMEOUT).await
}

async fn handle_tcp_dns_loop(
    client: &mut TcpStream,
    chain: &Arc<ProxyChain>,
    fake_ips: &Arc<FakeIpTable>,
) {
    loop {
        let mut len_buf = [0u8; 2];
        if !read_exact_timeout(client, &mut len_buf).await {
            break;
        }
        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        if msg_len == 0 {
            break;
        }
        let mut query = vec![0u8; msg_len];
        if !read_exact_timeout(client, &mut query).await {
            break;
        }
        match crate::dns::handle_dns_query(&query, chain, fake_ips).await {
            Ok(resp) => {
                let Ok(resp_len) = u16::try_from(resp.len()) else {
                    break;
                };
                if client.write_all(&resp_len.to_be_bytes()).await.is_err()
                    || client.write_all(&resp).await.is_err()
                {
                    break;
                }
            }
            Err(e) => {
                debug!("preload TCP:53 DNS query failed: {e}");
                break;
            }
        }
    }
}

async fn handle_bridge_conn(
    mut client: TcpStream,
    chain: Arc<ProxyChain>,
    fake_ips: Arc<FakeIpTable>,
    expected_token: [u8; BRIDGE_TOKEN_LEN],
) {
    let _ = client.set_nodelay(true);
    let mut token_buf = [0u8; BRIDGE_TOKEN_LEN];
    if !read_exact_timeout(&mut client, &mut token_buf).await
        || !constant_time_eq_16(&token_buf, &expected_token)
    {
        return;
    }

    let mut magic_atyp = [0u8; 5];
    if !read_exact_timeout(&mut client, &mut magic_atyp).await || &magic_atyp[0..4] != b"RC01" {
        return;
    }

    let dst = match magic_atyp[4] {
        1 => {
            let mut b = [0u8; 6];
            if !read_exact_timeout(&mut client, &mut b).await {
                return;
            }
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            SocketAddr::new(IpAddr::V4(ip), port)
        }
        4 => {
            let mut b = [0u8; 18];
            if !read_exact_timeout(&mut client, &mut b).await {
                return;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([b[16], b[17]]);
            SocketAddr::new(IpAddr::V6(ip), port)
        }
        _ => return,
    };

    chain.stats().inc_tcp();
    if dst.port() == 53 {
        if client.write_all(&[0x00]).await.is_ok() {
            handle_tcp_dns_loop(&mut client, &chain, &fake_ips).await;
        }
        chain.stats().dec_tcp_active();
        return;
    }

    let target = fake_ips.resolve_target(dst);
    trace!("preload TCP bridge -> {target}");

    match chain.dial_tcp(&target).await {
        Ok(mut upstream) => {
            if client.write_all(&[0x00]).await.is_err() {
                chain.stats().dec_tcp_active();
                return;
            }
            if let Ok((tx, rx)) = tokio::io::copy_bidirectional_with_sizes(
                &mut client,
                &mut upstream,
                COPY_BUF_SIZE,
                COPY_BUF_SIZE,
            )
            .await
            {
                chain.stats().add_tx(tx);
                chain.stats().add_rx(rx);
            }
        }
        Err(e) => {
            debug!("preload TCP dial({target}) failed: {e}");
            let _ = client.write_all(&[0x01]).await;
        }
    }
    chain.stats().dec_tcp_active();
}

async fn handle_ipc_conn(
    mut stream: UnixStream,
    fake_ips: Arc<FakeIpTable>,
    chain: Arc<ProxyChain>,
    expected_token: [u8; BRIDGE_TOKEN_LEN],
) {
    let mut token_buf = [0u8; BRIDGE_TOKEN_LEN];
    if !read_exact_timeout(&mut stream, &mut token_buf).await
        || !constant_time_eq_16(&token_buf, &expected_token)
    {
        return;
    }

    let mut hdr = [0u8; 4];
    if !read_exact_timeout(&mut stream, &mut hdr).await {
        return;
    }
    if hdr[0] != 1 {
        return;
    }
    let want_v6 = hdr[1] != 0;
    let name_len = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
    if name_len == 0 || name_len > 255 {
        return;
    }
    let mut name_buf = vec![0u8; name_len];
    if !read_exact_timeout(&mut stream, &mut name_buf).await {
        return;
    }
    let host = String::from_utf8_lossy(&name_buf);
    if validate_domain_name(&host).is_err() {
        let _ = stream.write_all(&[1u8, 0u8]).await;
        return;
    }
    chain.stats().inc_dns();
    chain.stats().inc_dns_fake_ip();

    let mut resp = [0u8; 18];
    resp[0] = 0; // status ok
    let resp_len = if want_v6 {
        let ip = fake_ips.allocate_v6(&host);
        resp[1] = 4;
        resp[2..18].copy_from_slice(&ip.octets());
        18
    } else {
        let ip = fake_ips.allocate_v4(&host);
        resp[1] = 1;
        resp[2..6].copy_from_slice(&ip.octets());
        6
    };
    let _ = stream.write_all(&resp[..resp_len]).await;
}

fn encode_hex_token(token: &[u8; BRIDGE_TOKEN_LEN]) -> String {
    let mut out = String::with_capacity(BRIDGE_TOKEN_LEN * 2);
    for b in token {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn constant_time_eq_16(a: &[u8; BRIDGE_TOKEN_LEN], b: &[u8; BRIDGE_TOKEN_LEN]) -> bool {
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

fn materialize_preload_so() -> Result<PathBuf> {
    let dir = choose_runtime_dir().ok_or_else(|| {
        RustyError::Preload("no writable runtime dir for preload .so".to_string())
    })?;

    // SAFETY: geteuid() is always safe.
    let uid = unsafe { libc::geteuid() };
    let hash = fnv1a_64(EMBEDDED_PRELOAD_SO);
    let path = dir.join(format!("librustychains_preload_{hash:016x}.so"));
    let reuse_existing = fs::symlink_metadata(&path).is_ok_and(|m| {
        m.is_file()
            && !m.file_type().is_symlink()
            && m.uid() == uid
            && (m.mode() & 0o077) == 0
            && m.len() == EMBEDDED_PRELOAD_SO.len() as u64
    }) && fs::read(&path).is_ok_and(|b| b == EMBEDDED_PRELOAD_SO);

    if !reuse_existing {
        let tmp = dir.join(format!(
            ".librustychains_preload_{}_{:x}.tmp",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&tmp)?;
        if let Err(e) = file.write_all(EMBEDDED_PRELOAD_SO) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        drop(file);
        if let Err(e) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
    }
    Ok(path)
}

fn choose_runtime_dir() -> Option<PathBuf> {
    // SAFETY: geteuid() is always safe.
    let uid = unsafe { libc::geteuid() };
    let mut candidates = Vec::new();
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        candidates.push(PathBuf::from(home).join(".cache/rustychains"));
    }
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        candidates.push(PathBuf::from(xdg).join("rustychains"));
    }
    if let Ok(tmpdir) = std::env::var("TMPDIR")
        && !tmpdir.is_empty()
    {
        candidates.push(PathBuf::from(tmpdir).join(format!("rc-{uid}")));
    }
    if let Ok(prefix) = std::env::var("PREFIX")
        && !prefix.is_empty()
    {
        candidates.push(PathBuf::from(prefix).join(format!("tmp/rc-{uid}")));
    }
    candidates.push(PathBuf::from(format!("/tmp/rustychains-{uid}")));

    candidates.into_iter().find(|dir| {
        let dir_str = dir.to_string_lossy();
        if dir_str.contains(':') || dir_str.chars().any(char::is_whitespace) {
            return false;
        }
        if fs::create_dir_all(dir).is_err() {
            return false;
        }
        // Verify directory is real (not a symlink) and owned by current UID before chmod.
        let Ok(meta) = fs::symlink_metadata(dir) else {
            return false;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != uid {
            return false;
        }
        if fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).is_err() {
            return false;
        }
        fs::symlink_metadata(dir)
            .map(|m| (m.mode() & 0o077) == 0)
            .unwrap_or(false)
    })
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::stats::Stats;

    fn test_chain() -> Arc<ProxyChain> {
        ProxyChain::new(Config::default(), Stats::new())
    }

    #[test]
    fn encode_hex_token_formats_32_lowercase_hex() {
        let token = [
            0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50,
            0xfe, 0xff,
        ];
        assert_eq!(encode_hex_token(&token), "000123456789abcdef1020304050feff");
    }

    #[test]
    fn constant_time_eq_16_checks_exact_match() {
        let a = [0x5au8; BRIDGE_TOKEN_LEN];
        let mut b = a;
        assert!(constant_time_eq_16(&a, &b));
        b[15] ^= 0x01;
        assert!(!constant_time_eq_16(&a, &b));
    }

    #[tokio::test]
    async fn tcp_bridge_silently_drops_unauthorized_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let expected = [0xaa; BRIDGE_TOKEN_LEN];
        let chain = test_chain();
        let fake_ips = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));

        let c = Arc::clone(&chain);
        let f = Arc::clone(&fake_ips);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            handle_bridge_conn(stream, c, f, expected).await;
        });

        let mut client = TcpStream::connect(addr).await.expect("connect");
        let mut bad_req = Vec::new();
        bad_req.extend_from_slice(&[0xbb; BRIDGE_TOKEN_LEN]);
        bad_req.extend_from_slice(b"RC01");
        bad_req.push(1);
        bad_req.extend_from_slice(&[1, 1, 1, 1, 0, 80]);
        client.write_all(&bad_req).await.expect("write");

        let mut resp = [0u8; 1];
        match client.read(&mut resp).await {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => {
                panic!("expected silent close/reset for unauthorized bridge conn, got {other:?}")
            }
        }
        server.await.expect("server");
        let summary = chain.stats().format_summary_json("preload");
        assert!(summary.contains(r#""tcp_connections":0"#), "{summary}");
    }

    #[tokio::test]
    async fn ipc_dns_rejects_bad_token_and_accepts_valid_token() {
        let expected = [0x42; BRIDGE_TOKEN_LEN];
        let chain = test_chain();
        let fake_ips = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));

        // Unauthorized request: silently closed with EOF.
        let (mut cli_bad, srv_bad) = UnixStream::pair().expect("pair");
        let srv_task = tokio::spawn(handle_ipc_conn(
            srv_bad,
            Arc::clone(&fake_ips),
            Arc::clone(&chain),
            expected,
        ));
        let mut req = Vec::new();
        req.extend_from_slice(&[0x99; BRIDGE_TOKEN_LEN]);
        req.extend_from_slice(&[1, 0, 0, 11]);
        req.extend_from_slice(b"example.com");
        cli_bad.write_all(&req).await.expect("write bad");
        let mut buf = [0u8; 6];
        match cli_bad.read(&mut buf).await {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("expected silent close/reset for unauthorized IPC req, got {other:?}"),
        }
        srv_task.await.expect("srv_bad");
        let summary = chain.stats().format_summary_json("preload");
        assert!(summary.contains(r#""dns_queries":0"#), "{summary}");

        // Authorized request: returns Fake-IPv4.
        let (mut cli_ok, srv_ok) = UnixStream::pair().expect("pair");
        let srv_task = tokio::spawn(handle_ipc_conn(
            srv_ok,
            Arc::clone(&fake_ips),
            Arc::clone(&chain),
            expected,
        ));
        let mut req_ok = Vec::new();
        req_ok.extend_from_slice(&expected);
        req_ok.extend_from_slice(&[1, 0, 0, 11]);
        req_ok.extend_from_slice(b"example.com");
        cli_ok.write_all(&req_ok).await.expect("write ok");
        cli_ok.read_exact(&mut buf).await.expect("read ok");
        assert_eq!(buf[0], 0);
        assert_eq!(buf[1], 1);
        srv_task.await.expect("srv_ok");
        let summary = chain.stats().format_summary_json("preload");
        assert!(summary.contains(r#""dns_queries":1"#), "{summary}");
    }

    #[test]
    fn socket_cleanup_drop_guard_removes_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("rc-test.sock");
        fs::write(&sock_path, b"").expect("create");
        assert!(sock_path.exists());
        {
            let _guard = SocketCleanup(sock_path.clone());
        }
        assert!(!sock_path.exists());
    }

    #[tokio::test]
    async fn tcp_bridge_handles_port_53_dns_loop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let expected = [0x55; BRIDGE_TOKEN_LEN];
        let chain = test_chain();
        let fake_ips = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));

        let c = Arc::clone(&chain);
        let f = Arc::clone(&fake_ips);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            handle_bridge_conn(stream, c, f, expected).await;
        });

        let mut client = TcpStream::connect(addr).await.expect("connect");
        let mut req = Vec::new();
        req.extend_from_slice(&expected);
        req.extend_from_slice(b"RC01");
        req.push(1); // IPv4
        req.extend_from_slice(&[127, 0, 0, 53]);
        req.extend_from_slice(&53u16.to_be_bytes());
        client.write_all(&req).await.expect("write header");

        let mut ack = [0u8; 1];
        client.read_exact(&mut ack).await.expect("read ack");
        assert_eq!(ack[0], 0x00);

        // Build a minimal DNS A query for `example.com`.
        let mut dns_query = vec![
            0x12, 0x34, // txid
            0x01, 0x00, // standard query, RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
        ];
        dns_query.extend_from_slice(&[7]);
        dns_query.extend_from_slice(b"example");
        dns_query.extend_from_slice(&[3]);
        dns_query.extend_from_slice(b"com");
        dns_query.push(0);
        dns_query.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        dns_query.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

        let qlen = u16::try_from(dns_query.len()).expect("len");
        client
            .write_all(&qlen.to_be_bytes())
            .await
            .expect("write qlen");
        client.write_all(&dns_query).await.expect("write dns_query");

        let mut rlen_buf = [0u8; 2];
        client.read_exact(&mut rlen_buf).await.expect("read rlen");
        let rlen = usize::from(u16::from_be_bytes(rlen_buf));
        assert!(rlen >= 12);
        let mut resp = vec![0u8; rlen];
        client.read_exact(&mut resp).await.expect("read resp");
        assert_eq!(&resp[0..2], &[0x12, 0x34]); // matching txid
        assert_eq!(&resp[rlen - 4..rlen - 2], &[198, 18]); // Fake-IPv4 prefix

        drop(client);
        server.await.expect("server");
        let summary = chain.stats().format_summary_json("preload");
        assert!(summary.contains(r#""dns_queries":1"#), "{summary}");
    }

    #[tokio::test]
    async fn read_exact_with_timeout_fails_on_stalled_client() {
        let (_cli, mut srv) = UnixStream::pair().expect("pair");
        let mut buf = [0u8; BRIDGE_TOKEN_LEN];
        let ok = read_exact_with_timeout(&mut srv, &mut buf, Duration::from_millis(20)).await;
        assert!(!ok);
    }
}
