use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
use rustychains::config::{Config, ProxyHop};
use rustychains::dns::{FakeIpTable, QTYPE_A, parse_dns_query};
use rustychains::engine::netns::namespace::DNS_DAEMON_SOCKETS;
use rustychains::engine::netns::netlink::NetlinkSocket;
use rustychains::engine::netns::packet::{
    IPPROTO_TCP, ParsedPacket, TCP_FLAG_ACK, TCP_FLAG_SYN, build_udp_packet, parse_ip_packet,
};
use rustychains::engine::netns::stack::{
    FlowBackpressure, PENDING_FROM_PROXY_HIGH_WATER, run_tun_stack,
};
use rustychains::proxy::chain::ProxyChain;
use rustychains::stats::Stats;
use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_bytes(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(u16::from_be_bytes([b, 0]));
    }
    sum
}

/// Builds a valid checksummed IPv4+TCP segment (SYN, ACK, etc.) for TUN stack tests.
fn build_tcp_v4_packet(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
) -> Vec<u8> {
    let total_len: u16 = 40;
    let mut pkt = Vec::with_capacity(40);

    // IPv4 header (20 bytes)
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(IPPROTO_TCP);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src.ip().octets());
    pkt.extend_from_slice(&dst.ip().octets());

    let ip_cksum = fold_checksum(sum_bytes(&pkt[0..20]));
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // TCP header (20 bytes)
    pkt.extend_from_slice(&src.port().to_be_bytes());
    pkt.extend_from_slice(&dst.port().to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.push(0x50); // data offset = 5 (20 bytes)
    pkt.push(flags);
    pkt.extend_from_slice(&window.to_be_bytes());
    pkt.extend_from_slice(&[0, 0]); // checksum placeholder
    pkt.extend_from_slice(&[0, 0]); // urgent pointer

    let mut tcp_sum = sum_bytes(&src.ip().octets());
    tcp_sum += sum_bytes(&dst.ip().octets());
    tcp_sum += u32::from(IPPROTO_TCP);
    tcp_sum += 20u32;
    tcp_sum += sum_bytes(&pkt[20..40]);
    let tcp_cksum = fold_checksum(tcp_sum);
    pkt[36..38].copy_from_slice(&tcp_cksum.to_be_bytes());
    pkt
}

#[test]
fn netlink_configures_loopback_in_rootless_netns() {
    // Fork a child so we don't alter the test runner's namespaces.
    // SAFETY: standard fork in integration test binary.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let ok = (|| -> std::result::Result<(), String> {
            let uid = unsafe { libc::geteuid() };
            let gid = unsafe { libc::getegid() };
            let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) };
            if rc != 0 {
                return Err(format!(
                    "unshare failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let _ = fs::write("/proc/self/setgroups", "deny\n");
            let _ = fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n"));
            let _ = fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n"));

            let mut nl = NetlinkSocket::open().map_err(|e| e.to_string())?;
            let lo_idx = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
            if lo_idx == 0 {
                return Err("lo interface not found".to_string());
            }
            nl.bring_up_link(lo_idx, None).map_err(|e| e.to_string())?;
            nl.add_ipv4_addr(lo_idx, Ipv4Addr::LOCALHOST, 8)
                .map_err(|e| e.to_string())?;
            nl.add_ipv6_addr(lo_idx, Ipv6Addr::LOCALHOST, 128)
                .map_err(|e| e.to_string())?;
            Ok(())
        })();
        if let Err(e) = ok {
            eprintln!("netlink child error: {e}");
            unsafe { libc::_exit(1) };
        }
        unsafe { libc::_exit(0) };
    }

    let mut status: libc::c_int = 0;
    unsafe { libc::waitpid(pid, &raw mut status, 0) };
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "rootless netns + pure rtnetlink loopback setup failed"
    );
}

#[test]
fn dns_daemon_sockets_cover_linux_and_android_leak_paths() {
    for required in [
        "/run/systemd/resolve/io.systemd.Resolve",
        "/run/systemd/resolve/io.systemd.Resolve.Monitor",
        "/dev/socket/dnsproxyd",
        "/dev/socket/mdnsd",
        "/run/avahi-daemon/socket",
    ] {
        assert!(
            DNS_DAEMON_SOCKETS.contains(&required),
            "DNS_DAEMON_SOCKETS missing required path: {required}"
        );
    }
}

#[tokio::test]
async fn smoltcp_tun_stack_intercepts_dns_and_synthesizes_fake_ip() {
    // Use a Unix SOCK_DGRAM socketpair to emulate a kernel TUN device packet boundary.
    let (host_tun, peer_app) = socketpair(
        AddressFamily::Unix,
        SockType::Datagram,
        None,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");

    let mut cfg = Config::default();
    cfg.proxies
        .push(ProxyHop::parse_uri("socks5://127.0.0.1:1080", false).expect("uri"));
    let stats = Stats::new();
    let chain = ProxyChain::new(cfg, stats);
    let fake_ips = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let stack_task = tokio::spawn(run_tun_stack(
        host_tun,
        1500,
        chain,
        fake_ips.clone(),
        shutdown_rx,
    ));

    // Craft a raw IPv4+UDP DNS A query for "secret.internal" sent to hardcoded 8.8.8.8:53!
    let dns_query: Vec<u8> = vec![
        0xAB, 0xCD, // tx_id
        0x01, 0x00, // RD=1
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // QD=1
        6, b's', b'e', b'c', b'r', b'e', b't', 8, b'i', b'n', b't', b'e', b'r', b'n', b'a', b'l',
        0, 0x00, 0x01, 0x00, 0x01,
    ];
    let src: SocketAddr = "10.254.0.2:54321".parse().expect("src");
    let dst: SocketAddr = "8.8.8.8:53".parse().expect("dst");
    let raw_pkt = build_udp_packet(src, dst, &dns_query).expect("build pkt");

    // SAFETY: writing valid packet slice to our peer_app socketpair fd.
    let sent = unsafe { libc::write(peer_app.as_raw_fd(), raw_pkt.as_ptr().cast(), raw_pkt.len()) };
    assert_eq!(sent as usize, raw_pkt.len());

    // Poll for the synthesized DNS reply packet from the stack
    let mut reply_buf = [0u8; 2048];
    let mut got_len = 0usize;
    for _ in 0..50 {
        // SAFETY: reading from non-blocking peer_app socketpair fd.
        let n = unsafe {
            libc::read(
                peer_app.as_raw_fd(),
                reply_buf.as_mut_ptr().cast(),
                reply_buf.len(),
            )
        };
        if n > 0 {
            got_len = n as usize;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        got_len > 0,
        "expected DNS reply packet from smoltcp TUN stack"
    );

    match parse_ip_packet(&reply_buf[..got_len]) {
        ParsedPacket::Udp {
            src: r_src,
            dst: r_dst,
            payload,
        } => {
            assert_eq!(
                r_src, dst,
                "DNS reply should appear to come from 8.8.8.8:53"
            );
            assert_eq!(r_dst, src, "DNS reply should be addressed to client");
            let q = parse_dns_query(payload).expect("valid dns reply");
            assert_eq!(q.tx_id, 0xABCD);
            assert_eq!(q.qtype, QTYPE_A);
            let answer_ip = Ipv4Addr::new(
                payload[payload.len() - 4],
                payload[payload.len() - 3],
                payload[payload.len() - 2],
                payload[payload.len() - 1],
            );
            assert_eq!(
                fake_ips.lookup(std::net::IpAddr::V4(answer_ip)).as_deref(),
                Some("secret.internal")
            );
        }
        _ => panic!("expected UDP DNS response packet"),
    }

    let _ = shutdown_tx.send(());
    let _ = stack_task.await;
}

/// Regression test for BUG-01: bursting many concurrent SYNs to the exact same destination
/// in a single read batch must bind each flow to its own smoltcp socket without slot swaps
/// or panics.
#[tokio::test]
async fn smoltcp_tun_stack_handles_concurrent_syns_to_same_destination() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dst_addr = match listener.local_addr().expect("local_addr") {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => panic!("expected IPv4 listener"),
    };
    let accept_task = tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            conns.push(stream);
        }
    });

    let (host_tun, peer_app) = socketpair(
        AddressFamily::Unix,
        SockType::Datagram,
        None,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");

    let mut cfg = Config::default();
    cfg.proxies
        .push(ProxyHop::parse_uri("direct://", false).expect("direct uri"));
    let chain = ProxyChain::new(cfg, Stats::new());
    let fake_ips = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let stack_task = tokio::spawn(run_tun_stack(host_tun, 1500, chain, fake_ips, shutdown_rx));

    // Burst 16 concurrent SYNs to the exact same destination back-to-back.
    const SYN_COUNT: u16 = 16;
    let mut expected_acks: HashMap<u16, u32> = HashMap::new();
    for i in 0..SYN_COUNT {
        let src_port = 41_000 + i;
        let seq = 10_000 + u32::from(i) * 1_000;
        expected_acks.insert(src_port, seq + 1);

        let src_addr = SocketAddrV4::new(Ipv4Addr::new(10, 254, 0, 2), src_port);
        let syn = build_tcp_v4_packet(src_addr, dst_addr, seq, 0, TCP_FLAG_SYN, 65_535);
        // SAFETY: writing valid packet slice to our peer_app socketpair fd.
        let sent = unsafe { libc::write(peer_app.as_raw_fd(), syn.as_ptr().cast(), syn.len()) };
        assert_eq!(sent as usize, syn.len());
    }

    // Collect SYN-ACKs and verify every single source port gets its exact matching ACK number.
    let mut seen_syn_acks: HashMap<u16, u32> = HashMap::new();
    let mut buf = [0u8; 2048];
    for _ in 0..100 {
        loop {
            // SAFETY: reading from non-blocking peer_app socketpair fd.
            let n = unsafe { libc::read(peer_app.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let pkt = &buf[..n as usize];
            if let ParsedPacket::Tcp { src, dst, flags } = parse_ip_packet(pkt)
                && (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK)
                && src == SocketAddr::V4(dst_addr)
                && pkt.len() >= 32
            {
                let ack_num = u32::from_be_bytes([pkt[28], pkt[29], pkt[30], pkt[31]]);
                seen_syn_acks.insert(dst.port(), ack_num);
            }
        }
        if seen_syn_acks.len() == usize::from(SYN_COUNT) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        seen_syn_acks, expected_acks,
        "every concurrent SYN must receive its own matching SYN-ACK without slot swap"
    );

    let _ = shutdown_tx.send(());
    stack_task
        .await
        .expect("stack task should not panic")
        .expect("stack should exit cleanly");
    accept_task.abort();
}

/// Regression test for BUG-08 + PERF-03: per-flow backpressure enforces the 256 KiB
/// high-water cap, resumes producers once bytes drain, and unblocks cleanly on flow close.
#[tokio::test]
async fn flow_backpressure_enforces_high_water_and_unblocks_on_release_and_close() {
    assert_eq!(PENDING_FROM_PROXY_HIGH_WATER, 256 * 1024);

    let bp = Arc::new(FlowBackpressure::new(PENDING_FROM_PROXY_HIGH_WATER));
    assert!(bp.wait_for_capacity().await);

    // Fill to high-water mark: producer must block.
    bp.reserve(PENDING_FROM_PROXY_HIGH_WATER);
    assert_eq!(bp.queued_bytes(), PENDING_FROM_PROXY_HIGH_WATER);

    let bp_waiter = Arc::clone(&bp);
    let waiter = tokio::spawn(async move { bp_waiter.wait_for_capacity().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !waiter.is_finished(),
        "producer must block while queued_bytes >= high_water"
    );

    // Release 64 KiB: queued drops below high-water and producer resumes with `true`.
    bp.release(64 * 1024);
    assert_eq!(bp.queued_bytes(), 192 * 1024);
    let resumed = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("waiter should wake after release")
        .expect("waiter task join");
    assert!(resumed);

    // Refill past high-water and verify `close()` unblocks waiting producer with `false`.
    bp.reserve(128 * 1024);
    let bp_close_waiter = Arc::clone(&bp);
    let close_waiter = tokio::spawn(async move { bp_close_waiter.wait_for_capacity().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!close_waiter.is_finished());

    bp.close();
    let closed_result = tokio::time::timeout(Duration::from_secs(1), close_waiter)
        .await
        .expect("waiter should wake immediately on close")
        .expect("close waiter task join");
    assert!(!closed_result);

    // Releasing more than queued must saturate at 0 without underflow.
    bp.release(usize::MAX);
    assert_eq!(bp.queued_bytes(), 0);
}

/// End-to-end backpressure check: a fast upstream sender flooding a stalled local TCP client
/// must not starve the event loop or hang clean shutdown.
#[tokio::test]
async fn smoltcp_tun_stack_survives_stalled_consumer_with_fast_upstream() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dst_addr = match listener.local_addr().expect("local_addr") {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => panic!("expected IPv4 listener"),
    };
    let flood_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let chunk = vec![0x5Au8; 64 * 1024];
            for _ in 0..32 {
                if stream.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        }
    });

    let (host_tun, peer_app) = socketpair(
        AddressFamily::Unix,
        SockType::Datagram,
        None,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");

    let mut cfg = Config::default();
    cfg.proxies
        .push(ProxyHop::parse_uri("direct://", false).expect("direct uri"));
    let chain = ProxyChain::new(cfg, Stats::new());
    let fake_ips = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let stack_task = tokio::spawn(run_tun_stack(
        host_tun,
        1500,
        chain,
        fake_ips.clone(),
        shutdown_rx,
    ));

    // Complete a 3-way TCP handshake with a tiny window (1024) and then stop ACKing.
    let src_addr = SocketAddrV4::new(Ipv4Addr::new(10, 254, 0, 2), 42_000);
    let client_seq = 50_000u32;
    let syn = build_tcp_v4_packet(src_addr, dst_addr, client_seq, 0, TCP_FLAG_SYN, 1024);
    // SAFETY: writing valid SYN packet to peer_app.
    let _ = unsafe { libc::write(peer_app.as_raw_fd(), syn.as_ptr().cast(), syn.len()) };

    let mut buf = [0u8; 2048];
    let mut server_seq = None;
    for _ in 0..50 {
        // SAFETY: reading SYN-ACK from peer_app.
        let n = unsafe { libc::read(peer_app.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 32 {
            let pkt = &buf[..n as usize];
            if let ParsedPacket::Tcp { flags, .. } = parse_ip_packet(pkt)
                && (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK)
            {
                server_seq = Some(u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]));
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let server_seq = server_seq.expect("expected SYN-ACK from stack");

    // Send ACK to finish handshake, then intentionally stop reading/ACKing.
    let ack = build_tcp_v4_packet(
        src_addr,
        dst_addr,
        client_seq + 1,
        server_seq + 1,
        TCP_FLAG_ACK,
        1024,
    );
    // SAFETY: writing valid ACK packet to peer_app.
    let _ = unsafe { libc::write(peer_app.as_raw_fd(), ack.as_ptr().cast(), ack.len()) };

    // Give the fast upstream time to hit backpressure while the consumer is stalled.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Stack must shut down cleanly and promptly (all blocked proxy tasks wake on Drop).
    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), stack_task)
        .await
        .expect("stack must shut down promptly under backpressure")
        .expect("stack task must not panic")
        .expect("stack must return Ok");
    flood_task.abort();
}

#[tokio::test]
async fn smoltcp_tun_stack_exits_cleanly_on_tun_eof() {
    let (host_tun, peer_app) = socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");

    let mut cfg = Config::default();
    cfg.proxies
        .push(ProxyHop::parse_uri("direct://", false).expect("direct uri"));
    let chain = ProxyChain::new(cfg, Stats::new());
    let fake_ips = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));

    let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let stack_task = tokio::spawn(run_tun_stack(host_tun, 1500, chain, fake_ips, shutdown_rx));

    // Closing the peer end triggers EOF (Ok(0)) on the TUN fd; stack must exit without spinning.
    drop(peer_app);

    tokio::time::timeout(Duration::from_secs(2), stack_task)
        .await
        .expect("stack must exit promptly on TUN EOF")
        .expect("stack task must not panic")
        .expect("stack must return Ok(()) on TUN EOF");
}

/// Builds a checksummed IPv4+TCP segment with payload.
fn build_tcp_v4_data_packet(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = u16::try_from(40 + payload.len()).expect("len fits u16");
    let mut pkt = Vec::with_capacity(usize::from(total_len));

    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(IPPROTO_TCP);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&src.ip().octets());
    pkt.extend_from_slice(&dst.ip().octets());

    let ip_cksum = fold_checksum(sum_bytes(&pkt[0..20]));
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    pkt.extend_from_slice(&src.port().to_be_bytes());
    pkt.extend_from_slice(&dst.port().to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.push(0x50);
    pkt.push(flags);
    pkt.extend_from_slice(&window.to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(payload);

    let mut tcp_sum = sum_bytes(&src.ip().octets());
    tcp_sum += sum_bytes(&dst.ip().octets());
    tcp_sum += u32::from(IPPROTO_TCP);
    tcp_sum += (20 + payload.len()) as u32;
    tcp_sum += sum_bytes(&pkt[20..]);
    let tcp_cksum = fold_checksum(tcp_sum);
    pkt[36..38].copy_from_slice(&tcp_cksum.to_be_bytes());
    pkt
}

#[tokio::test]
async fn smoltcp_tun_stack_aborts_socket_when_to_proxy_closes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dst_addr = match listener.local_addr().expect("local_addr") {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => panic!("expected IPv4 listener"),
    };
    let server_task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            // Immediately drop upstream connection so `to_proxy_rx` closes.
            drop(stream);
        }
    });

    let (host_tun, peer_app) = socketpair(
        AddressFamily::Unix,
        SockType::Datagram,
        None,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");

    let mut cfg = Config::default();
    cfg.proxies
        .push(ProxyHop::parse_uri("direct://", false).expect("direct uri"));
    let chain = ProxyChain::new(cfg, Stats::new());
    let fake_ips = FakeIpTable::new(Ipv4Addr::new(198, 18, 0, 0));

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let stack_task = tokio::spawn(run_tun_stack(host_tun, 1500, chain, fake_ips, shutdown_rx));

    let src_addr = SocketAddrV4::new(Ipv4Addr::new(10, 254, 0, 2), 43_000);
    let client_seq = 70_000u32;
    let syn = build_tcp_v4_packet(src_addr, dst_addr, client_seq, 0, TCP_FLAG_SYN, 65_535);
    // SAFETY: writing valid SYN packet to peer_app.
    let _ = unsafe { libc::write(peer_app.as_raw_fd(), syn.as_ptr().cast(), syn.len()) };

    let mut buf = [0u8; 2048];
    let mut server_seq = None;
    for _ in 0..50 {
        // SAFETY: reading SYN-ACK from peer_app.
        let n = unsafe { libc::read(peer_app.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 32 {
            let pkt = &buf[..n as usize];
            if let ParsedPacket::Tcp { flags, .. } = parse_ip_packet(pkt)
                && (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK)
            {
                server_seq = Some(u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]));
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let server_seq = server_seq.expect("expected SYN-ACK");

    let ack = build_tcp_v4_packet(
        src_addr,
        dst_addr,
        client_seq + 1,
        server_seq + 1,
        TCP_FLAG_ACK,
        65_535,
    );
    // SAFETY: writing valid ACK packet to peer_app.
    let _ = unsafe { libc::write(peer_app.as_raw_fd(), ack.as_ptr().cast(), ack.len()) };

    // Wait briefly for upstream accept+drop and proxy task teardown.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Send client data after upstream closed; stack must abort (RST) or close cleanly without hanging.
    let data_pkt = build_tcp_v4_data_packet(
        src_addr,
        dst_addr,
        client_seq + 1,
        server_seq + 1,
        TCP_FLAG_ACK | 0x08,
        65_535,
        b"ping-after-close",
    );
    // SAFETY: writing valid data packet to peer_app.
    let _ = unsafe {
        libc::write(
            peer_app.as_raw_fd(),
            data_pkt.as_ptr().cast(),
            data_pkt.len(),
        )
    };

    let mut saw_rst_or_fin = false;
    for _ in 0..50 {
        // SAFETY: reading response from peer_app.
        let n = unsafe { libc::read(peer_app.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 32 {
            let pkt = &buf[..n as usize];
            if let ParsedPacket::Tcp { flags, .. } = parse_ip_packet(pkt)
                && (flags & 0x05) != 0
            {
                // RST (0x04) or FIN (0x01)
                saw_rst_or_fin = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        saw_rst_or_fin,
        "expected RST or FIN after upstream closed to_proxy"
    );

    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), stack_task)
        .await
        .expect("stack shutdown")
        .expect("stack join")
        .expect("stack ok");
    let _ = server_task.await;
}
