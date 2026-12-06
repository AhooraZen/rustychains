use crate::dns::{self, FakeIpTable};
use crate::engine::netns::namespace::{
    TUN_CLIENT_V4, TUN_CLIENT_V6, TUN_GATEWAY_V4, TUN_GATEWAY_V6,
};
use crate::engine::netns::packet::{
    ParsedPacket, TCP_FLAG_ACK, TCP_FLAG_SYN, build_udp_packet, parse_ip_packet,
};
use crate::error::{Result, RustyError};
use crate::proxy::chain::ProxyChain;
use bytes::{Bytes, BytesMut};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, Semaphore, mpsc};
use tracing::{debug, trace, warn};

const TCP_BUF_SIZE: usize = 262_144; // 256 KiB per direction for high throughput
/// High-water cap (bytes) per TCP flow for `pending_from_proxy` backpressure.
pub const PENDING_FROM_PROXY_HIGH_WATER: usize = 262_144; // 256 KiB per flow
const CHANNEL_DEPTH: usize = 64;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const SYN_REAP_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_IDLE_TIMEOUT_SECS: u64 = 120;
const TCP_KEEP_ALIVE_SECS: u64 = 30;
const MAX_TCP_FLOWS: usize = 4096;
const MAX_UDP_SESSIONS: usize = 1024;
const MAX_INFLIGHT_DNS_TASKS: usize = 256;
const MAX_TX_QUEUE_PACKETS: usize = 1024;
const MAX_POOL_BUFFERS: usize = 256;

/// Per-flow bounded backpressure controller between proxy reader tasks and `smoltcp`.
#[derive(Debug)]
pub struct FlowBackpressure {
    queued_bytes: AtomicUsize,
    high_water: usize,
    closed: AtomicBool,
    notify: Notify,
}

impl FlowBackpressure {
    #[must_use]
    pub fn new(high_water: usize) -> Self {
        Self {
            queued_bytes: AtomicUsize::new(0),
            high_water,
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    /// Waits until queued bytes drop below `high_water`.
    /// Returns `false` if the flow was closed while waiting.
    pub async fn wait_for_capacity(&self) -> bool {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return false;
            }
            if self.queued_bytes.load(Ordering::Acquire) < self.high_water {
                return true;
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.closed.load(Ordering::Acquire) {
                return false;
            }
            if self.queued_bytes.load(Ordering::Acquire) < self.high_water {
                return true;
            }
            notified.await;
        }
    }

    /// Accounts for `bytes` enqueued from the proxy toward the local TCP client.
    pub fn reserve(&self, bytes: usize) {
        if bytes > 0 {
            self.queued_bytes.fetch_add(bytes, Ordering::AcqRel);
        }
    }

    /// Releases `bytes` drained into the `smoltcp` socket send buffer, waking any
    /// blocked producer once queued bytes drop below `high_water`.
    pub fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut prev = self.queued_bytes.load(Ordering::Acquire);
        loop {
            let next = prev.saturating_sub(bytes);
            match self.queued_bytes.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if prev >= self.high_water && next < self.high_water {
                        self.notify.notify_waiters();
                    }
                    break;
                }
                Err(actual) => prev = actual,
            }
        }
    }

    /// Marks the flow closed and wakes any waiting producer so it can exit promptly.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

/// In-memory `smoltcp::phy::Device` with separate RX/TX buffer pools (100% safe, zero aliasing).
struct TunQueueDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    rx_pool: Vec<Vec<u8>>,
    tx_pool: Vec<Vec<u8>>,
    mtu: usize,
}

impl TunQueueDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
            rx_pool: Vec::with_capacity(MAX_POOL_BUFFERS),
            tx_pool: Vec::with_capacity(MAX_POOL_BUFFERS),
            mtu,
        }
    }

    #[inline]
    fn push_rx(&mut self, pkt: &[u8]) {
        let mut buf = self
            .rx_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.mtu + 64));
        buf.clear();
        buf.extend_from_slice(pkt);
        self.rx_queue.push_back(buf);
    }

    #[inline]
    fn recycle(&mut self, mut buf: Vec<u8>) {
        if self.tx_pool.len() < MAX_POOL_BUFFERS {
            buf.clear();
            self.tx_pool.push(buf);
        }
    }
}

struct QueueRxToken<'a> {
    buf: Vec<u8>,
    rx_pool: &'a mut Vec<Vec<u8>>,
}

impl RxToken for QueueRxToken<'_> {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let res = f(&self.buf);
        if self.rx_pool.len() < MAX_POOL_BUFFERS {
            self.buf.clear();
            self.rx_pool.push(self.buf);
        }
        res
    }
}

struct QueueTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
    tx_pool: &'a mut Vec<Vec<u8>>,
}

impl TxToken for QueueTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self
            .tx_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(len));
        buf.resize(len, 0);
        let res = f(&mut buf);
        self.tx_queue.push_back(buf);
        res
    }
}

impl Device for TunQueueDevice {
    type RxToken<'a> = QueueRxToken<'a>;
    type TxToken<'a> = QueueTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buf = self.rx_queue.pop_front()?;
        Some((
            QueueRxToken {
                buf,
                rx_pool: &mut self.rx_pool,
            },
            QueueTxToken {
                tx_queue: &mut self.tx_queue,
                tx_pool: &mut self.tx_pool,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(QueueTxToken {
            tx_queue: &mut self.tx_queue,
            tx_pool: &mut self.tx_pool,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

enum ProxyToStack {
    Data(SocketHandle, u64, Bytes),
    Eof(SocketHandle, u64),
    Abort(SocketHandle, u64),
}

struct TcpFlowState {
    flow_id: u64,
    tuple: (SocketAddr, SocketAddr),
    to_proxy: Option<mpsc::Sender<Bytes>>,
    pending_from_proxy: VecDeque<Bytes>,
    backpressure: Arc<FlowBackpressure>,
    proxy_eof: bool,
    client_eof_sent: bool,
    created_at: Instant,
    closed_counted: bool,
}

impl Drop for TcpFlowState {
    fn drop(&mut self) {
        self.backpressure.close();
    }
}

/// Runs the async TUN + `smoltcp` userspace TCP/IP stack until `shutdown_rx` fires.
pub async fn run_tun_stack(
    tun_fd: OwnedFd,
    mtu: usize,
    chain: Arc<ProxyChain>,
    fake_ips: Arc<FakeIpTable>,
    mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    // SAFETY: `tun_fd` is an exclusively owned, non-blocking TUN `OwnedFd`.
    let async_tun = unsafe { AsyncFd::register(tun_fd) }
        .map_err(|e| RustyError::Namespace(format!("AsyncFd(tun0) failed: {e}")))?;

    let mut device = TunQueueDevice::new(mtu);
    let iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    let start_instant = Instant::now();
    let mut iface = Interface::new(iface_cfg, &mut device, smol_now(start_instant));
    iface.set_any_ip(true);

    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(TUN_GATEWAY_V4), 30));
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(TUN_GATEWAY_V6), 64));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(TUN_CLIENT_V4);
    let _ = iface.routes_mut().add_default_ipv6_route(TUN_CLIENT_V6);

    let mut sockets = SocketSet::new(vec![]);
    let mut flows: HashMap<SocketHandle, TcpFlowState> = HashMap::new();
    let mut active_tuples: HashMap<(SocketAddr, SocketAddr), SocketHandle> = HashMap::new();
    let mut udp_sessions: HashMap<(SocketAddr, SocketAddr), mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut next_flow_id: u64 = 1;

    let (proxy_tx, mut proxy_rx) = mpsc::channel::<ProxyToStack>(2048);
    let (raw_tun_tx, mut raw_tun_rx) = mpsc::channel::<Vec<u8>>(1024);
    let dns_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_DNS_TASKS));
    let upload_notify = Arc::new(Notify::new());

    let mut read_buf = vec![0u8; mtu + 128];
    let mut reap_interval = tokio::time::interval(Duration::from_secs(2));
    let mut tun_write_blocked = false;

    'tun_loop: loop {
        // 1. Poll smoltcp and pump active TCP flows.
        let now = smol_now(start_instant);
        iface.poll(now, &mut device, &mut sockets);
        pump_tcp_flows(&mut sockets, &mut flows, &chain);
        iface.poll(now, &mut device, &mut sockets);

        // 2. Flush outbound packets from smoltcp (and raw UDP/DNS) to the TUN fd,
        //    retaining unsent packets on WouldBlock until `async_tun.writable()` fires.
        if !tun_write_blocked && !device.tx_queue.is_empty() {
            tun_write_blocked = flush_tx_queue(async_tun.get_ref().as_raw_fd(), &mut device);
        }

        // 3. Compute next smoltcp timer wake-up (honor immediate 0us poll_delay cleanly,
        //    avoiding a busy-spin while waiting for TUN write readiness).
        let poll_wait = iface
            .poll_delay(smol_now(start_instant), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_millis(50));
        let poll_wait = if tun_write_blocked {
            poll_wait.max(Duration::from_millis(5))
        } else {
            poll_wait
        };
        let tx_backpressured = tun_write_blocked || device.tx_queue.len() >= MAX_TX_QUEUE_PACKETS;

        tokio::select! {
            biased;

            _ = &mut shutdown_rx => {
                debug!("netns stack shutting down cleanly");
                break 'tun_loop;
            }

            guard_res = async_tun.writable(), if !device.tx_queue.is_empty() => {
                match guard_res {
                    Ok(mut guard) => {
                        if flush_tx_queue(async_tun.get_ref().as_raw_fd(), &mut device) {
                            guard.clear_ready();
                            tun_write_blocked = true;
                        } else {
                            tun_write_blocked = false;
                        }
                    }
                    Err(e) => {
                        warn!("TUN writable error: {e}");
                        break 'tun_loop;
                    }
                }
            }

            Some(pkt) = raw_tun_rx.recv(), if !tx_backpressured => {
                device.tx_queue.push_back(pkt);
                while device.tx_queue.len() < MAX_TX_QUEUE_PACKETS {
                    match raw_tun_rx.try_recv() {
                        Ok(more) => device.tx_queue.push_back(more),
                        Err(_) => break,
                    }
                }
            }

            Some(evt) = proxy_rx.recv() => {
                apply_proxy_event(evt, &mut sockets, &mut flows);
                for _ in 0..128 {
                    match proxy_rx.try_recv() {
                        Ok(more) => apply_proxy_event(more, &mut sockets, &mut flows),
                        Err(_) => break,
                    }
                }
            }

            _ = upload_notify.notified() => {}

            guard_res = async_tun.readable(), if !tx_backpressured => {
                match guard_res {
                    Ok(mut guard) => {
                        for _ in 0..128 {
                            let n = read_tun_nonblocking(async_tun.get_ref().as_raw_fd(), &mut read_buf);
                            match n {
                                Ok(0) => {
                                    debug!("TUN fd EOF, shutting down stack");
                                    break 'tun_loop;
                                }
                                Ok(len) => {
                                    let pkt = &read_buf[..len];
                                    let mut ctx = InboundCtx {
                                        iface: &mut iface,
                                        start_instant,
                                        device: &mut device,
                                        sockets: &mut sockets,
                                        flows: &mut flows,
                                        active_tuples: &mut active_tuples,
                                        udp_sessions: &mut udp_sessions,
                                        next_flow_id: &mut next_flow_id,
                                        proxy_tx: &proxy_tx,
                                        raw_tun_tx: &raw_tun_tx,
                                        dns_sem: &dns_sem,
                                        upload_notify: &upload_notify,
                                        chain: &chain,
                                        fake_ips: &fake_ips,
                                    };
                                    handle_inbound_packet(pkt, &mut ctx);
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                    guard.clear_ready();
                                    break;
                                }
                                Err(e) => {
                                    warn!("TUN read error: {e}");
                                    guard.clear_ready();
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        warn!("TUN readable error: {e}");
                        break 'tun_loop;
                    }
                }
            }

            _ = reap_interval.tick() => {
                reap_closed_sockets(&mut sockets, &mut flows, &mut active_tuples, &chain);
                udp_sessions.retain(|_, tx| !tx.is_closed());
            }

            _ = tokio::time::sleep(poll_wait) => {}
        }
    }

    Ok(())
}

/// Drains `device.tx_queue` to the TUN fd, returning `true` if `WouldBlock` halted flushing
/// with the unsent packet retained at the front of `tx_queue`.
fn flush_tx_queue(fd: std::os::fd::RawFd, device: &mut TunQueueDevice) -> bool {
    while let Some(pkt) = device.tx_queue.pop_front() {
        match write_tun_packet(fd, &pkt) {
            Ok(()) => device.recycle(pkt),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                device.tx_queue.push_front(pkt);
                return true;
            }
            Err(e) => {
                trace!("TUN write error: {e}");
                device.recycle(pkt);
            }
        }
    }
    false
}

struct InboundCtx<'a, 's> {
    iface: &'a mut Interface,
    start_instant: Instant,
    device: &'a mut TunQueueDevice,
    sockets: &'a mut SocketSet<'s>,
    flows: &'a mut HashMap<SocketHandle, TcpFlowState>,
    active_tuples: &'a mut HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    udp_sessions: &'a mut HashMap<(SocketAddr, SocketAddr), mpsc::Sender<Vec<u8>>>,
    next_flow_id: &'a mut u64,
    proxy_tx: &'a mpsc::Sender<ProxyToStack>,
    raw_tun_tx: &'a mpsc::Sender<Vec<u8>>,
    dns_sem: &'a Arc<Semaphore>,
    upload_notify: &'a Arc<Notify>,
    chain: &'a Arc<ProxyChain>,
    fake_ips: &'a Arc<FakeIpTable>,
}

fn handle_inbound_packet(pkt: &[u8], ctx: &mut InboundCtx<'_, '_>) {
    let iface = &mut *ctx.iface;
    let start_instant = ctx.start_instant;
    let device = &mut *ctx.device;
    let sockets = &mut *ctx.sockets;
    let flows = &mut *ctx.flows;
    let active_tuples = &mut *ctx.active_tuples;
    let udp_sessions = &mut *ctx.udp_sessions;
    let next_flow_id = &mut *ctx.next_flow_id;
    let proxy_tx = ctx.proxy_tx;
    let raw_tun_tx = ctx.raw_tun_tx;
    let dns_sem = ctx.dns_sem;
    let upload_notify = ctx.upload_notify;
    let chain = ctx.chain;
    let fake_ips = ctx.fake_ips;
    match parse_ip_packet(pkt) {
        ParsedPacket::Udp { src, dst, payload } => {
            if dst.port() == 53 {
                let Ok(permit) = Arc::clone(dns_sem).try_acquire_owned() else {
                    trace!("dropping DNS query from {src}: in-flight DNS task cap reached");
                    return;
                };
                let query = payload.to_vec();
                let chain = Arc::clone(chain);
                let fake_ips = Arc::clone(fake_ips);
                let raw_tx = raw_tun_tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(resp) = dns::handle_dns_query(&query, &chain, &fake_ips).await
                        && let Some(reply_pkt) = build_udp_packet(dst, src, &resp)
                    {
                        let _ = raw_tx.send(reply_pkt).await;
                    }
                });
                return;
            }

            // General UDP NAT session: distinguish Full (drop burst packet) from Closed (respawn).
            let key = (src, dst);
            let payload_vec = payload.to_vec();
            if let Some(tx) = udp_sessions.get(&key) {
                match tx.try_send(payload_vec) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                    Err(mpsc::error::TrySendError::Closed(returned)) => {
                        let (ntx, nrx) = mpsc::channel::<Vec<u8>>(64);
                        let _ = ntx.try_send(returned);
                        udp_sessions.insert(key, ntx);
                        let chain = Arc::clone(chain);
                        let fake_ips = Arc::clone(fake_ips);
                        let raw_tx = raw_tun_tx.clone();
                        tokio::spawn(async move {
                            run_udp_session(src, dst, nrx, raw_tx, chain, fake_ips).await;
                        });
                        return;
                    }
                }
            }
            if udp_sessions.len() >= MAX_UDP_SESSIONS {
                udp_sessions.retain(|_, tx| !tx.is_closed());
                if udp_sessions.len() >= MAX_UDP_SESSIONS {
                    trace!("dropping UDP packet from {src} -> {dst}: session cap reached");
                    return;
                }
            }
            let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
            let _ = tx.try_send(payload_vec);
            udp_sessions.insert(key, tx);

            let chain = Arc::clone(chain);
            let fake_ips = Arc::clone(fake_ips);
            let raw_tx = raw_tun_tx.clone();
            tokio::spawn(async move {
                run_udp_session(src, dst, rx, raw_tx, chain, fake_ips).await;
            });
        }
        ParsedPacket::Tcp { src, dst, flags } => {
            let is_syn_only = (flags & TCP_FLAG_SYN) != 0 && (flags & TCP_FLAG_ACK) == 0;
            if is_syn_only {
                // Reap stale closed/TimeWait tuple immediately so fast reconnects succeed.
                if let Some(&old_handle) = active_tuples.get(&(src, dst)) {
                    let old_state = sockets.get::<tcp::Socket<'_>>(old_handle).state();
                    if matches!(old_state, TcpState::Closed | TcpState::TimeWait) {
                        remove_flow(old_handle, sockets, flows, active_tuples, chain);
                    }
                }
            }

            let mut admitted_syn = false;
            if is_syn_only && !active_tuples.contains_key(&(src, dst)) {
                if flows.len() >= MAX_TCP_FLOWS {
                    warn!("max TCP flows ({MAX_TCP_FLOWS}) reached; dropping SYN for {dst}");
                    return;
                }
                // Drain any previously queued RX packets before opening a new Listen socket
                // so earlier packets cannot be matched against the new listener slot.
                if !device.rx_queue.is_empty() {
                    iface.poll(smol_now(start_instant), device, sockets);
                }

                let mut sock = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
                    tcp::SocketBuffer::new(vec![0u8; TCP_BUF_SIZE]),
                );
                sock.set_nagle_enabled(false);
                sock.set_ack_delay(None);
                sock.set_timeout(Some(smoltcp::time::Duration::from_secs(
                    TCP_IDLE_TIMEOUT_SECS,
                )));
                sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(
                    TCP_KEEP_ALIVE_SECS,
                )));

                let listen_ep = IpListenEndpoint {
                    addr: Some(to_smol_ip(dst.ip())),
                    port: dst.port(),
                };
                if let Err(e) = sock.listen(listen_ep) {
                    warn!("smoltcp listen({dst}) failed: {e}");
                    return;
                }

                let flow_id = *next_flow_id;
                *next_flow_id = next_flow_id.wrapping_add(1);
                let handle = sockets.add(sock);
                let (to_proxy_tx, to_proxy_rx) = mpsc::channel::<Bytes>(CHANNEL_DEPTH);
                let backpressure = Arc::new(FlowBackpressure::new(PENDING_FROM_PROXY_HIGH_WATER));

                active_tuples.insert((src, dst), handle);
                flows.insert(
                    handle,
                    TcpFlowState {
                        flow_id,
                        tuple: (src, dst),
                        to_proxy: Some(to_proxy_tx),
                        pending_from_proxy: VecDeque::new(),
                        backpressure: Arc::clone(&backpressure),
                        proxy_eof: false,
                        client_eof_sent: false,
                        created_at: Instant::now(),
                        closed_counted: false,
                    },
                );

                chain.stats().inc_tcp();
                let proxy_tx = proxy_tx.clone();
                let upload_notify = Arc::clone(upload_notify);
                let chain = Arc::clone(chain);
                let fake_ips = Arc::clone(fake_ips);
                tokio::spawn(async move {
                    if dst.port() == 53 {
                        run_tcp_dns_flow(
                            handle,
                            flow_id,
                            to_proxy_rx,
                            proxy_tx,
                            backpressure,
                            chain,
                            fake_ips,
                        )
                        .await;
                    } else {
                        run_tcp_proxy_flow(TcpProxyFlowArgs {
                            handle,
                            flow_id,
                            dst,
                            to_proxy_rx,
                            proxy_tx,
                            backpressure,
                            upload_notify,
                            chain,
                            fake_ips,
                        })
                        .await;
                    }
                });
                admitted_syn = true;
            }
            device.push_rx(pkt);
            if admitted_syn {
                // Poll immediately so smoltcp consumes this SYN into the newly created
                // Listen socket (Listen -> SynReceived) before any concurrent SYN to the
                // same destination can be admitted in the same read batch.
                iface.poll(smol_now(start_instant), device, sockets);
            }
        }
        ParsedPacket::Other => {
            device.push_rx(pkt);
        }
    }
}

fn apply_proxy_event(
    evt: ProxyToStack,
    sockets: &mut SocketSet<'_>,
    flows: &mut HashMap<SocketHandle, TcpFlowState>,
) {
    match evt {
        ProxyToStack::Data(handle, flow_id, bytes) => {
            if let Some(flow) = flows.get_mut(&handle)
                && flow.flow_id == flow_id
            {
                flow.pending_from_proxy.push_back(bytes);
            }
        }
        ProxyToStack::Eof(handle, flow_id) => {
            if let Some(flow) = flows.get_mut(&handle)
                && flow.flow_id == flow_id
            {
                flow.proxy_eof = true;
            }
        }
        ProxyToStack::Abort(handle, flow_id) => {
            if let Some(flow) = flows.get(&handle)
                && flow.flow_id == flow_id
            {
                flow.backpressure.close();
                let sock = sockets.get_mut::<tcp::Socket<'_>>(handle);
                sock.abort();
            }
        }
    }
}

fn pump_tcp_flows(
    sockets: &mut SocketSet<'_>,
    flows: &mut HashMap<SocketHandle, TcpFlowState>,
    chain: &Arc<ProxyChain>,
) {
    for (&handle, flow) in flows.iter_mut() {
        let sock = sockets.get_mut::<tcp::Socket<'_>>(handle);

        // 1. Client -> Proxy
        if sock.can_recv() && flow.to_proxy.is_some() {
            while sock.can_recv() {
                let tx_capacity = flow.to_proxy.as_ref().map_or(0, mpsc::Sender::capacity);
                let mut chunk = None;
                let _ = sock.recv(|data| {
                    if data.is_empty() {
                        (0, ())
                    } else {
                        let take = data.len().min(32_768);
                        if tx_capacity > 0 {
                            chunk = Some(Bytes::copy_from_slice(&data[..take]));
                            (take, ())
                        } else {
                            (0, ())
                        }
                    }
                });
                if let Some(bytes) = chunk {
                    let len = bytes.len() as u64;
                    let Some(tx) = &flow.to_proxy else {
                        break;
                    };
                    match tx.try_send(bytes) {
                        Ok(()) => {
                            chain.stats().add_tx(len);
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => break,
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            flow.to_proxy = None;
                            flow.client_eof_sent = true;
                            sock.abort();
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
        }

        if !flow.client_eof_sent
            && matches!(
                sock.state(),
                TcpState::CloseWait | TcpState::LastAck | TcpState::Closing | TcpState::Closed
            )
            && !sock.can_recv()
        {
            flow.to_proxy = None;
            flow.client_eof_sent = true;
        }

        // 2. Proxy -> Client
        while sock.can_send() {
            let Some(front) = flow.pending_from_proxy.front_mut() else {
                break;
            };
            match sock.send_slice(front) {
                Ok(0) => break,
                Ok(n) => {
                    chain.stats().add_rx(n as u64);
                    flow.backpressure.release(n);
                    if n == front.len() {
                        flow.pending_from_proxy.pop_front();
                    } else {
                        let _ = front.split_to(n);
                    }
                }
                Err(_) => break,
            }
        }

        if flow.proxy_eof && flow.pending_from_proxy.is_empty() && sock.may_send() {
            sock.close();
        }
    }
}

fn remove_flow(
    handle: SocketHandle,
    sockets: &mut SocketSet<'_>,
    flows: &mut HashMap<SocketHandle, TcpFlowState>,
    active_tuples: &mut HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    chain: &Arc<ProxyChain>,
) {
    if let Some(mut flow) = flows.remove(&handle) {
        flow.backpressure.close();
        if !flow.closed_counted {
            flow.closed_counted = true;
            chain.stats().dec_tcp_active();
        }
        active_tuples.remove(&flow.tuple);
    }
    sockets.remove(handle);
}

fn reap_closed_sockets(
    sockets: &mut SocketSet<'_>,
    flows: &mut HashMap<SocketHandle, TcpFlowState>,
    active_tuples: &mut HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    chain: &Arc<ProxyChain>,
) {
    let now = Instant::now();
    let mut to_remove = Vec::new();
    for (&handle, flow) in flows.iter() {
        let sock = sockets.get::<tcp::Socket<'_>>(handle);
        let state = sock.state();
        let is_dead = state == TcpState::Closed
            || (state == TcpState::TimeWait && flow.pending_from_proxy.is_empty())
            || (matches!(state, TcpState::SynReceived | TcpState::Listen)
                && now.duration_since(flow.created_at) > SYN_REAP_TIMEOUT);
        if is_dead {
            to_remove.push(handle);
        }
    }

    for handle in to_remove {
        remove_flow(handle, sockets, flows, active_tuples, chain);
    }
}

struct TcpProxyFlowArgs {
    handle: SocketHandle,
    flow_id: u64,
    dst: SocketAddr,
    to_proxy_rx: mpsc::Receiver<Bytes>,
    proxy_tx: mpsc::Sender<ProxyToStack>,
    backpressure: Arc<FlowBackpressure>,
    upload_notify: Arc<Notify>,
    chain: Arc<ProxyChain>,
    fake_ips: Arc<FakeIpTable>,
}

async fn run_tcp_proxy_flow(args: TcpProxyFlowArgs) {
    let TcpProxyFlowArgs {
        handle,
        flow_id,
        dst,
        mut to_proxy_rx,
        proxy_tx,
        backpressure,
        upload_notify,
        chain,
        fake_ips,
    } = args;
    let target = fake_ips.resolve_target(dst);
    trace!("netns TCP flow -> {target}");
    let stream = match chain.dial_tcp(&target).await {
        Ok(s) => s,
        Err(e) => {
            debug!("netns TCP dial({target}) failed: {e}");
            let _ = proxy_tx.send(ProxyToStack::Abort(handle, flow_id)).await;
            return;
        }
    };

    let (mut reader, mut writer) = tokio::io::split(stream);

    let write_task = tokio::spawn(async move {
        while let Some(chunk) = to_proxy_rx.recv().await {
            if to_proxy_rx.len() <= CHANNEL_DEPTH / 2 {
                upload_notify.notify_one();
            }
            if writer.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    // Zero-copy read into reusable BytesMut buffer (64 KiB) gated by per-flow backpressure.
    let mut buf = BytesMut::with_capacity(64 * 1024);
    loop {
        if !backpressure.wait_for_capacity().await {
            break;
        }
        if buf.capacity() < 16 * 1024 {
            buf.reserve(64 * 1024);
        }
        match reader.read_buf(&mut buf).await {
            Ok(0) => {
                let _ = proxy_tx.send(ProxyToStack::Eof(handle, flow_id)).await;
                break;
            }
            Ok(_) => {
                let data = buf.split().freeze();
                backpressure.reserve(data.len());
                if proxy_tx
                    .send(ProxyToStack::Data(handle, flow_id, data))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Err(_) => {
                let _ = proxy_tx.send(ProxyToStack::Abort(handle, flow_id)).await;
                break;
            }
        }
    }

    let _ = write_task.await;
}

async fn run_tcp_dns_flow(
    handle: SocketHandle,
    flow_id: u64,
    mut to_proxy_rx: mpsc::Receiver<Bytes>,
    proxy_tx: mpsc::Sender<ProxyToStack>,
    backpressure: Arc<FlowBackpressure>,
    chain: Arc<ProxyChain>,
    fake_ips: Arc<FakeIpTable>,
) {
    let mut acc = Vec::new();
    while let Some(chunk) = to_proxy_rx.recv().await {
        acc.extend_from_slice(&chunk);
        while acc.len() >= 2 {
            let msg_len = usize::from(u16::from_be_bytes([acc[0], acc[1]]));
            if acc.len() < 2 + msg_len {
                break;
            }
            let query = acc[2..2 + msg_len].to_vec();
            acc.drain(..2 + msg_len);
            if let Ok(resp) = dns::handle_dns_query(&query, &chain, &fake_ips).await {
                let mut framed = Vec::with_capacity(2 + resp.len());
                framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                framed.extend_from_slice(&resp);
                if !backpressure.wait_for_capacity().await {
                    return;
                }
                backpressure.reserve(framed.len());
                if proxy_tx
                    .send(ProxyToStack::Data(handle, flow_id, Bytes::from(framed)))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    }
    let _ = proxy_tx.send(ProxyToStack::Eof(handle, flow_id)).await;
}

async fn run_udp_session(
    src: SocketAddr,
    dst: SocketAddr,
    mut rx: mpsc::Receiver<Vec<u8>>,
    raw_tun_tx: mpsc::Sender<Vec<u8>>,
    chain: Arc<ProxyChain>,
    fake_ips: Arc<FakeIpTable>,
) {
    chain.stats().inc_udp_session();
    let target = fake_ips.resolve_target(dst);

    if chain.should_bypass(&target) {
        chain.stats().inc_bypass();
        let bind_addr = match dst {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
            return;
        };
        let target_str = target.host_port_string();
        if let Err(e) = sock.connect(&target_str).await {
            debug!("UDP bypass connect({target_str}) failed: {e}");
            return;
        }
        let mut recv_buf = vec![0u8; 65_535];
        let mut idle_deadline = tokio::time::Instant::now() + UDP_IDLE_TIMEOUT;
        loop {
            tokio::select! {
                pkt = rx.recv() => {
                    let Some(data) = pkt else { break; };
                    idle_deadline = tokio::time::Instant::now() + UDP_IDLE_TIMEOUT;
                    chain.stats().add_tx(data.len() as u64);
                    if sock.send(&data).await.is_err() {
                        break;
                    }
                }
                res = sock.recv(&mut recv_buf) => {
                    match res {
                        Ok(n) => {
                            idle_deadline = tokio::time::Instant::now() + UDP_IDLE_TIMEOUT;
                            chain.stats().add_rx(n as u64);
                            if let Some(reply) = build_udp_packet(dst, src, &recv_buf[..n]) {
                                let _ = raw_tun_tx.send(reply).await;
                            }
                        }
                        Err(_) => break,
                    }
                }
                () = tokio::time::sleep_until(idle_deadline) => break,
            }
        }
        return;
    }

    let relay = match chain.dial_udp_associate().await {
        Ok(r) => r,
        Err(e) => {
            debug!("UDP ASSOCIATE failed for {target}: {e}");
            return;
        }
    };

    let mut recv_buf = vec![0u8; 65_535];
    let mut idle_deadline = tokio::time::Instant::now() + UDP_IDLE_TIMEOUT;
    loop {
        tokio::select! {
            pkt = rx.recv() => {
                let Some(data) = pkt else { break; };
                idle_deadline = tokio::time::Instant::now() + UDP_IDLE_TIMEOUT;
                chain.stats().add_tx(data.len() as u64);
                if let Err(e) = relay.send_to(&target, &data).await {
                    debug!("SOCKS5 UDP send_to({target}) failed: {e}");
                    break;
                }
            }
            res = relay.recv_from(&mut recv_buf) => {
                match res {
                    Ok((_from_target, n)) => {
                        idle_deadline = tokio::time::Instant::now() + UDP_IDLE_TIMEOUT;
                        chain.stats().add_rx(n as u64);
                        if let Some(reply) = build_udp_packet(dst, src, &recv_buf[..n]) {
                            let _ = raw_tun_tx.send(reply).await;
                        }
                    }
                    Err(RustyError::ProxyProtocol { .. }) => {
                        continue;
                    }
                    Err(_) => break,
                }
            }
            () = tokio::time::sleep_until(idle_deadline) => break,
        }
    }
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

fn smol_now(start: Instant) -> SmolInstant {
    SmolInstant::from_micros(start.elapsed().as_micros() as i64)
}

fn read_tun_nonblocking(fd: std::os::fd::RawFd, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        // SAFETY: reading from our open non-blocking TUN fd into a valid mutable slice.
        let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(rc as usize);
    }
}

fn write_tun_packet(fd: std::os::fd::RawFd, pkt: &[u8]) -> std::io::Result<()> {
    loop {
        // SAFETY: writing a complete IP packet to our open non-blocking TUN fd.
        let rc = unsafe { libc::write(fd, pkt.as_ptr().cast(), pkt.len()) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(());
    }
}
