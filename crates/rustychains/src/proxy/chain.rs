use crate::config::{ChainMode, Config, ProxyHop, ProxyProtocol};
use crate::error::{Result, RustyError};
use crate::proxy::socks5::Socks5UdpRelay;
use crate::proxy::{BoxedStream, TargetAddr, http, socks4, socks5};
use crate::stats::Stats;
use parking_lot::Mutex;
use rand::seq::SliceRandom;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, warn};

#[derive(Debug, Clone)]
struct HopHealth {
    consecutive_failures: u32,
    dead_until: Option<Instant>,
}

impl HopHealth {
    fn new() -> Self {
        Self {
            consecutive_failures: 0,
            dead_until: None,
        }
    }

    fn is_healthy(&self, now: Instant) -> bool {
        self.dead_until.is_none_or(|until| now >= until)
    }
}

/// Core multi-hop proxy chain dialer with circuit breaker and self-healing failover.
pub struct ProxyChain {
    config: Config,
    stats: Arc<Stats>,
    health: Mutex<Vec<HopHealth>>,
    rr_cursor: AtomicUsize,
}

/// Result of probing a single configured proxy hop via `--check-config --probe`.
#[derive(Debug, Clone)]
pub struct HopProbeResult {
    pub index: usize,
    pub addr: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub error: Option<String>,
}

impl ProxyChain {
    /// Actively probes each configured proxy hop (TCP connect + TLS/SOCKS5 auth check)
    /// and reports per-hop reachability and latency.
    pub async fn probe_hops(&self) -> Vec<HopProbeResult> {
        let mut results = Vec::with_capacity(self.config.proxies.len());
        for (index, hop) in self.config.proxies.iter().enumerate() {
            let addr = hop.display_addr();
            if hop.protocol == ProxyProtocol::Direct {
                results.push(HopProbeResult {
                    index,
                    addr,
                    ok: true,
                    latency_ms: 0,
                    error: None,
                });
                continue;
            }
            let start = Instant::now();
            let probe_res: Result<()> = async {
                let (mut stream, _) = self.connect_first_hop(hop).await?;
                match hop.protocol {
                    ProxyProtocol::Socks5 => {
                        timeout(
                            self.config.io_timeout,
                            socks5::authenticate(&mut stream, hop, &addr),
                        )
                        .await
                        .map_err(|_| {
                            RustyError::Timeout(self.config.io_timeout.as_millis() as u64)
                        })??;
                    }
                    ProxyProtocol::Https => {
                        let tls_cfg = http::build_tls_config(
                            hop.insecure_tls || self.config.insecure_tls,
                            self.config.ca_cert.as_deref(),
                        )?;
                        let server_name = rustls::pki_types::ServerName::try_from(hop.host.clone())
                            .map_err(|_| {
                                RustyError::Tls(format!("invalid TLS SNI '{}'", hop.host))
                            })?;
                        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
                        timeout(
                            self.config.io_timeout,
                            connector.connect(server_name, stream),
                        )
                        .await
                        .map_err(
                            |_| RustyError::Timeout(self.config.io_timeout.as_millis() as u64),
                        )?
                        .map_err(|e| RustyError::Tls(e.to_string()))?;
                    }
                    ProxyProtocol::Http
                    | ProxyProtocol::Socks4
                    | ProxyProtocol::Socks4a
                    | ProxyProtocol::Direct => {}
                }
                Ok(())
            }
            .await;

            let latency_ms = start.elapsed().as_millis() as u64;
            match probe_res {
                Ok(()) => results.push(HopProbeResult {
                    index,
                    addr,
                    ok: true,
                    latency_ms,
                    error: None,
                }),
                Err(e) => results.push(HopProbeResult {
                    index,
                    addr,
                    ok: false,
                    latency_ms,
                    error: Some(e.to_string()),
                }),
            }
        }
        results
    }

    #[must_use]
    pub fn new(config: Config, stats: Arc<Stats>) -> Arc<Self> {
        let health = vec![HopHealth::new(); config.proxies.len()];
        Arc::new(Self {
            config,
            stats,
            health: Mutex::new(health),
            rr_cursor: AtomicUsize::new(0),
        })
    }

    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    #[must_use]
    pub fn stats(&self) -> &Arc<Stats> {
        &self.stats
    }

    /// Checks whether a target should bypass the proxy chain entirely.
    #[inline]
    #[must_use]
    pub fn should_bypass(&self, target: &TargetAddr) -> bool {
        match target {
            TargetAddr::Ip(sa) => self.config.bypass.matches_ip(sa.ip()),
            TargetAddr::Domain(domain, _) => self.config.bypass.matches_domain(domain),
        }
    }

    /// Dials a TCP stream to `target` through the configured proxy chain (or direct if bypassed).
    pub async fn dial_tcp(&self, target: &TargetAddr) -> Result<BoxedStream> {
        if self.should_bypass(target) {
            self.stats.inc_bypass();
            debug!("bypassing proxy chain for {target}");
            return self.dial_direct_tcp(target).await;
        }

        if self.config.proxies.is_empty() {
            return Err(RustyError::Config(
                "no proxies configured (use -p/--proxy or a config file)".to_string(),
            ));
        }

        match self.config.mode {
            ChainMode::Strict => {
                let indices: Vec<usize> = (0..self.config.proxies.len()).collect();
                match self.dial_sequence(&indices, target).await {
                    Ok(s) => Ok(s),
                    Err(e) => {
                        self.stats.inc_proxy_error();
                        Err(e)
                    }
                }
            }
            ChainMode::Dynamic => self.dial_dynamic(target).await,
            ChainMode::Random => self.dial_random(target).await,
            ChainMode::RoundRobin => self.dial_round_robin(target).await,
            ChainMode::Failover => self.dial_failover(target).await,
        }
    }

    /// Establishes a SOCKS5 UDP ASSOCIATE session.
    /// In `Strict` multi-hop chains, refuses to silently bypass preceding non-Direct hops.
    /// In `Failover`, `Dynamic`, `Random`, and `RoundRobin` modes, retries across candidate
    /// SOCKS5 proxies with health tracking.
    pub async fn dial_udp_associate(&self) -> Result<Socks5UdpRelay> {
        let candidates = self.udp_associate_candidates()?;

        let mut last_err: Option<RustyError> = None;
        for idx in candidates {
            let hop = &self.config.proxies[idx];
            match self.try_udp_associate_hop(hop).await {
                Ok(relay) => {
                    self.mark_success(idx);
                    return Ok(relay);
                }
                Err(e) => {
                    warn!(
                        "udp_associate: hop {} failed ({e}), trying next",
                        hop.display_addr()
                    );
                    self.mark_failure(idx);
                    last_err = Some(e);
                }
            }
        }

        self.stats.inc_proxy_error();
        Err(last_err.unwrap_or_else(|| {
            RustyError::ChainExhausted("all SOCKS5 UDP associate candidates failed".to_string())
        }))
    }

    fn udp_associate_candidates(&self) -> Result<Vec<usize>> {
        if self.config.proxies.is_empty() {
            return Err(RustyError::UdpUnsupported);
        }

        match self.config.mode {
            ChainMode::Strict => {
                // In Strict mode, only allow direct UDP ASSOCIATE if no other non-Direct hop
                // would be silently bypassed.
                let non_direct: Vec<usize> = self
                    .config
                    .proxies
                    .iter()
                    .enumerate()
                    .filter_map(|(i, h)| (h.protocol != ProxyProtocol::Direct).then_some(i))
                    .collect();
                if non_direct.len() != 1
                    || self.config.proxies[non_direct[0]].protocol != ProxyProtocol::Socks5
                {
                    return Err(RustyError::UdpUnsupported);
                }
                Ok(non_direct)
            }
            ChainMode::Failover | ChainMode::Dynamic => {
                let mut order: Vec<usize> = self
                    .healthy_indices()
                    .into_iter()
                    .filter(|&i| self.config.proxies[i].protocol == ProxyProtocol::Socks5)
                    .collect();
                let unhealthy: Vec<usize> = (0..self.config.proxies.len())
                    .filter(|&i| {
                        self.config.proxies[i].protocol == ProxyProtocol::Socks5
                            && !order.contains(&i)
                    })
                    .collect();
                order.extend(unhealthy);
                if order.is_empty() {
                    return Err(RustyError::UdpUnsupported);
                }
                Ok(order)
            }
            ChainMode::Random => {
                let mut healthy: Vec<usize> = self
                    .healthy_indices()
                    .into_iter()
                    .filter(|&i| self.config.proxies[i].protocol == ProxyProtocol::Socks5)
                    .collect();
                let mut unhealthy: Vec<usize> = (0..self.config.proxies.len())
                    .filter(|&i| {
                        self.config.proxies[i].protocol == ProxyProtocol::Socks5
                            && !healthy.contains(&i)
                    })
                    .collect();
                {
                    let mut rng = rand::rng();
                    healthy.shuffle(&mut rng);
                    unhealthy.shuffle(&mut rng);
                }
                healthy.extend(unhealthy);
                if healthy.is_empty() {
                    return Err(RustyError::UdpUnsupported);
                }
                Ok(healthy)
            }
            ChainMode::RoundRobin => {
                let total = self.config.proxies.len();
                let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % total;
                let healthy_set = self.healthy_indices();
                let mut healthy = Vec::new();
                let mut unhealthy = Vec::new();
                for offset in 0..total {
                    let idx = (start + offset) % total;
                    if self.config.proxies[idx].protocol == ProxyProtocol::Socks5 {
                        if healthy_set.contains(&idx) {
                            healthy.push(idx);
                        } else {
                            unhealthy.push(idx);
                        }
                    }
                }
                healthy.extend(unhealthy);
                if healthy.is_empty() {
                    return Err(RustyError::UdpUnsupported);
                }
                Ok(healthy)
            }
        }
    }

    async fn try_udp_associate_hop(&self, hop: &ProxyHop) -> Result<Socks5UdpRelay> {
        let (stream, peer_ip) = self.connect_first_hop(hop).await?;
        timeout(
            self.config.io_timeout,
            socks5::handshake_udp_associate(stream, hop, peer_ip),
        )
        .await
        .map_err(|_| RustyError::Timeout(self.config.io_timeout.as_millis() as u64))?
    }

    async fn dial_dynamic(&self, target: &TargetAddr) -> Result<BoxedStream> {
        if self
            .config
            .proxies
            .iter()
            .all(|h| h.protocol == ProxyProtocol::Direct)
        {
            return self.dial_direct_tcp(target).await;
        }

        let mut candidates: Vec<usize> = self
            .healthy_indices()
            .into_iter()
            .filter(|&i| self.config.proxies[i].protocol != ProxyProtocol::Direct)
            .collect();
        if candidates.is_empty() {
            candidates = (0..self.config.proxies.len())
                .filter(|&i| self.config.proxies[i].protocol != ProxyProtocol::Direct)
                .collect();
        }

        // Preserve full established prefix so skipping an unreachable downstream hop never
        // bypasses earlier hops in the chain.
        let mut established_prefix: Vec<usize> = Vec::new();
        let mut active_stream: Option<BoxedStream> = None;
        let mut last_err: Option<RustyError> = None;

        for idx in candidates {
            let hop = &self.config.proxies[idx];
            loop {
                match active_stream.take() {
                    None => {
                        match self.connect_first_hop(hop).await {
                            Ok((s, _)) => {
                                established_prefix.push(idx);
                                active_stream = Some(s);
                            }
                            Err(e) => {
                                warn!(
                                    "dynamic_chain: skipping dead hop {}: {e}",
                                    hop.display_addr()
                                );
                                self.mark_failure(idx);
                                last_err = Some(e);
                            }
                        }
                        break;
                    }
                    Some(prev_stream) => {
                        let Some(&prev_idx) = established_prefix.last() else {
                            continue;
                        };
                        let prev_hop = &self.config.proxies[prev_idx];
                        let next_target = TargetAddr::from_hop(hop);
                        match self.tunnel_hop(prev_stream, prev_hop, &next_target).await {
                            Ok(tunneled) => {
                                self.mark_success(prev_idx);
                                established_prefix.push(idx);
                                active_stream = Some(tunneled);
                                break;
                            }
                            Err(e) if is_cur_hop_error(&e) => {
                                warn!(
                                    "dynamic_chain: hop {} failed auth/TLS ({e}), removing from chain",
                                    prev_hop.display_addr()
                                );
                                self.mark_failure(prev_idx);
                                last_err = Some(e);
                                established_prefix.pop();
                                if !established_prefix.is_empty() {
                                    if let Ok(rebuilt) = self.dial_prefix(&established_prefix).await
                                    {
                                        active_stream = Some(rebuilt);
                                    } else {
                                        established_prefix.clear();
                                    }
                                }
                                // Retry `idx` against the shortened prefix (or as the new first hop).
                            }
                            Err(e) => {
                                warn!(
                                    "dynamic_chain: skipping unreachable hop {}: {e}",
                                    hop.display_addr()
                                );
                                self.mark_failure(idx);
                                last_err = Some(e);
                                // Rebuild the full established prefix cleanly instead of bypassing earlier hops.
                                if let Ok(rebuilt) = self.dial_prefix(&established_prefix).await {
                                    active_stream = Some(rebuilt);
                                } else {
                                    established_prefix.clear();
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }

        while let (Some(stream), Some(last_idx)) =
            (active_stream.take(), established_prefix.last().copied())
        {
            let last_hop = &self.config.proxies[last_idx];
            match self.tunnel_hop(stream, last_hop, target).await {
                Ok(final_stream) => {
                    self.mark_success(last_idx);
                    return Ok(final_stream);
                }
                Err(e) => {
                    if should_penalize_hop(&e) {
                        self.mark_failure(last_idx);
                    }
                    if established_prefix.len() > 1 {
                        warn!(
                            "dynamic_chain: exit hop {} failed ({e}), retrying with shortened prefix",
                            last_hop.display_addr()
                        );
                        established_prefix.pop();
                        match self.dial_prefix(&established_prefix).await {
                            Ok(rebuilt) => {
                                active_stream = Some(rebuilt);
                                continue;
                            }
                            Err(rebuild_err) => {
                                self.stats.inc_proxy_error();
                                return Err(rebuild_err);
                            }
                        }
                    }
                    self.stats.inc_proxy_error();
                    return Err(e);
                }
            }
        }

        self.stats.inc_proxy_error();
        Err(last_err.unwrap_or_else(|| {
            RustyError::ChainExhausted("no alive proxies available in dynamic chain".to_string())
        }))
    }

    async fn dial_prefix(&self, prefix: &[usize]) -> Result<BoxedStream> {
        if prefix.is_empty() {
            return Err(RustyError::ChainExhausted("empty prefix".to_string()));
        }
        let (mut stream, _) = self
            .connect_first_hop(&self.config.proxies[prefix[0]])
            .await?;
        for window in prefix.windows(2) {
            let cur_hop = &self.config.proxies[window[0]];
            let next_target = TargetAddr::from_hop(&self.config.proxies[window[1]]);
            stream = self.tunnel_hop(stream, cur_hop, &next_target).await?;
        }
        Ok(stream)
    }

    async fn dial_random(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let total = self.config.proxies.len();
        if total == 0 {
            self.stats.inc_proxy_error();
            return Err(RustyError::ChainExhausted(
                "random chain has no proxies".to_string(),
            ));
        }
        let want_len = self.config.chain_len.unwrap_or(1).max(1).min(total);
        let mut attempted: HashSet<Vec<usize>> = HashSet::new();
        let mut last_err = None;

        // Phase 1: try healthy hop sequences without repeats.
        let max_healthy_attempts = total.max(2);
        for _ in 0..max_healthy_attempts {
            let mut healthy = self.healthy_indices();
            if healthy.is_empty() {
                break;
            }
            let len = want_len.min(healthy.len());
            let chosen = {
                let mut rng = rand::rng();
                if len == 1 {
                    healthy.shuffle(&mut rng);
                    healthy
                        .into_iter()
                        .map(|idx| vec![idx])
                        .find(|seq| !attempted.contains(seq))
                } else {
                    let mut candidate = None;
                    for _ in 0..8 {
                        healthy.shuffle(&mut rng);
                        let seq = healthy[..len].to_vec();
                        if !attempted.contains(&seq) {
                            candidate = Some(seq);
                            break;
                        }
                    }
                    candidate
                }
            };
            let Some(seq) = chosen else {
                break;
            };
            attempted.insert(seq.clone());
            match self.dial_sequence(&seq, target).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }

        // Phase 2: fall back to cooled-down hops once all healthy candidates are exhausted.
        let mut all_pool: Vec<usize> = (0..total).collect();
        let max_fallback_attempts = total.max(2);
        for _ in 0..max_fallback_attempts {
            let chosen = {
                let mut rng = rand::rng();
                if want_len == 1 {
                    all_pool.shuffle(&mut rng);
                    all_pool
                        .iter()
                        .copied()
                        .map(|idx| vec![idx])
                        .find(|seq| !attempted.contains(seq))
                } else {
                    let mut candidate = None;
                    for _ in 0..8 {
                        all_pool.shuffle(&mut rng);
                        let seq = all_pool[..want_len].to_vec();
                        if !attempted.contains(&seq) {
                            candidate = Some(seq);
                            break;
                        }
                    }
                    candidate
                }
            };
            let Some(seq) = chosen else {
                break;
            };
            attempted.insert(seq.clone());
            match self.dial_sequence(&seq, target).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }

        self.stats.inc_proxy_error();
        Err(last_err.unwrap_or_else(|| {
            RustyError::ChainExhausted("random chain exhausted all attempts".to_string())
        }))
    }

    async fn dial_round_robin(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let total = self.config.proxies.len();
        if total == 0 {
            self.stats.inc_proxy_error();
            return Err(RustyError::ChainExhausted(
                "round-robin chain has no proxies".to_string(),
            ));
        }
        let want_len = self.config.chain_len.unwrap_or(1).max(1).min(total);
        let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % total;
        let mut attempted: HashSet<Vec<usize>> = HashSet::new();
        let mut last_err = None;

        // Phase 1: try healthy hop sequences without repeats.
        for offset in 0..total {
            let healthy = self.healthy_indices();
            if healthy.is_empty() {
                break;
            }
            let mut seq = Vec::with_capacity(want_len);
            for k in 0..total {
                let idx = (start + offset + k) % total;
                if healthy.contains(&idx) {
                    seq.push(idx);
                    if seq.len() == want_len {
                        break;
                    }
                }
            }
            if seq.is_empty() || !attempted.insert(seq.clone()) {
                continue;
            }
            match self.dial_sequence(&seq, target).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }

        // Phase 2: fall back to cooled-down hops once all healthy candidates are exhausted.
        for offset in 0..total {
            let seq: Vec<usize> = (0..want_len)
                .map(|k| (start + offset + k) % total)
                .collect();
            if !attempted.insert(seq.clone()) {
                continue;
            }
            match self.dial_sequence(&seq, target).await {
                Ok(s) => return Ok(s),
                Err(e) => last_err = Some(e),
            }
        }

        self.stats.inc_proxy_error();
        Err(last_err.unwrap_or_else(|| {
            RustyError::ChainExhausted("round-robin chain exhausted all proxies".to_string())
        }))
    }

    async fn dial_failover(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let mut order = self.healthy_indices();
        for i in 0..self.config.proxies.len() {
            if !order.contains(&i) {
                order.push(i);
            }
        }
        let mut last_err = None;
        for idx in order {
            match self.dial_sequence(&[idx], target).await {
                Ok(s) => return Ok(s),
                Err(e) => {
                    warn!(
                        "failover: hop {} failed ({e}), trying next",
                        self.config.proxies[idx].display_addr()
                    );
                    last_err = Some(e);
                }
            }
        }
        self.stats.inc_proxy_error();
        Err(last_err.unwrap_or_else(|| {
            RustyError::ChainExhausted("all failover proxies failed".to_string())
        }))
    }

    /// Dials an exact sequence of hop indices `hop[0] -> hop[1] -> ... -> hop[k] -> target`.
    async fn dial_sequence(&self, indices: &[usize], target: &TargetAddr) -> Result<BoxedStream> {
        let filtered: Vec<usize> = indices
            .iter()
            .copied()
            .filter(|&i| self.config.proxies[i].protocol != ProxyProtocol::Direct)
            .collect();

        if filtered.is_empty() {
            return self.dial_direct_tcp(target).await;
        }

        let first_idx = filtered[0];
        let first_hop = &self.config.proxies[first_idx];

        let (mut stream, _) = match self.connect_first_hop(first_hop).await {
            Ok(res) => res,
            Err(e) => {
                self.mark_failure(first_idx);
                return Err(e);
            }
        };

        for window in filtered.windows(2) {
            let cur_idx = window[0];
            let next_idx = window[1];
            let cur_hop = &self.config.proxies[cur_idx];
            let next_hop = &self.config.proxies[next_idx];
            let next_target = TargetAddr::from_hop(next_hop);
            debug!(
                "chaining {} -> {}",
                cur_hop.display_addr(),
                next_hop.display_addr()
            );
            match self.tunnel_hop(stream, cur_hop, &next_target).await {
                Ok(s) => {
                    self.mark_success(cur_idx);
                    stream = s;
                }
                Err(e) => {
                    if is_cur_hop_error(&e) {
                        self.mark_failure(cur_idx);
                    } else {
                        self.mark_failure(next_idx);
                    }
                    return Err(e);
                }
            }
        }

        let last_idx = filtered[filtered.len() - 1];
        let last_hop = &self.config.proxies[last_idx];
        debug!("tunneling {} -> {target}", last_hop.display_addr());
        match self.tunnel_hop(stream, last_hop, target).await {
            Ok(s) => {
                self.mark_success(last_idx);
                Ok(s)
            }
            Err(e) => {
                if should_penalize_hop(&e) {
                    self.mark_failure(last_idx);
                }
                Err(e)
            }
        }
    }

    async fn connect_first_hop(&self, hop: &ProxyHop) -> Result<(BoxedStream, IpAddr)> {
        // Use tuple `(host, port)` so bare IPv6 hosts like `::1` connect without bracket syntax errors.
        let tcp = timeout(
            self.config.connect_timeout,
            TcpStream::connect((hop.host.as_str(), hop.port)),
        )
        .await
        .map_err(|_| RustyError::Timeout(self.config.connect_timeout.as_millis() as u64))??;
        let _ = tcp.set_nodelay(true);
        let peer_ip = tcp.peer_addr()?.ip();
        Ok((Box::new(tcp), peer_ip))
    }

    async fn tunnel_hop(
        &self,
        mut stream: BoxedStream,
        hop: &ProxyHop,
        target: &TargetAddr,
    ) -> Result<BoxedStream> {
        let io_timeout = self.config.io_timeout;
        let ca_cert = self.config.ca_cert.as_deref();
        let fut = async move {
            match hop.protocol {
                ProxyProtocol::Socks5 => {
                    socks5::handshake_connect(&mut stream, hop, target).await?;
                    Ok(stream)
                }
                ProxyProtocol::Socks4 | ProxyProtocol::Socks4a => {
                    socks4::handshake_connect(&mut stream, hop, target).await?;
                    Ok(stream)
                }
                ProxyProtocol::Http | ProxyProtocol::Https => {
                    http::handshake_connect(stream, hop, target, ca_cert).await
                }
                ProxyProtocol::Direct => Ok(stream),
            }
        };
        timeout(io_timeout, fut)
            .await
            .map_err(|_| RustyError::Timeout(io_timeout.as_millis() as u64))?
    }

    async fn dial_direct_tcp(&self, target: &TargetAddr) -> Result<BoxedStream> {
        let tcp = match target {
            TargetAddr::Ip(sa) => timeout(self.config.connect_timeout, TcpStream::connect(sa))
                .await
                .map_err(|_| {
                    RustyError::Timeout(self.config.connect_timeout.as_millis() as u64)
                })??,
            TargetAddr::Domain(host, port) => timeout(
                self.config.connect_timeout,
                TcpStream::connect((host.as_str(), *port)),
            )
            .await
            .map_err(|_| RustyError::Timeout(self.config.connect_timeout.as_millis() as u64))??,
        };
        let _ = tcp.set_nodelay(true);
        Ok(Box::new(tcp))
    }

    fn healthy_indices(&self) -> Vec<usize> {
        let now = Instant::now();
        let guard = self.health.lock();
        guard
            .iter()
            .enumerate()
            .filter_map(|(i, h)| h.is_healthy(now).then_some(i))
            .collect()
    }

    fn mark_success(&self, idx: usize) {
        let mut guard = self.health.lock();
        if let Some(h) = guard.get_mut(idx) {
            h.consecutive_failures = 0;
            h.dead_until = None;
        }
    }

    fn mark_failure(&self, idx: usize) {
        let mut guard = self.health.lock();
        if let Some(h) = guard.get_mut(idx) {
            h.consecutive_failures = h.consecutive_failures.saturating_add(1);
            if h.consecutive_failures >= self.config.dead_threshold.max(1) {
                let cooldown = self.config.dead_cooldown.max(Duration::from_secs(1));
                h.dead_until = Some(Instant::now() + cooldown);
            }
        }
    }
}

/// Returns `true` when a `tunnel_hop` failure is caused by the current hop itself
/// (authentication rejection or TLS handshake failure) rather than the downstream hop.
#[inline]
fn is_cur_hop_error(err: &RustyError) -> bool {
    matches!(err, RustyError::ProxyAuth { .. } | RustyError::Tls(_))
}

#[inline]
fn should_penalize_hop(err: &RustyError) -> bool {
    matches!(
        err,
        RustyError::ProxyAuth { .. }
            | RustyError::Tls(_)
            | RustyError::Io(_)
            | RustyError::Timeout(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::io::Write as _;
    use std::net::{Ipv4Addr, SocketAddr};
    use tempfile::NamedTempFile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio_rustls::TlsAcceptor;

    fn test_config(mode: ChainMode, proxies: Vec<ProxyHop>) -> Config {
        Config {
            proxies,
            mode,
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            dead_threshold: 1,
            dead_cooldown: Duration::from_secs(60),
            ..Config::default()
        }
    }

    async fn spawn_http_407_proxy() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .await;
                });
            }
        });
        addr
    }

    async fn spawn_http_connect_proxy() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let Ok(n) = client.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let Some(target) = req.lines().next().and_then(|l| l.split_whitespace().nth(1))
                    else {
                        return;
                    };
                    let Ok(mut upstream) = TcpStream::connect(target).await else {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                        return;
                    };
                    let _ = client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        addr
    }

    async fn spawn_socks5_udp_proxy(reject_udp: bool) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    if s.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; usize::from(hdr[1])];
                    if s.read_exact(&mut methods).await.is_err() {
                        return;
                    }
                    // Select no-auth
                    if s.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    let mut req_hdr = [0u8; 4];
                    if s.read_exact(&mut req_hdr).await.is_err() {
                        return;
                    }
                    let addr_len = match req_hdr[3] {
                        0x01 => 6,
                        0x04 => 18,
                        _ => return,
                    };
                    let mut rest = vec![0u8; addr_len];
                    if s.read_exact(&mut rest).await.is_err() {
                        return;
                    }
                    if reject_udp {
                        // Reply: command not supported (0x07)
                        let _ = s
                            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                        return;
                    }
                    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
                    let udp_addr = udp.local_addr().expect("udp local_addr");
                    let port = udp_addr.port().to_be_bytes();
                    let ip = match udp_addr.ip() {
                        IpAddr::V4(v4) => v4.octets(),
                        IpAddr::V6(_) => Ipv4Addr::LOCALHOST.octets(),
                    };
                    let reply = [
                        0x05, 0x00, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], port[0], port[1],
                    ];
                    if s.write_all(&reply).await.is_err() {
                        return;
                    }
                    // Keep control connection alive until client drops it.
                    let mut sink = [0u8; 16];
                    let _ = s.read(&mut sink).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn bug06_dial_dynamic_direct_only_connects_directly() {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let echo_addr = echo.local_addr().expect("echo addr");
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo.accept().await {
                let mut buf = [0u8; 4];
                if s.read_exact(&mut buf).await.is_ok() {
                    let _ = s.write_all(&buf).await;
                }
            }
        });

        let direct1 = ProxyHop::parse_uri("direct://", false).expect("direct1");
        let direct2 = ProxyHop::parse_uri("raw://", false).expect("direct2");
        let cfg = test_config(ChainMode::Dynamic, vec![direct1, direct2]);
        let chain = ProxyChain::new(cfg, Stats::new());

        let mut stream = chain
            .dial_tcp(&TargetAddr::Ip(echo_addr))
            .await
            .expect("direct-only dynamic chain should connect directly");
        stream.write_all(b"PING").await.expect("write");
        let mut resp = [0u8; 4];
        stream.read_exact(&mut resp).await.expect("read");
        assert_eq!(&resp, b"PING");
    }

    #[tokio::test]
    async fn bug07_tunnel_hop_auth_failure_penalizes_cur_idx_not_next_idx() {
        let bad_auth_addr = spawn_http_407_proxy().await;
        let good_proxy_addr = spawn_http_connect_proxy().await;

        let hop0 = ProxyHop::parse_uri(&format!("http://{bad_auth_addr}"), false).expect("hop0");
        let hop1 = ProxyHop::parse_uri(&format!("http://{good_proxy_addr}"), false).expect("hop1");

        let cfg = test_config(ChainMode::Strict, vec![hop0, hop1]);
        let chain = ProxyChain::new(cfg, Stats::new());

        let target = TargetAddr::Ip("127.0.0.1:9".parse().expect("target"));
        let err = chain
            .dial_tcp(&target)
            .await
            .err()
            .expect("expected 407 ProxyAuth");
        assert!(matches!(err, RustyError::ProxyAuth { .. }));

        let health = chain.health.lock();
        assert_eq!(
            health[0].consecutive_failures, 1,
            "cur_idx (hop 0) must be penalized for auth failure"
        );
        assert!(
            health[0].dead_until.is_some(),
            "cur_idx (hop 0) should be marked dead at dead_threshold=1"
        );
        assert_eq!(
            health[1].consecutive_failures, 0,
            "next_idx (hop 1) must NOT be penalized when cur_idx fails auth"
        );
        assert!(health[1].dead_until.is_none());
    }

    #[tokio::test]
    async fn bug07_tunnel_hop_tls_failure_penalizes_cur_idx_not_next_idx() {
        // Plain TCP listener that immediately closes without speaking TLS -> triggers RustyError::Tls
        let non_tls = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let non_tls_addr = non_tls.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = non_tls.accept().await {
                let _ = s.write_all(b"NOT-TLS\r\n").await;
            }
        });
        let good_proxy_addr = spawn_http_connect_proxy().await;

        let hop0 = ProxyHop::parse_uri(&format!("https://{non_tls_addr}"), false).expect("hop0");
        let hop1 = ProxyHop::parse_uri(&format!("http://{good_proxy_addr}"), false).expect("hop1");

        let cfg = test_config(ChainMode::Strict, vec![hop0, hop1]);
        let chain = ProxyChain::new(cfg, Stats::new());

        let target = TargetAddr::Ip("127.0.0.1:9".parse().expect("target"));
        let err = chain
            .dial_tcp(&target)
            .await
            .err()
            .expect("expected TLS error");
        assert!(matches!(err, RustyError::Tls(_)));

        let health = chain.health.lock();
        assert_eq!(
            health[0].consecutive_failures, 1,
            "cur_idx (hop 0) must be penalized for TLS failure"
        );
        assert_eq!(
            health[1].consecutive_failures, 0,
            "next_idx (hop 1) must NOT be penalized for cur_idx TLS failure"
        );
    }

    #[tokio::test]
    async fn bug07_dynamic_chain_recovers_when_first_hop_fails_auth() {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let echo_addr = echo.local_addr().expect("echo addr");
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo.accept().await {
                let mut buf = [0u8; 4];
                if s.read_exact(&mut buf).await.is_ok() {
                    let _ = s.write_all(&buf).await;
                }
            }
        });

        let bad_auth_addr = spawn_http_407_proxy().await;
        let good_proxy_addr = spawn_http_connect_proxy().await;

        let hop0 = ProxyHop::parse_uri(&format!("http://{bad_auth_addr}"), false).expect("hop0");
        let hop1 = ProxyHop::parse_uri(&format!("http://{good_proxy_addr}"), false).expect("hop1");

        let cfg = test_config(ChainMode::Dynamic, vec![hop0, hop1]);
        let chain = ProxyChain::new(cfg, Stats::new());

        let mut stream = chain
            .dial_tcp(&TargetAddr::Ip(echo_addr))
            .await
            .expect("dynamic chain should drop bad-auth hop0 and succeed via hop1");
        stream.write_all(b"OKAY").await.expect("write");
        let mut resp = [0u8; 4];
        stream.read_exact(&mut resp).await.expect("read");
        assert_eq!(&resp, b"OKAY");

        let health = chain.health.lock();
        assert_eq!(health[0].consecutive_failures, 1);
        assert_eq!(health[1].consecutive_failures, 0);
    }

    #[tokio::test]
    async fn bug05_udp_associate_failover_with_chain_len_gt_1_and_health_tracking() {
        let bad_socks = spawn_socks5_udp_proxy(true).await;
        let good_socks = spawn_socks5_udp_proxy(false).await;

        for mode in [
            ChainMode::Failover,
            ChainMode::Dynamic,
            ChainMode::Random,
            ChainMode::RoundRobin,
        ] {
            let hop0 = ProxyHop::parse_uri(&format!("socks5://{bad_socks}"), false).expect("hop0");
            let hop1 = ProxyHop::parse_uri(&format!("socks5://{good_socks}"), false).expect("hop1");

            let mut cfg = test_config(mode, vec![hop0, hop1]);
            cfg.chain_len = Some(2);
            let chain = ProxyChain::new(cfg, Stats::new());

            let relay = chain
                .dial_udp_associate()
                .await
                .unwrap_or_else(|e| panic!("mode {mode:?} should failover UDP associate: {e}"));
            assert_ne!(relay.relay_addr.port(), 0);

            // For deterministic Failover/Dynamic, hop0 was tried first and penalized while hop1 succeeded.
            if matches!(mode, ChainMode::Failover | ChainMode::Dynamic) {
                let health = chain.health.lock();
                assert_eq!(health[0].consecutive_failures, 1);
                assert!(health[0].dead_until.is_some());
                assert_eq!(health[1].consecutive_failures, 0);
            }
        }
    }

    #[tokio::test]
    async fn bug05_udp_associate_strict_multi_hop_still_rejected() {
        let s1 = spawn_socks5_udp_proxy(false).await;
        let s2 = spawn_socks5_udp_proxy(false).await;
        let hop0 = ProxyHop::parse_uri(&format!("socks5://{s1}"), false).expect("hop0");
        let hop1 = ProxyHop::parse_uri(&format!("socks5://{s2}"), false).expect("hop1");
        let cfg = test_config(ChainMode::Strict, vec![hop0, hop1]);
        let chain = ProxyChain::new(cfg, Stats::new());

        let err = chain
            .dial_udp_associate()
            .await
            .err()
            .expect("strict multi-hop must reject UDP associate");
        assert!(matches!(err, RustyError::UdpUnsupported));
    }

    #[test]
    fn dir01_custom_ca_loading_errors() {
        // 1. Missing file
        let err = http::build_tls_config(
            false,
            Some(std::path::Path::new("/nonexistent/rustychains-ca.pem")),
        )
        .expect_err("missing CA file must error");
        assert!(matches!(err, RustyError::Tls(_)));

        // 2. Empty file (no PEM certs)
        let empty = NamedTempFile::new().expect("temp");
        let err = http::build_tls_config(false, Some(empty.path()))
            .expect_err("empty CA file must error");
        assert!(matches!(err, RustyError::Tls(_)));

        // 3. PEM block with corrupt DER payload
        let mut corrupt = NamedTempFile::new().expect("temp");
        writeln!(
            corrupt,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
        )
        .expect("write");
        let err = http::build_tls_config(false, Some(corrupt.path()))
            .expect_err("corrupt DER cert must error");
        assert!(matches!(err, RustyError::Tls(_)));
    }

    #[tokio::test]
    async fn dir01_https_proxy_verifies_against_custom_ca_bundle() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate self-signed cert");
        let pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();

        let mut ca_file = NamedTempFile::new().expect("ca temp");
        ca_file.write_all(pem.as_bytes()).expect("write ca pem");

        let server_certs = vec![CertificateDer::from_pem_slice(pem.as_bytes()).expect("cert der")];
        let server_key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("key der");

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_no_client_auth()
            .with_single_cert(server_certs, server_key)
            .expect("server cert");
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls");
        let tls_port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut buf = [0u8; 512];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nHELLO")
                        .await;
                });
            }
        });

        let hop = ProxyHop::parse_uri(&format!("https://localhost:{tls_port}"), false)
            .expect("https hop");
        let target = TargetAddr::Domain("example.com".to_string(), 443);

        // Without custom CA: TLS verification must fail.
        let cfg_no_ca = test_config(ChainMode::Strict, vec![hop.clone()]);
        let chain_no_ca = ProxyChain::new(cfg_no_ca, Stats::new());
        let err = chain_no_ca
            .dial_tcp(&target)
            .await
            .err()
            .expect("self-signed cert without custom CA must fail");
        assert!(matches!(err, RustyError::Tls(_)));

        // With custom CA: TLS verification and HTTP CONNECT must succeed.
        let mut cfg_with_ca = test_config(ChainMode::Strict, vec![hop]);
        cfg_with_ca.ca_cert = Some(ca_file.path().to_path_buf());
        let chain_with_ca = ProxyChain::new(cfg_with_ca, Stats::new());
        let mut stream = chain_with_ca
            .dial_tcp(&target)
            .await
            .expect("custom CA bundle must verify self-signed proxy");
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).await.expect("read payload");
        assert_eq!(&got, b"HELLO");
    }

    #[tokio::test]
    async fn strict_multihop_circuit_breaker_trips_at_dead_threshold_3() {
        let good_addr = spawn_http_connect_proxy().await;
        let bad_auth_addr = spawn_http_407_proxy().await;

        let hop0 = ProxyHop::parse_uri(&format!("http://{good_addr}"), false).expect("hop0");
        let hop1 = ProxyHop::parse_uri(&format!("http://{bad_auth_addr}"), false).expect("hop1");

        let mut cfg = test_config(ChainMode::Strict, vec![hop0, hop1]);
        cfg.dead_threshold = 3;
        let chain = ProxyChain::new(cfg, Stats::new());

        let target = TargetAddr::Ip("127.0.0.1:9".parse().expect("target"));
        for attempt in 1..=3 {
            let err = chain
                .dial_tcp(&target)
                .await
                .err()
                .expect("expected hop1 auth failure");
            assert!(matches!(err, RustyError::ProxyAuth { .. }));
            let health = chain.health.lock();
            assert_eq!(health[0].consecutive_failures, 0);
            assert_eq!(health[1].consecutive_failures, attempt);
            if attempt < 3 {
                assert!(health[1].dead_until.is_none());
            } else {
                assert!(health[1].dead_until.is_some());
            }
        }
    }

    #[tokio::test]
    async fn dynamic_chain_recovers_when_exit_hop_fails() {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let echo_addr = echo.local_addr().expect("echo addr");
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo.accept().await {
                let mut buf = [0u8; 4];
                if s.read_exact(&mut buf).await.is_ok() {
                    let _ = s.write_all(&buf).await;
                }
            }
        });

        let good_addr = spawn_http_connect_proxy().await;
        let bad_auth_addr = spawn_http_407_proxy().await;

        let hop0 = ProxyHop::parse_uri(&format!("http://{good_addr}"), false).expect("hop0");
        let hop1 = ProxyHop::parse_uri(&format!("http://{bad_auth_addr}"), false).expect("hop1");

        let cfg = test_config(ChainMode::Dynamic, vec![hop0, hop1]);
        let chain = ProxyChain::new(cfg, Stats::new());

        let mut stream = chain
            .dial_tcp(&TargetAddr::Ip(echo_addr))
            .await
            .expect("dynamic chain should pop failing exit hop1 and retry via hop0");
        stream.write_all(b"EXIT").await.expect("write");
        let mut resp = [0u8; 4];
        stream.read_exact(&mut resp).await.expect("read");
        assert_eq!(&resp, b"EXIT");

        let health = chain.health.lock();
        assert_eq!(health[0].consecutive_failures, 0);
        assert_eq!(health[1].consecutive_failures, 1);
    }

    #[tokio::test]
    async fn round_robin_and_random_dedup_and_cooldown_fallback() {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let echo_addr = echo.local_addr().expect("echo addr");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(&buf).await;
                    }
                });
            }
        });

        // Counting failing proxy so we can assert it is attempted at most once per dial call.
        let fail_hits = Arc::new(AtomicUsize::new(0));
        let fail_hits_srv = Arc::clone(&fail_hits);
        let fail_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fail");
        let fail_addr = fail_listener.local_addr().expect("fail addr");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = fail_listener.accept().await {
                fail_hits_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .await;
                });
            }
        });

        let good_addr = spawn_http_connect_proxy().await;

        for mode in [ChainMode::RoundRobin, ChainMode::Random] {
            fail_hits.store(0, Ordering::SeqCst);
            let hop0 = ProxyHop::parse_uri(&format!("http://{fail_addr}"), false).expect("hop0");
            let hop1 = ProxyHop::parse_uri(&format!("http://{good_addr}"), false).expect("hop1");

            let mut cfg = test_config(mode, vec![hop0, hop1]);
            cfg.dead_threshold = 1;
            let chain = ProxyChain::new(cfg, Stats::new());
            // Put hop1 in cooldown so only hop0 is initially healthy; hop0 fails -> must fall back to hop1.
            chain.mark_failure(1);

            let mut stream = chain
                .dial_tcp(&TargetAddr::Ip(echo_addr))
                .await
                .unwrap_or_else(|e| {
                    panic!("mode {mode:?} should fall back to cooled-down hop1: {e}")
                });
            stream.write_all(b"FALL").await.expect("write");
            let mut resp = [0u8; 4];
            stream.read_exact(&mut resp).await.expect("read");
            assert_eq!(&resp, b"FALL");
            assert_eq!(
                fail_hits.load(Ordering::SeqCst),
                1,
                "mode {mode:?} must not retry duplicate hop0 sequence"
            );
        }
    }

    #[tokio::test]
    async fn probe_hops_checks_socks5_auth_and_unreachable_hop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let ok_addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 16];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(&[0x05, 0x00]).await;
            }
        });

        let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind dead");
        let dead_addr = dead_listener.local_addr().expect("dead addr");
        drop(dead_listener);

        let cfg = Config {
            connect_timeout: Duration::from_millis(500),
            io_timeout: Duration::from_millis(500),
            proxies: vec![
                ProxyHop::parse_uri(&format!("socks5://{ok_addr}"), false).expect("ok hop"),
                ProxyHop::parse_uri(&format!("socks5://{dead_addr}"), false).expect("dead hop"),
            ],
            ..Config::default()
        };
        let chain = ProxyChain::new(cfg, Stats::new());
        let results = chain.probe_hops().await;
        srv.await.expect("join");

        assert_eq!(results.len(), 2);
        assert!(results[0].ok, "first hop should probe OK: {:?}", results[0]);
        assert!(!results[1].ok, "second hop should fail probe");
        assert!(results[1].error.is_some());
    }
}
