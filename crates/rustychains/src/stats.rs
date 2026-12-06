use crate::config::quote_json;
use crate::ui::Palette;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Lock-free runtime statistics shared across all engine tasks.
#[derive(Debug)]
pub struct Stats {
    started_at: Instant,
    tcp_connections: AtomicU64,
    tcp_active: AtomicU64,
    udp_sessions: AtomicU64,
    dns_queries: AtomicU64,
    dns_fake_ip_hits: AtomicU64,
    bypassed_connections: AtomicU64,
    proxy_errors: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
}

impl Stats {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            started_at: Instant::now(),
            tcp_connections: AtomicU64::new(0),
            tcp_active: AtomicU64::new(0),
            udp_sessions: AtomicU64::new(0),
            dns_queries: AtomicU64::new(0),
            dns_fake_ip_hits: AtomicU64::new(0),
            bypassed_connections: AtomicU64::new(0),
            proxy_errors: AtomicU64::new(0),
            bytes_tx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
        })
    }

    pub fn inc_tcp(&self) {
        self.tcp_connections.fetch_add(1, Ordering::Relaxed);
        self.tcp_active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_tcp_active(&self) {
        self.tcp_active.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn inc_udp_session(&self) {
        self.udp_sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dns(&self) {
        self.dns_queries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dns_fake_ip(&self) {
        self.dns_fake_ip_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_bypass(&self) {
        self.bypassed_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_proxy_error(&self) {
        self.proxy_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_tx(&self, n: u64) {
        self.bytes_tx.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_rx(&self, n: u64) {
        self.bytes_rx.fetch_add(n, Ordering::Relaxed);
    }

    pub fn print_summary(&self, engine_name: &str) {
        let elapsed = self.started_at.elapsed().as_secs_f64();
        let tcp = self.tcp_connections.load(Ordering::Relaxed);
        let udp = self.udp_sessions.load(Ordering::Relaxed);
        let dns = self.dns_queries.load(Ordering::Relaxed);
        let fake_ip = self.dns_fake_ip_hits.load(Ordering::Relaxed);
        let bypass = self.bypassed_connections.load(Ordering::Relaxed);
        let errors = self.proxy_errors.load(Ordering::Relaxed);
        let tx = format_bytes(self.bytes_tx.load(Ordering::Relaxed));
        let rx = format_bytes(self.bytes_rx.load(Ordering::Relaxed));

        let p = Palette::stderr();
        if p.is_colored() {
            let err_str = if errors > 0 {
                p.red(&format!("errors={errors}"))
            } else {
                p.dim("errors=0")
            };
            eprintln!(
                "{} {} (engine={}, elapsed={elapsed:.2}s): tcp={} udp={} dns={} (fake_ip={}) bypass={} {err_str} tx={} rx={}",
                p.blue("::"),
                p.bold("rustychains stats"),
                p.cyan(engine_name),
                p.green(&tcp.to_string()),
                p.green(&udp.to_string()),
                p.cyan(&dns.to_string()),
                p.cyan(&fake_ip.to_string()),
                p.dim(&bypass.to_string()),
                p.bold(&tx),
                p.bold(&rx),
            );
        } else {
            eprintln!(
                "[rustychains] stats (engine={engine_name}, elapsed={elapsed:.2}s): \
                 tcp={tcp} udp={udp} dns={dns} (fake_ip={fake_ip}) bypass={bypass} \
                 errors={errors} tx={tx} rx={rx}",
            );
        }
    }

    #[must_use]
    pub fn format_summary_json(&self, engine_name: &str) -> String {
        let elapsed = self.started_at.elapsed().as_secs_f64();
        let tcp = self.tcp_connections.load(Ordering::Relaxed);
        let tcp_active = self.tcp_active.load(Ordering::Relaxed);
        let udp = self.udp_sessions.load(Ordering::Relaxed);
        let dns = self.dns_queries.load(Ordering::Relaxed);
        let fake_ip = self.dns_fake_ip_hits.load(Ordering::Relaxed);
        let bypass = self.bypassed_connections.load(Ordering::Relaxed);
        let errors = self.proxy_errors.load(Ordering::Relaxed);
        let tx = self.bytes_tx.load(Ordering::Relaxed);
        let rx = self.bytes_rx.load(Ordering::Relaxed);

        format!(
            "{{\
\"engine\":{},\
\"elapsed_secs\":{elapsed:.3},\
\"tcp_connections\":{tcp},\
\"tcp_active\":{tcp_active},\
\"udp_sessions\":{udp},\
\"dns_queries\":{dns},\
\"dns_fake_ip_hits\":{fake_ip},\
\"bypassed_connections\":{bypass},\
\"proxy_errors\":{errors},\
\"bytes_tx\":{tx},\
\"bytes_rx\":{rx}\
}}",
            quote_json(engine_name),
        )
    }

    pub fn print_summary_json(&self, engine_name: &str) {
        eprintln!("{}", self.format_summary_json(engine_name));
    }
}

#[must_use]
pub fn format_bytes(b: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let f = b as f64;
    if f >= GIB {
        format!("{:.2} GiB", f / GIB)
    } else if f >= MIB {
        format!("{:.2} MiB", f / MIB)
    } else if f >= KIB {
        format!("{:.2} KiB", f / KIB)
    } else {
        format!("{b} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_summary_json_fields() {
        let stats = Stats::new();
        stats.inc_tcp();
        stats.inc_udp_session();
        stats.inc_dns();
        stats.inc_dns_fake_ip();
        stats.inc_bypass();
        stats.add_tx(1024);
        stats.add_rx(2048);

        let json = stats.format_summary_json("ptrace");
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains("\"engine\":\"ptrace\""));
        assert!(json.contains("\"tcp_connections\":1"));
        assert!(json.contains("\"udp_sessions\":1"));
        assert!(json.contains("\"dns_queries\":1"));
        assert!(json.contains("\"dns_fake_ip_hits\":1"));
        assert!(json.contains("\"bypassed_connections\":1"));
        assert!(json.contains("\"bytes_tx\":1024"));
        assert!(json.contains("\"bytes_rx\":2048"));
    }
}
