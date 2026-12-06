use crate::bypass::{BypassRules, Cidr};
use crate::error::{Result, RustyError};
use serde::Deserialize;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

/// Returns `true` when running inside a Termux environment on Android.
#[must_use]
pub fn is_termux() -> bool {
    env::var_os("TERMUX_VERSION").is_some()
        || env::var("PREFIX")
            .ok()
            .is_some_and(|p| p.contains("com.termux"))
}

/// Encodes a string slice as a valid RFC 8259 JSON string literal (including surrounding quotes).
#[must_use]
pub fn quote_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Selected interception engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EngineKind {
    #[default]
    Auto,
    Netns,
    Ptrace,
    Preload,
}

impl EngineKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Netns => "netns",
            Self::Ptrace => "ptrace",
            Self::Preload => "preload",
        }
    }
}

/// DNS interception mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    #[default]
    FakeIp,
    Proxy,
}

impl DnsMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FakeIp => "fake-ip",
            Self::Proxy => "proxy",
        }
    }
}

/// Proxy chaining selection strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChainMode {
    Strict,
    #[default]
    Dynamic,
    Random,
    RoundRobin,
    Failover,
}

impl ChainMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Dynamic => "dynamic",
            Self::Random => "random",
            Self::RoundRobin => "round-robin",
            Self::Failover => "failover",
        }
    }
}

/// Supported proxy hop protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocol {
    Socks5,
    Socks4,
    Socks4a,
    Http,
    Https,
    Direct,
}

/// Credentials for proxy authentication (password is redacted in `Debug` output).
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyAuth {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyAuth")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// A single proxy hop in a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyHop {
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    pub auth: Option<ProxyAuth>,
    pub insecure_tls: bool,
}

impl ProxyHop {
    #[must_use]
    pub fn display_addr(&self) -> String {
        let proto = match self.protocol {
            ProxyProtocol::Socks5 => "socks5",
            ProxyProtocol::Socks4 => "socks4",
            ProxyProtocol::Socks4a => "socks4a",
            ProxyProtocol::Http => "http",
            ProxyProtocol::Https => "https",
            ProxyProtocol::Direct => "direct",
        };
        format!("{proto}://{}:{}", self.host, self.port)
    }

    /// Parses a modern proxy URI:
    /// `socks5://[user:pass@]host:port`, `socks5h://...`, `socks4://...`, `socks4a://...`,
    /// `http://...`, `https://[user:pass@]host:port[?insecure=1]`, `raw://` / `direct://`.
    pub fn parse_uri(raw: &str, global_insecure: bool) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("direct")
            || trimmed.eq_ignore_ascii_case("raw")
            || trimmed.eq_ignore_ascii_case("direct://")
            || trimmed.eq_ignore_ascii_case("raw://")
        {
            return Ok(Self {
                protocol: ProxyProtocol::Direct,
                host: String::new(),
                port: 0,
                auth: None,
                insecure_tls: false,
            });
        }

        let url = Url::parse(trimmed)
            .map_err(|e| RustyError::Config(format!("invalid proxy URI '{raw}': {e}")))?;

        let protocol = match url.scheme().to_ascii_lowercase().as_str() {
            "socks5" | "socks5h" => ProxyProtocol::Socks5,
            "socks4" => ProxyProtocol::Socks4,
            "socks4a" => ProxyProtocol::Socks4a,
            "http" => ProxyProtocol::Http,
            "https" => ProxyProtocol::Https,
            "direct" | "raw" => ProxyProtocol::Direct,
            other => {
                return Err(RustyError::Config(format!(
                    "unsupported proxy scheme '{other}' in '{raw}'"
                )));
            }
        };

        let host = url
            .host_str()
            .ok_or_else(|| RustyError::Config(format!("missing host in proxy URI '{raw}'")))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();

        let default_port = match protocol {
            ProxyProtocol::Socks5 | ProxyProtocol::Socks4 | ProxyProtocol::Socks4a => 1080,
            ProxyProtocol::Http => 8080,
            ProxyProtocol::Https => 443,
            ProxyProtocol::Direct => 0,
        };
        let port = url.port().unwrap_or(default_port);

        let auth = if !url.username().is_empty() || url.password().is_some() {
            Some(ProxyAuth {
                username: percent_decode(url.username()),
                password: percent_decode(url.password().unwrap_or_default()),
            })
        } else {
            None
        };

        let mut insecure_tls = global_insecure;
        for (k, v) in url.query_pairs() {
            if k.eq_ignore_ascii_case("insecure")
                && (v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes"))
            {
                insecure_tls = true;
            }
        }

        Ok(Self {
            protocol,
            host,
            port,
            auth,
            insecure_tls,
        })
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Complete resolved runtime configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub proxies: Vec<ProxyHop>,
    pub mode: ChainMode,
    pub chain_len: Option<usize>,
    pub engine: EngineKind,
    pub dns_mode: DnsMode,
    pub upstream_dns: String,
    pub fake_ip_prefix_v4: Ipv4Addr,
    pub bypass: BypassRules,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub quiet: bool,
    pub verbose: u8,
    pub stats: bool,
    pub insecure_tls: bool,
    pub ca_cert: Option<PathBuf>,
    pub dead_threshold: u32,
    pub dead_cooldown: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            proxies: Vec::new(),
            mode: ChainMode::Dynamic,
            chain_len: None,
            engine: EngineKind::Auto,
            dns_mode: DnsMode::FakeIp,
            upstream_dns: "1.1.1.1:53".to_string(),
            fake_ip_prefix_v4: Ipv4Addr::new(198, 18, 0, 0),
            bypass: BypassRules::default(),
            connect_timeout: Duration::from_secs(10),
            io_timeout: Duration::from_secs(30),
            quiet: false,
            verbose: 0,
            stats: false,
            insecure_tls: false,
            ca_cert: None,
            dead_threshold: 3,
            dead_cooldown: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Deserialize)]
struct TomlConfig {
    mode: Option<String>,
    chain_len: Option<usize>,
    engine: Option<String>,
    dns_mode: Option<String>,
    upstream_dns: Option<String>,
    connect_timeout_ms: Option<u64>,
    io_timeout_ms: Option<u64>,
    quiet: Option<bool>,
    insecure: Option<bool>,
    ca_cert: Option<PathBuf>,
    dead_threshold: Option<u32>,
    dead_cooldown_secs: Option<u64>,
    bypass: Option<Vec<String>>,
    bypass_domains: Option<Vec<String>>,
    proxies: Option<Vec<String>>,
}

/// Discovers a config file following the classic `proxychains-ng` search order:
/// 1. Explicit `-f` path
/// 2. `PROXYCHAINS_CONF_FILE` env var
/// 3. `./proxychains.conf` or `./rustychains.toml`
/// 4. `~/.proxychains/proxychains.conf` or `~/.config/rustychains/config.toml`
/// 5. `/etc/proxychains.conf` or `/etc/rustychains.toml`
#[must_use]
pub fn discover_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Ok(env_path) = env::var("PROXYCHAINS_CONF_FILE")
        && !env_path.is_empty()
    {
        return Some(PathBuf::from(env_path));
    }
    let mut candidates = vec![
        PathBuf::from("./rustychains.toml"),
        PathBuf::from("./proxychains.conf"),
    ];
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        candidates.push(PathBuf::from(xdg).join("rustychains/config.toml"));
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        let h = PathBuf::from(home);
        candidates.push(h.join(".config/rustychains/config.toml"));
        candidates.push(h.join(".proxychains/proxychains.conf"));
    }
    if let Ok(prefix) = env::var("PREFIX")
        && !prefix.is_empty()
    {
        let p = PathBuf::from(prefix);
        candidates.push(p.join("etc/rustychains.toml"));
        candidates.push(p.join("etc/proxychains.conf"));
    }
    candidates.push(PathBuf::from("/etc/rustychains.toml"));
    candidates.push(PathBuf::from("/etc/proxychains.conf"));

    candidates.into_iter().find(|p| p.is_file())
}

/// Loads either a TOML config file or a legacy `proxychains.conf` file into `cfg`.
pub fn load_config_file(path: &Path, cfg: &mut Config) -> Result<()> {
    let raw = fs::read_to_string(path).map_err(|e| {
        RustyError::Config(format!("failed to read config '{}': {e}", path.display()))
    })?;

    let is_toml = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));

    if is_toml {
        parse_toml_config(&raw, cfg)
    } else {
        parse_legacy_proxychains_conf(&raw, cfg)
    }
}

fn parse_toml_config(raw: &str, cfg: &mut Config) -> Result<()> {
    let parsed: TomlConfig =
        toml::from_str(raw).map_err(|e| RustyError::Config(format!("invalid TOML config: {e}")))?;

    if let Some(mode) = parsed.mode {
        cfg.mode = match mode.to_ascii_lowercase().as_str() {
            "strict" | "strict_chain" => ChainMode::Strict,
            "dynamic" | "dynamic_chain" => ChainMode::Dynamic,
            "random" | "random_chain" => ChainMode::Random,
            "round-robin" | "round_robin" | "round_robin_chain" => ChainMode::RoundRobin,
            "failover" => ChainMode::Failover,
            other => {
                return Err(RustyError::Config(format!(
                    "unknown chain mode in TOML: '{other}'"
                )));
            }
        };
    }
    if let Some(len) = parsed.chain_len {
        cfg.chain_len = Some(len);
    }
    if let Some(engine) = parsed.engine {
        cfg.engine = match engine.to_ascii_lowercase().as_str() {
            "auto" => EngineKind::Auto,
            "netns" => EngineKind::Netns,
            "ptrace" => EngineKind::Ptrace,
            "preload" => EngineKind::Preload,
            other => {
                return Err(RustyError::Config(format!(
                    "unknown engine in TOML: '{other}'"
                )));
            }
        };
    }
    if let Some(dns) = parsed.dns_mode {
        cfg.dns_mode = match dns.to_ascii_lowercase().as_str() {
            "fake-ip" | "fake_ip" => DnsMode::FakeIp,
            "proxy" => DnsMode::Proxy,
            other => {
                return Err(RustyError::Config(format!(
                    "unknown dns_mode in TOML: '{other}'"
                )));
            }
        };
    }
    if let Some(up) = parsed.upstream_dns {
        cfg.upstream_dns = up;
    }
    if let Some(ms) = parsed.connect_timeout_ms {
        cfg.connect_timeout = Duration::from_millis(ms);
    }
    if let Some(ms) = parsed.io_timeout_ms {
        cfg.io_timeout = Duration::from_millis(ms);
    }
    if let Some(q) = parsed.quiet {
        cfg.quiet = q;
    }
    if let Some(ins) = parsed.insecure {
        cfg.insecure_tls = ins;
    }
    if let Some(ca) = parsed.ca_cert {
        cfg.ca_cert = Some(ca);
    }
    if let Some(dt) = parsed.dead_threshold {
        cfg.dead_threshold = dt;
    }
    if let Some(dc) = parsed.dead_cooldown_secs {
        cfg.dead_cooldown = Duration::from_secs(dc);
    }
    if let Some(cidrs) = parsed.bypass {
        for c in cidrs {
            cfg.bypass.add_cidr(Cidr::parse(&c)?);
        }
    }
    if let Some(domains) = parsed.bypass_domains {
        for d in domains {
            cfg.bypass.add_domain_glob(d);
        }
    }
    if let Some(proxies) = parsed.proxies {
        for p in proxies {
            cfg.proxies.push(ProxyHop::parse_uri(&p, cfg.insecure_tls)?);
        }
    }
    Ok(())
}

/// Splits a legacy `proxychains.conf` directive line into `(key, optional_value)`,
/// supporting whitespace (`key val`) as well as optional `=` (`key = val`, `key=val`).
fn split_legacy_directive(line: &str) -> (&str, Option<&str>) {
    match line.find(|c: char| c.is_whitespace() || c == '=') {
        None => (line, None),
        Some(idx) => {
            let key = &line[..idx];
            let rest = line[idx..].trim_start();
            let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
            let val = rest.split_whitespace().next();
            (key, val)
        }
    }
}

/// Parses a legacy `proxychains-ng` configuration file (`proxychains.conf`).
pub fn parse_legacy_proxychains_conf(raw: &str, cfg: &mut Config) -> Result<()> {
    let mut in_proxy_list = false;

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let line_no = line_idx + 1;
        // Strip inline `#` comments outside of tokens
        let line = match raw_line.split_once('#') {
            Some((before, _)) => before.trim(),
            None => raw_line.trim(),
        };
        if line.is_empty() {
            continue;
        }

        if line.eq_ignore_ascii_case("[ProxyList]") {
            in_proxy_list = true;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_proxy_list = false;
            continue;
        }

        if !in_proxy_list {
            let (raw_key, val) = split_legacy_directive(line);
            let key = raw_key.to_ascii_lowercase();
            match key.as_str() {
                "strict_chain" => cfg.mode = ChainMode::Strict,
                "dynamic_chain" => cfg.mode = ChainMode::Dynamic,
                "random_chain" => cfg.mode = ChainMode::Random,
                "round_robin_chain" => cfg.mode = ChainMode::RoundRobin,
                "quiet_mode" => cfg.quiet = true,
                "proxy_dns" | "proxy_dns_old" => cfg.dns_mode = DnsMode::FakeIp,
                "chain_len" => {
                    if let Some(v) = val {
                        let parsed = v.parse::<usize>().map_err(|_| {
                            RustyError::Config(format!("line {line_no}: invalid chain_len '{v}'"))
                        })?;
                        cfg.chain_len = Some(parsed);
                    }
                }
                "remote_dns_subnet" => {
                    if let Some(v) = val {
                        let octet = v.parse::<u8>().map_err(|_| {
                            RustyError::Config(format!(
                                "line {line_no}: invalid remote_dns_subnet '{v}'"
                            ))
                        })?;
                        // Map legacy single-octet subnet (e.g. 224 or 198) safely; if multicast
                        // 224..=239 is requested, keep RFC 2544 198.18.0.0/15 for kernel routability.
                        if !(224..=239).contains(&octet) && octet != 0 && octet != 127 {
                            cfg.fake_ip_prefix_v4 = Ipv4Addr::new(octet, 18, 0, 0);
                        }
                    }
                }
                "tcp_read_time_out" => {
                    if let Some(v) = val {
                        let ms = v.parse::<u64>().map_err(|_| {
                            RustyError::Config(format!(
                                "line {line_no}: invalid tcp_read_time_out '{v}'"
                            ))
                        })?;
                        cfg.io_timeout = Duration::from_millis(ms);
                    }
                }
                "tcp_connect_time_out" => {
                    if let Some(v) = val {
                        let ms = v.parse::<u64>().map_err(|_| {
                            RustyError::Config(format!(
                                "line {line_no}: invalid tcp_connect_time_out '{v}'"
                            ))
                        })?;
                        cfg.connect_timeout = Duration::from_millis(ms);
                    }
                }
                "localnet" => {
                    if let Some(spec) = val {
                        cfg.bypass.add_cidr(Cidr::parse(spec)?);
                    }
                }
                _ => {}
            }
        } else {
            // [ProxyList] entry: `<type> <host> <port> [user] [pass]`
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }
            let proto_str = parts[0].to_ascii_lowercase();
            let protocol = match proto_str.as_str() {
                "socks5" | "socks5h" => ProxyProtocol::Socks5,
                "socks4" => ProxyProtocol::Socks4,
                "socks4a" => ProxyProtocol::Socks4a,
                "http" => ProxyProtocol::Http,
                "https" => ProxyProtocol::Https,
                "raw" | "direct" => {
                    cfg.proxies.push(ProxyHop {
                        protocol: ProxyProtocol::Direct,
                        host: String::new(),
                        port: 0,
                        auth: None,
                        insecure_tls: false,
                    });
                    continue;
                }
                other => {
                    return Err(RustyError::Config(format!(
                        "line {line_no}: unknown proxy type '{other}'"
                    )));
                }
            };

            if parts.len() < 3 {
                return Err(RustyError::Config(format!(
                    "line {line_no}: expected '<type> <host> <port> [user pass]'"
                )));
            }
            let host = parts[1].to_string();
            let port = parts[2].parse::<u16>().map_err(|_| {
                RustyError::Config(format!("line {line_no}: invalid port '{}'", parts[2]))
            })?;
            let auth = if parts.len() >= 5 {
                Some(ProxyAuth {
                    username: parts[3].to_string(),
                    password: parts[4].to_string(),
                })
            } else if parts.len() == 4 {
                Some(ProxyAuth {
                    username: parts[3].to_string(),
                    password: String::new(),
                })
            } else {
                None
            };

            cfg.proxies.push(ProxyHop {
                protocol,
                host,
                port,
                auth,
                insecure_tls: cfg.insecure_tls,
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_legacy_conf_full() {
        let conf = r#"
            # Sample legacy proxychains.conf
            dynamic_chain
            quiet_mode
            proxy_dns
            remote_dns_subnet 224
            tcp_read_time_out 15000
            tcp_connect_time_out 8000
            localnet 127.0.0.0/255.0.0.0
            localnet 192.168.0.0/16

            [ProxyList]
            socks5 127.0.0.1 1080 alice s3cr3t
            http 10.0.0.2 8080
            https 10.0.0.3 8443 bob pass
            socks4 10.0.0.4 1081
        "#;
        let mut cfg = Config::default();
        parse_legacy_proxychains_conf(conf, &mut cfg).expect("valid legacy conf");
        assert_eq!(cfg.mode, ChainMode::Dynamic);
        assert!(cfg.quiet);
        assert_eq!(cfg.dns_mode, DnsMode::FakeIp);
        assert_eq!(cfg.connect_timeout, Duration::from_millis(8000));
        assert_eq!(cfg.io_timeout, Duration::from_millis(15000));
        assert!(cfg.bypass.matches_ip("192.168.5.5".parse().expect("ip")));
        assert_eq!(cfg.proxies.len(), 4);
        assert_eq!(cfg.proxies[0].protocol, ProxyProtocol::Socks5);
        assert_eq!(
            cfg.proxies[0].auth.as_ref().map(|a| a.username.as_str()),
            Some("alice")
        );
        assert_eq!(cfg.proxies[2].protocol, ProxyProtocol::Https);
    }

    #[test]
    fn parse_legacy_conf_equals_syntax() {
        let conf = r#"
            random_chain
            chain_len = 2
            tcp_read_time_out = 12000
            tcp_connect_time_out = 4500
            remote_dns_subnet = 198
            localnet = 10.0.0.0/8

            [ProxyList]
            socks5 127.0.0.1 1080
            socks5 127.0.0.1 1081
        "#;
        let mut cfg = Config::default();
        parse_legacy_proxychains_conf(conf, &mut cfg).expect("valid legacy conf with =");
        assert_eq!(cfg.mode, ChainMode::Random);
        assert_eq!(cfg.chain_len, Some(2));
        assert_eq!(cfg.io_timeout, Duration::from_millis(12000));
        assert_eq!(cfg.connect_timeout, Duration::from_millis(4500));
        assert!(cfg.bypass.matches_ip("10.1.2.3".parse().expect("ip")));
        assert_eq!(cfg.proxies.len(), 2);

        let mut cfg_compact = Config::default();
        parse_legacy_proxychains_conf("chain_len=3\ntcp_read_time_out=9000\n", &mut cfg_compact)
            .expect("compact = syntax should parse");
        assert_eq!(cfg_compact.chain_len, Some(3));
        assert_eq!(cfg_compact.io_timeout, Duration::from_millis(9000));
    }

    #[test]
    fn parse_toml_ca_cert_and_quiet() {
        let raw = r#"
            mode = "failover"
            quiet = true
            ca_cert = "/etc/ssl/custom-ca.pem"
            proxies = ["https://proxy.example:8443"]
        "#;
        let mut cfg = Config::default();
        parse_toml_config(raw, &mut cfg).expect("valid toml config");
        assert_eq!(cfg.mode, ChainMode::Failover);
        assert!(cfg.quiet);
        assert_eq!(cfg.ca_cert, Some(PathBuf::from("/etc/ssl/custom-ca.pem")));
        assert_eq!(cfg.proxies.len(), 1);
    }

    #[test]
    fn quote_json_escapes_special_chars() {
        assert_eq!(
            quote_json("hello \"world\"\nline\\2\t\x01"),
            "\"hello \\\"world\\\"\\nline\\\\2\\t\\u0001\""
        );
    }

    #[test]
    fn parse_modern_uris() {
        let h1 = ProxyHop::parse_uri("socks5://user:p%40ss@127.0.0.1:1080", false)
            .expect("valid socks5 uri");
        assert_eq!(h1.protocol, ProxyProtocol::Socks5);
        assert_eq!(h1.host, "127.0.0.1");
        assert_eq!(h1.port, 1080);
        assert_eq!(
            h1.auth,
            Some(ProxyAuth {
                username: "user".to_string(),
                password: "p@ss".to_string(),
            })
        );

        let h2 = ProxyHop::parse_uri("https://proxy.example:8443?insecure=1", false)
            .expect("valid https uri");
        assert_eq!(h2.protocol, ProxyProtocol::Https);
        assert!(h2.insecure_tls);
    }
}
