use crate::bypass::{BypassRules, Cidr};
use crate::error::{Result, RustyError};
use serde::Deserialize;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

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
        if self.protocol == ProxyProtocol::Direct {
            return "direct://".to_string();
        }
        let proto = match self.protocol {
            ProxyProtocol::Socks5 => "socks5",
            ProxyProtocol::Socks4 => "socks4",
            ProxyProtocol::Socks4a => "socks4a",
            ProxyProtocol::Http => "http",
            ProxyProtocol::Https => "https",
            ProxyProtocol::Direct => "direct",
        };
        if self.host.contains(':') {
            format!("{proto}://[{}]:{}", self.host, self.port)
        } else {
            format!("{proto}://{}:{}", self.host, self.port)
        }
    }

    /// Parses a modern RFC 3986 proxy URI:
    /// `socks5://[user:pass@]host[:port][/]`, `socks5h://...`, `socks4://...`, `socks4a://...`,
    /// `http://...`, `https://[user:pass@]host[:port][/][?insecure=1]`, `raw://` / `direct://`.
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

        let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
            let safe_raw = redact_uri_for_error(raw);
            RustyError::Config(format!(
                "invalid proxy URI '{safe_raw}': missing '://' scheme separator"
            ))
        })?;

        let protocol = match scheme.to_ascii_lowercase().as_str() {
            "socks5" | "socks5h" => ProxyProtocol::Socks5,
            "socks4" => ProxyProtocol::Socks4,
            "socks4a" => ProxyProtocol::Socks4a,
            "http" => ProxyProtocol::Http,
            "https" => ProxyProtocol::Https,
            "direct" | "raw" => ProxyProtocol::Direct,
            other => {
                let safe_raw = redact_uri_for_error(raw);
                return Err(RustyError::Config(format!(
                    "unsupported proxy scheme '{other}' in '{safe_raw}'"
                )));
            }
        };

        let before_frag = match rest.split_once('#') {
            Some((a, _)) => a,
            None => rest,
        };
        let (before_query, query) = match before_frag.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (before_frag, None),
        };
        let (authority, path) = match before_query.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (before_query, None),
        };

        if let Some(p) = path
            && !p.is_empty()
        {
            let safe_raw = redact_uri_for_error(raw);
            return Err(RustyError::Config(format!(
                "unexpected path '/{p}' in proxy URI '{safe_raw}'"
            )));
        }

        if protocol == ProxyProtocol::Direct {
            if !authority.is_empty() || query.is_some_and(|q| !q.is_empty()) {
                let safe_raw = redact_uri_for_error(raw);
                return Err(RustyError::Config(format!(
                    "direct/raw proxy URI must not specify authority or query in '{safe_raw}'"
                )));
            }
            return Ok(Self {
                protocol: ProxyProtocol::Direct,
                host: String::new(),
                port: 0,
                auth: None,
                insecure_tls: false,
            });
        }

        let (auth, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => (parse_userinfo(userinfo, raw)?, hp),
            None => (None, authority),
        };

        let default_port = match protocol {
            ProxyProtocol::Socks5 | ProxyProtocol::Socks4 | ProxyProtocol::Socks4a => 1080,
            ProxyProtocol::Http => 8080,
            ProxyProtocol::Https => 443,
            ProxyProtocol::Direct => 0,
        };

        let (host, port) = parse_host_port(hostport, default_port, raw)?;

        let mut insecure_tls = global_insecure;
        if let Some(q) = query {
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                if k.eq_ignore_ascii_case("insecure")
                    && (v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes"))
                {
                    insecure_tls = true;
                }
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

fn redact_uri_for_error(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_string();
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, suffix) = rest.split_at(auth_end);
    let Some((_, hostport)) = authority.rsplit_once('@') else {
        return raw.to_string();
    };
    format!("{scheme}://[REDACTED]@{hostport}{suffix}")
}

fn parse_userinfo(userinfo: &str, raw: &str) -> Result<Option<ProxyAuth>> {
    if userinfo.is_empty() {
        return Ok(None);
    }
    let (raw_user, raw_pass) = match userinfo.split_once(':') {
        Some((u, p)) => (u, p),
        None => (userinfo, ""),
    };
    let username = percent_decode_strict(raw_user, raw)?;
    let password = percent_decode_strict(raw_pass, raw)?;
    Ok(Some(ProxyAuth { username, password }))
}

fn parse_host_port(hostport: &str, default_port: u16, raw: &str) -> Result<(String, u16)> {
    let safe_raw = redact_uri_for_error(raw);
    if hostport.is_empty() {
        return Err(RustyError::Config(format!(
            "missing host in proxy URI '{safe_raw}'"
        )));
    }

    if let Some(after_open) = hostport.strip_prefix('[') {
        let (ipv6_str, remainder) = after_open.split_once(']').ok_or_else(|| {
            RustyError::Config(format!("unclosed IPv6 bracket in proxy URI '{safe_raw}'"))
        })?;
        if ipv6_str.is_empty()
            || ipv6_str
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            || ipv6_str.parse::<Ipv6Addr>().is_err()
        {
            return Err(RustyError::Config(format!(
                "invalid IPv6 host '[{ipv6_str}]' in proxy URI '{safe_raw}'"
            )));
        }
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            parse_port(port_str, raw)?
        } else {
            return Err(RustyError::Config(format!(
                "invalid characters after IPv6 host in proxy URI '{safe_raw}'"
            )));
        };
        return Ok((ipv6_str.to_string(), port));
    }

    if hostport.contains('[') || hostport.contains(']') {
        return Err(RustyError::Config(format!(
            "unexpected bracket in host in proxy URI '{safe_raw}'"
        )));
    }

    let (host, port) = match hostport.split_once(':') {
        Some((h, port_str)) => {
            if port_str.contains(':') {
                return Err(RustyError::Config(format!(
                    "IPv6 address must be enclosed in brackets in proxy URI '{safe_raw}'"
                )));
            }
            (h, parse_port(port_str, raw)?)
        }
        None => (hostport, default_port),
    };

    if host.is_empty() {
        return Err(RustyError::Config(format!(
            "missing host in proxy URI '{safe_raw}'"
        )));
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(RustyError::Config(format!(
            "invalid host '{host}' in proxy URI '{safe_raw}'"
        )));
    }

    Ok((host.to_string(), port))
}

fn parse_port(port_str: &str, raw: &str) -> Result<u16> {
    let safe_raw = redact_uri_for_error(raw);
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RustyError::Config(format!(
            "invalid port '{port_str}' in proxy URI '{safe_raw}'"
        )));
    }
    let port = port_str.parse::<u16>().map_err(|_| {
        RustyError::Config(format!(
            "port out of range '{port_str}' in proxy URI '{safe_raw}'"
        ))
    })?;
    if port == 0 {
        return Err(RustyError::Config(format!(
            "port 0 is not allowed in proxy URI '{safe_raw}'"
        )));
    }
    Ok(port)
}

fn percent_decode_strict(input: &str, raw: &str) -> Result<String> {
    let safe_raw = redact_uri_for_error(raw);
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(RustyError::Config(format!(
                    "malformed percent-encoding in proxy URI '{safe_raw}'"
                )));
            }
            let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                return Err(RustyError::Config(format!(
                    "malformed percent-encoding in proxy URI '{safe_raw}'"
                )));
            };
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    let decoded = String::from_utf8(out).map_err(|_| {
        RustyError::Config(format!(
            "non-UTF-8 percent-encoded credentials in proxy URI '{safe_raw}'"
        ))
    })?;
    if decoded.chars().any(char::is_control) {
        return Err(RustyError::Config(format!(
            "control character not allowed in proxy credentials in '{safe_raw}'"
        )));
    }
    Ok(decoded)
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
    pub no_local_bypass: bool,
    pub block_udp: bool,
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
            no_local_bypass: false,
            block_udp: false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlConfig {
    mode: Option<String>,
    chain_len: Option<usize>,
    engine: Option<String>,
    dns_mode: Option<String>,
    upstream_dns: Option<String>,
    connect_timeout_ms: Option<u64>,
    io_timeout_ms: Option<u64>,
    quiet: Option<bool>,
    #[serde(alias = "insecure_tls")]
    insecure: Option<bool>,
    ca_cert: Option<PathBuf>,
    dead_threshold: Option<u32>,
    dead_cooldown_secs: Option<u64>,
    no_local_bypass: Option<bool>,
    fake_ip_subnet: Option<u8>,
    block_udp: Option<bool>,
    bypass: Option<Vec<String>>,
    bypass_domains: Option<Vec<String>>,
    proxies: Option<Vec<String>>,
}

#[cfg(unix)]
fn is_trusted_cwd_config(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    // SAFETY: `geteuid()` is a thread-safe POSIX syscall with no pointer arguments or preconditions.
    let euid = unsafe { libc::geteuid() };
    let trusted = meta.uid() == euid && (meta.mode() & 0o022) == 0;
    if !trusted {
        eprintln!(
            "rustychains: ignoring untrusted config '{}' (must be owned by uid {euid} and not group/world-writable)",
            path.display()
        );
    }
    trusted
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
    for cwd_candidate in [
        Path::new("./rustychains.toml"),
        Path::new("./proxychains.conf"),
    ] {
        #[cfg(unix)]
        if is_trusted_cwd_config(cwd_candidate) {
            return Some(cwd_candidate.to_path_buf());
        }
        #[cfg(not(unix))]
        if cwd_candidate.is_file() {
            return Some(cwd_candidate.to_path_buf());
        }
    }
    let mut candidates = Vec::new();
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
    if let Some(nlb) = parsed.no_local_bypass {
        cfg.no_local_bypass = nlb;
    }
    if let Some(octet) = parsed.fake_ip_subnet
        && !(224..=239).contains(&octet)
        && octet != 0
        && octet != 127
    {
        cfg.fake_ip_prefix_v4 = Ipv4Addr::new(octet, 18, 0, 0);
    }
    if let Some(bu) = parsed.block_udp {
        cfg.block_udp = bu;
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
        // Strip `#` comments only at line start or after whitespace so `#` in passwords is preserved.
        let trimmed_start = raw_line.trim_start();
        if trimmed_start.starts_with('#') {
            continue;
        }
        let without_comment = trimmed_start
            .as_bytes()
            .windows(2)
            .position(|w| w[1] == b'#' && (w[0] == b' ' || w[0] == b'\t'))
            .map_or(trimmed_start, |idx| &trimmed_start[..idx]);
        let line = without_comment.trim();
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
            let raw_host = parts[1];
            let host = raw_host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(raw_host);
            if host.is_empty() || host.chars().any(|c| c.is_ascii_control()) {
                return Err(RustyError::Config(format!(
                    "line {line_no}: invalid host '{raw_host}'"
                )));
            }
            let port = parts[2].parse::<u16>().map_err(|_| {
                RustyError::Config(format!("line {line_no}: invalid port '{}'", parts[2]))
            })?;
            if port == 0 {
                return Err(RustyError::Config(format!(
                    "line {line_no}: port 0 is not allowed"
                )));
            }
            let auth = if parts.len() >= 4 {
                let username = parts[3];
                let password = parts.get(4).copied().unwrap_or("");
                if username.chars().any(|c| c.is_ascii_control())
                    || password.chars().any(|c| c.is_ascii_control())
                {
                    return Err(RustyError::Config(format!(
                        "line {line_no}: control character not allowed in proxy credentials"
                    )));
                }
                Some(ProxyAuth {
                    username: username.to_string(),
                    password: password.to_string(),
                })
            } else {
                None
            };

            cfg.proxies.push(ProxyHop {
                protocol,
                host: host.to_string(),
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

    #[test]
    fn parse_uri_ipv4_and_scheme_defaults() {
        let s5 = ProxyHop::parse_uri("SOCKS5://127.0.0.1", false).expect("socks5 default");
        assert_eq!(s5.protocol, ProxyProtocol::Socks5);
        assert_eq!(s5.host, "127.0.0.1");
        assert_eq!(s5.port, 1080);

        let s5h = ProxyHop::parse_uri("socks5h://10.0.0.1", false).expect("socks5h default");
        assert_eq!(s5h.protocol, ProxyProtocol::Socks5);
        assert_eq!(s5h.port, 1080);

        let s4 = ProxyHop::parse_uri("socks4://10.0.0.2", false).expect("socks4 default");
        assert_eq!(s4.protocol, ProxyProtocol::Socks4);
        assert_eq!(s4.port, 1080);

        let s4a = ProxyHop::parse_uri("socks4a://10.0.0.3", false).expect("socks4a default");
        assert_eq!(s4a.protocol, ProxyProtocol::Socks4a);
        assert_eq!(s4a.port, 1080);

        let http = ProxyHop::parse_uri("HTTP://127.0.0.1", false).expect("http default");
        assert_eq!(http.protocol, ProxyProtocol::Http);
        assert_eq!(http.port, 8080);

        let https = ProxyHop::parse_uri("HTTPS://proxy.example.com", false).expect("https default");
        assert_eq!(https.protocol, ProxyProtocol::Https);
        assert_eq!(https.host, "proxy.example.com");
        assert_eq!(https.port, 443);
    }

    #[test]
    fn parse_uri_ipv6_explicit_and_default_port() {
        let h1 = ProxyHop::parse_uri("socks5://[::1]:1080", false).expect("ipv6 explicit port");
        assert_eq!(h1.protocol, ProxyProtocol::Socks5);
        assert_eq!(h1.host, "::1");
        assert_eq!(h1.port, 1080);
        assert_eq!(h1.display_addr(), "socks5://[::1]:1080");

        let h2 = ProxyHop::parse_uri("https://[2001:db8::1]", false).expect("ipv6 default port");
        assert_eq!(h2.protocol, ProxyProtocol::Https);
        assert_eq!(h2.host, "2001:db8::1");
        assert_eq!(h2.port, 443);
        assert_eq!(h2.display_addr(), "https://[2001:db8::1]:443");
    }

    #[test]
    fn parse_uri_auth_variants_and_percent_decoding() {
        let h1 = ProxyHop::parse_uri("socks5://alice:p%40ss%3Aword@127.0.0.1:1080", false)
            .expect("percent-encoded password");
        assert_eq!(
            h1.auth,
            Some(ProxyAuth {
                username: "alice".to_string(),
                password: "p@ss:word".to_string(),
            })
        );

        let h2 =
            ProxyHop::parse_uri("http://alice@127.0.0.1:8080", false).expect("username-only auth");
        assert_eq!(
            h2.auth,
            Some(ProxyAuth {
                username: "alice".to_string(),
                password: String::new(),
            })
        );

        let h3 = ProxyHop::parse_uri("http://alice:@127.0.0.1:8080", false)
            .expect("username with empty password");
        assert_eq!(
            h3.auth,
            Some(ProxyAuth {
                username: "alice".to_string(),
                password: String::new(),
            })
        );

        // Last `@` splits userinfo from host:port so unencoded `@` in password works.
        let h4 = ProxyHop::parse_uri("socks5://user:p@ss@127.0.0.1:1080", false)
            .expect("last @ in authority");
        assert_eq!(
            h4.auth,
            Some(ProxyAuth {
                username: "user".to_string(),
                password: "p@ss".to_string(),
            })
        );
        assert_eq!(h4.host, "127.0.0.1");
        assert_eq!(h4.port, 1080);
    }

    #[test]
    fn parse_uri_direct_raw_and_trailing_slash() {
        for uri in [
            "direct://",
            "raw://",
            "DIRECT://",
            "raw:///",
            "direct",
            "raw",
        ] {
            let h = ProxyHop::parse_uri(uri, false).expect("valid direct/raw uri");
            assert_eq!(h.protocol, ProxyProtocol::Direct);
            assert_eq!(h.host, "");
            assert_eq!(h.port, 0);
            assert_eq!(h.auth, None);
        }

        let h_slash =
            ProxyHop::parse_uri("socks5://127.0.0.1:1080/", false).expect("trailing slash allowed");
        assert_eq!(h_slash.host, "127.0.0.1");
        assert_eq!(h_slash.port, 1080);

        let h_query = ProxyHop::parse_uri("https://proxy.example:8443/?insecure=true", false)
            .expect("trailing slash with query");
        assert_eq!(h_query.host, "proxy.example");
        assert_eq!(h_query.port, 8443);
        assert!(h_query.insecure_tls);
    }

    #[test]
    fn parse_uri_rejects_invalid_inputs() {
        // Invalid port 0, overflow, non-numeric
        assert!(ProxyHop::parse_uri("socks5://127.0.0.1:0", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://[::1]:0", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://127.0.0.1:65536", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://127.0.0.1:abc", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://127.0.0.1:+80", false).is_err());

        // Malformed percent-encoding
        assert!(ProxyHop::parse_uri("socks5://user:p%ZZss@127.0.0.1:1080", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://user:p%2@127.0.0.1:1080", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://user%@127.0.0.1:1080", false).is_err());

        // Control characters (raw and percent-encoded) in credentials and host
        assert!(ProxyHop::parse_uri("socks5://user:a%0db@127.0.0.1:1080", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://user:a%0ab@127.0.0.1:1080", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://user:a%00b@127.0.0.1:1080", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://user:a\r\nb@127.0.0.1:1080", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://bad host:1080", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://bad\x00host:1080", false).is_err());

        // Empty host, malformed IPv6, unexpected path, unknown scheme
        assert!(ProxyHop::parse_uri("socks5://", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://:1080", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://[::1:1080", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://::1:1080", false).is_err());
        assert!(ProxyHop::parse_uri("socks5://127.0.0.1:1080/extra", false).is_err());
        assert!(ProxyHop::parse_uri("ftp://127.0.0.1:21", false).is_err());
    }

    #[test]
    fn parse_uri_redacts_credentials_in_errors() {
        for bad in [
            "socks5://alice:supersecret@127.0.0.1:0",
            "socks5://alice:supersecret@127.0.0.1:abc",
            "socks5://alice:supersecret@bad host:1080",
            "socks5://alice:p%ZZsecret@127.0.0.1:1080",
            "socks5://alice:supersecret@127.0.0.1:1080/extra",
            "ftp://alice:supersecret@127.0.0.1:21",
        ] {
            let err = ProxyHop::parse_uri(bad, false).unwrap_err().to_string();
            assert!(
                !err.contains("supersecret") && !err.contains("alice"),
                "error leaked credentials for {bad}: {err}"
            );
            assert!(
                err.contains("[REDACTED]@"),
                "error missing [REDACTED]@ for {bad}: {err}"
            );
        }
    }

    #[test]
    fn direct_display_and_reject_authority_or_query() {
        let direct = ProxyHop::parse_uri("direct://", false).expect("valid direct");
        assert_eq!(direct.display_addr(), "direct://");

        assert!(ProxyHop::parse_uri("direct://example.com", false).is_err());
        assert!(ProxyHop::parse_uri("raw://127.0.0.1:1080", false).is_err());
        assert!(ProxyHop::parse_uri("direct://?insecure=1", false).is_err());
        assert!(ProxyHop::parse_uri("raw:///?foo=bar", false).is_err());
    }

    #[test]
    fn toml_denies_unknown_fields_and_accepts_insecure_tls_alias() {
        let mut cfg = Config::default();
        assert!(parse_toml_config("unknown_key = true\n", &mut cfg).is_err());

        let mut cfg2 = Config::default();
        parse_toml_config("insecure_tls = true\n", &mut cfg2).expect("insecure_tls alias");
        assert!(cfg2.insecure_tls);
    }

    #[test]
    fn legacy_conf_hardening() {
        let raw = "\
strict_chain
[ProxyList]
socks5 127.0.0.1 1080 user p#ss#word # trailing comment
socks5 [::1] 1080
";
        let mut cfg = Config::default();
        parse_legacy_proxychains_conf(raw, &mut cfg).expect("valid legacy conf");
        assert_eq!(cfg.proxies.len(), 2);
        let auth = cfg.proxies[0].auth.as_ref().expect("auth");
        assert_eq!(auth.username, "user");
        assert_eq!(auth.password, "p#ss#word");
        assert_eq!(cfg.proxies[1].host, "::1");
        assert_eq!(cfg.proxies[1].display_addr(), "socks5://[::1]:1080");

        let mut bad_port = Config::default();
        assert!(
            parse_legacy_proxychains_conf("[ProxyList]\nsocks5 127.0.0.1 0\n", &mut bad_port)
                .is_err()
        );

        let mut bad_ctrl = Config::default();
        assert!(
            parse_legacy_proxychains_conf(
                "[ProxyList]\nsocks5 127.0.0.1 1080 user p\x07ss\n",
                &mut bad_ctrl
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn cwd_config_trust_checks_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let f = tempfile::NamedTempFile::new().expect("temp file");
        fs::set_permissions(f.path(), fs::Permissions::from_mode(0o600)).expect("chmod 600");
        assert!(is_trusted_cwd_config(f.path()));

        fs::set_permissions(f.path(), fs::Permissions::from_mode(0o620)).expect("chmod 620");
        assert!(!is_trusted_cwd_config(f.path()));

        fs::set_permissions(f.path(), fs::Permissions::from_mode(0o666)).expect("chmod 666");
        assert!(!is_trusted_cwd_config(f.path()));
    }

    #[test]
    fn toml_parity_fields_and_example_configs_parse_cleanly() {
        let mut cfg = Config::default();
        parse_toml_config(
            r#"
no_local_bypass = true
fake_ip_subnet = 100
block_udp = true
proxies = ["socks5://127.0.0.1:1080"]
"#,
            &mut cfg,
        )
        .expect("parse toml parity");
        assert!(cfg.no_local_bypass);
        assert!(cfg.block_udp);
        assert_eq!(cfg.fake_ip_prefix_v4, Ipv4Addr::new(100, 18, 0, 0));

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("repo root");
        let mut ex_toml = Config::default();
        load_config_file(&repo_root.join("examples/rustychains.toml"), &mut ex_toml)
            .expect("examples/rustychains.toml must parse cleanly");
        assert!(!ex_toml.proxies.is_empty());

        let mut ex_legacy = Config::default();
        load_config_file(&repo_root.join("examples/proxychains.conf"), &mut ex_legacy)
            .expect("examples/proxychains.conf must parse cleanly");
        assert!(!ex_legacy.proxies.is_empty());
    }
}
