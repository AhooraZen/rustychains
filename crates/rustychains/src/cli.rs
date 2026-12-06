use crate::config::{ChainMode, DnsMode, EngineKind};
use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{Parser, ValueEnum};
use std::path::PathBuf;

/// RustyChains — next-generation, zero-leak Linux proxychainer with hybrid netns/ptrace/preload engines.
#[derive(Debug, Parser)]
#[command(name = "rustychains", version, about, trailing_var_arg = true, styles = cli_styles())]
pub struct Cli {
    /// Proxy URI to chain (repeatable, e.g. -p socks5://127.0.0.1:1080 -p http://user:pass@10.0.0.2:8080)
    #[arg(short = 'p', long = "proxy", value_name = "URI")]
    pub proxies: Vec<String>,

    /// Chain selection strategy
    #[arg(short = 'm', long = "mode", value_enum)]
    pub mode: Option<CliChainMode>,

    /// Interception engine
    #[arg(short = 'e', long = "engine", value_enum)]
    pub engine: Option<CliEngine>,

    /// DNS interception mode
    #[arg(long = "dns-mode", value_enum)]
    pub dns_mode: Option<CliDnsMode>,

    /// Upstream DNS server used in proxy DNS mode or for non-A/AAAA queries (host:port)
    #[arg(long = "upstream-dns", value_name = "HOST:PORT")]
    pub upstream_dns: Option<String>,

    /// Bypass CIDR block (repeatable, e.g. --bypass 192.168.0.0/16)
    #[arg(long = "bypass", value_name = "CIDR")]
    pub bypass: Vec<String>,

    /// Bypass domain glob (repeatable, e.g. --bypass-domain '*.local')
    #[arg(long = "bypass-domain", value_name = "GLOB")]
    pub bypass_domains: Vec<String>,

    /// Disable default bypass of private/local LAN IPs (10/8, 172.16/12, 192.168/16, link-local, ULA)
    #[arg(long = "no-local-bypass")]
    pub no_local_bypass: bool,

    /// Path to legacy proxychains.conf or modern TOML config file
    #[arg(short = 'f', long = "config", value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Number of hops to select in random or round-robin mode
    #[arg(long = "chain-len", value_name = "N")]
    pub chain_len: Option<usize>,

    /// Suppress non-error output
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    /// Increase log verbosity (-v info, -vv debug, -vvv trace)
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Print connection/bytes/DNS summary to stderr on exit
    #[arg(long = "stats")]
    pub stats: bool,

    /// Emit structured JSON output for --doctor, --stats, and --check-config
    #[arg(long = "json")]
    pub json: bool,

    /// Skip TLS certificate verification for HTTPS CONNECT proxies
    #[arg(short = 'k', long = "insecure")]
    pub insecure: bool,

    /// Path to custom PEM CA certificate bundle for HTTPS CONNECT proxies
    #[arg(long = "ca-cert", value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,

    /// Proxy connect timeout in milliseconds
    #[arg(long = "connect-timeout", value_name = "MS")]
    pub connect_timeout_ms: Option<u64>,

    /// Proxy I/O handshake timeout in milliseconds
    #[arg(long = "io-timeout", value_name = "MS")]
    pub io_timeout_ms: Option<u64>,

    /// Consecutive failures before temporarily marking a proxy hop dead
    #[arg(long = "dead-threshold", value_name = "N")]
    pub dead_threshold: Option<u32>,

    /// Cooldown seconds before retrying a dead proxy hop
    #[arg(long = "dead-cooldown", value_name = "SECS")]
    pub dead_cooldown_secs: Option<u64>,

    /// First IPv4 octet for Fake-IP pool (e.g. 198 -> 198.18.0.0/15)
    #[arg(long = "fake-ip-subnet", value_name = "OCTET")]
    pub fake_ip_subnet: Option<u8>,

    /// Fail-closed guard in preload engine: return ENETUNREACH on non-loopback UDP connect()
    #[arg(long = "block-udp")]
    pub block_udp: bool,

    /// Probe Linux kernel capabilities and report which engine --engine auto will select
    #[arg(long = "doctor")]
    pub doctor: bool,

    /// Validate configuration and proxy list, print a summary, and exit
    #[arg(long = "check-config")]
    pub check_config: bool,

    /// With --check-config, actively probe each configured proxy hop for reachability and auth
    #[arg(long = "probe")]
    pub probe: bool,

    /// Target command and its arguments (flags after the command are passed through untouched without needing `--`)
    #[arg(value_name = "COMMAND", allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliChainMode {
    Strict,
    Dynamic,
    Random,
    RoundRobin,
    Failover,
}

impl From<CliChainMode> for ChainMode {
    fn from(value: CliChainMode) -> Self {
        match value {
            CliChainMode::Strict => Self::Strict,
            CliChainMode::Dynamic => Self::Dynamic,
            CliChainMode::Random => Self::Random,
            CliChainMode::RoundRobin => Self::RoundRobin,
            CliChainMode::Failover => Self::Failover,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliEngine {
    Auto,
    Netns,
    Ptrace,
    Preload,
}

impl From<CliEngine> for EngineKind {
    fn from(value: CliEngine) -> Self {
        match value {
            CliEngine::Auto => Self::Auto,
            CliEngine::Netns => Self::Netns,
            CliEngine::Ptrace => Self::Ptrace,
            CliEngine::Preload => Self::Preload,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliDnsMode {
    FakeIp,
    Proxy,
}

impl From<CliDnsMode> for DnsMode {
    fn from(value: CliDnsMode) -> Self {
        match value {
            CliDnsMode::FakeIp => Self::FakeIp,
            CliDnsMode::Proxy => Self::Proxy,
        }
    }
}

fn cli_styles() -> Styles {
    Styles::styled()
        .header(AnsiColor::Blue.on_default() | Effects::BOLD)
        .usage(AnsiColor::Green.on_default() | Effects::BOLD)
        .literal(AnsiColor::Green.on_default() | Effects::BOLD)
        .placeholder(AnsiColor::Cyan.on_default())
        .error(AnsiColor::Red.on_default() | Effects::BOLD)
        .valid(AnsiColor::Green.on_default() | Effects::BOLD)
        .invalid(AnsiColor::Yellow.on_default() | Effects::BOLD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_flag_passthrough_without_double_dash() {
        let cli = Cli::try_parse_from([
            "rustychains",
            "-p",
            "socks5://127.0.0.1:1080",
            "somecmd",
            "--dangerously-skip-permissions",
            "-v",
            "--json",
            "--ca-cert",
            "ignored.pem",
        ])
        .expect("direct passthrough should parse");

        assert_eq!(cli.proxies, vec!["socks5://127.0.0.1:1080"]);
        assert_eq!(cli.verbose, 0);
        assert!(!cli.json);
        assert!(cli.ca_cert.is_none());
        assert_eq!(
            cli.command,
            vec![
                "somecmd",
                "--dangerously-skip-permissions",
                "-v",
                "--json",
                "--ca-cert",
                "ignored.pem",
            ]
        );
    }

    #[test]
    fn parse_v040_flags() {
        let cli = Cli::try_parse_from([
            "rustychains",
            "--ca-cert",
            "/etc/ssl/custom-ca.pem",
            "--json",
            "--check-config",
            "-p",
            "https://proxy.example:8443",
        ])
        .expect("v0.4.0 flags should parse");

        assert_eq!(cli.ca_cert, Some(PathBuf::from("/etc/ssl/custom-ca.pem")));
        assert!(cli.json);
        assert!(cli.check_config);
        assert!(cli.command.is_empty());
    }
}
