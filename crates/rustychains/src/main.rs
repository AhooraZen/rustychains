use clap::{CommandFactory, Parser};
use rustychains::bypass::Cidr;
use rustychains::cli::Cli;
use rustychains::config::{Config, ProxyHop, discover_config_path, load_config_file, quote_json};
use rustychains::dns::FakeIpTable;
use rustychains::doctor::run_doctor;
use rustychains::engine::{SelectedEngine, run_engine, select_engine_for_command};
use rustychains::error::{Result, RustyError};
use rustychains::proxy::chain::ProxyChain;
use rustychains::stats::Stats;
use rustychains::ui::Palette;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[derive(Debug, PartialEq, Eq)]
enum StartupAction {
    PrintHelp,
    ParseCli,
}

fn classify_args<I, T>(args: I) -> StartupAction
where
    I: IntoIterator<Item = T>,
{
    if args.into_iter().nth(1).is_none() {
        StartupAction::PrintHelp
    } else {
        StartupAction::ParseCli
    }
}

fn main() -> ExitCode {
    if classify_args(std::env::args_os()) == StartupAction::PrintHelp {
        if let Err(err) = Cli::command().print_help() {
            eprintln!("{}", Palette::stderr().error(&err.to_string()));
            return ExitCode::from(1);
        }
        println!();
        return ExitCode::SUCCESS;
    }

    let cli = Cli::parse();

    if cli.doctor {
        init_logging(cli.quiet, cli.verbose);
        let code = run_doctor(cli.json);
        return ExitCode::from(code as u8);
    }

    if cli.check_config {
        return run_check_config(&cli);
    }

    match run(cli) {
        Ok(code) => ExitCode::from((code & 0xFF) as u8),
        Err(err) => {
            eprintln!("{}", Palette::stderr().error(&err.to_string()));
            ExitCode::from(1)
        }
    }
}

fn load_and_merge_config(cli: &Cli) -> Result<(Config, Option<PathBuf>)> {
    let mut cfg = Config::default();
    let mut loaded_path = None;

    // Load config file if explicitly provided OR if no CLI -p proxies were passed.
    if (cli.config.is_some() || cli.proxies.is_empty())
        && let Some(path) = discover_config_path(cli.config.as_deref())
    {
        load_config_file(&path, &mut cfg)?;
        loaded_path = Some(path);
    }

    // Apply CLI overrides
    if cli.insecure {
        cfg.insecure_tls = true;
        for hop in &mut cfg.proxies {
            hop.insecure_tls = true;
        }
    }
    if let Some(ca_cert) = &cli.ca_cert {
        cfg.ca_cert = Some(ca_cert.clone());
    }
    if !cli.proxies.is_empty() {
        cfg.proxies.clear();
        for uri in &cli.proxies {
            cfg.proxies
                .push(ProxyHop::parse_uri(uri, cfg.insecure_tls)?);
        }
    }
    if let Some(mode) = cli.mode {
        cfg.mode = mode.into();
    }
    if let Some(len) = cli.chain_len {
        cfg.chain_len = Some(len);
    }
    if let Some(engine) = cli.engine {
        cfg.engine = engine.into();
    }
    if let Some(dns_mode) = cli.dns_mode {
        cfg.dns_mode = dns_mode.into();
    }
    if let Some(up) = &cli.upstream_dns {
        cfg.upstream_dns = up.clone();
    }
    if !cli.no_local_bypass && !cfg.no_local_bypass {
        cfg.bypass.add_default_local_cidrs();
    }
    if let Some(dt) = cli.dead_threshold {
        cfg.dead_threshold = dt;
    }
    if let Some(dc) = cli.dead_cooldown_secs {
        cfg.dead_cooldown = Duration::from_secs(dc);
    }
    if let Some(octet) = cli.fake_ip_subnet
        && !(224..=239).contains(&octet)
        && octet != 0
        && octet != 127
    {
        cfg.fake_ip_prefix_v4 = std::net::Ipv4Addr::new(octet, 18, 0, 0);
    }
    if cli.block_udp {
        cfg.block_udp = true;
    }
    for cidr in &cli.bypass {
        cfg.bypass.add_cidr(Cidr::parse(cidr)?);
    }
    for dom in &cli.bypass_domains {
        cfg.bypass.add_domain_glob(dom);
    }
    if let Some(ms) = cli.connect_timeout_ms {
        cfg.connect_timeout = Duration::from_millis(ms);
    }
    if let Some(ms) = cli.io_timeout_ms {
        cfg.io_timeout = Duration::from_millis(ms);
    }
    if cli.quiet {
        cfg.quiet = true;
    } else if cli.verbose > 0 {
        cfg.quiet = false;
    }
    cfg.verbose = cli.verbose;
    cfg.stats = cli.stats;

    if cfg.proxies.is_empty() {
        return Err(RustyError::Config(
            "no proxies configured: pass `-p <URI>` or provide a config file with `-f`".to_string(),
        ));
    }
    if cfg.chain_len == Some(0) {
        return Err(RustyError::Config("chain_len must be >= 1".to_string()));
    }
    if cfg.connect_timeout.is_zero() {
        return Err(RustyError::Config(
            "connect_timeout must be > 0ms".to_string(),
        ));
    }
    if cfg.io_timeout.is_zero() {
        return Err(RustyError::Config("io_timeout must be > 0ms".to_string()));
    }
    rustychains::dns::parse_upstream_dns(&cfg.upstream_dns)?;
    if let Some(ca) = &cfg.ca_cert
        && !ca.is_file()
    {
        return Err(RustyError::Config(format!(
            "CA certificate file not found: '{}'",
            ca.display()
        )));
    }

    Ok((cfg, loaded_path))
}

fn run_check_config(cli: &Cli) -> ExitCode {
    match load_and_merge_config(cli).and_then(|(cfg, loaded_path)| {
        init_logging(cfg.quiet, cfg.verbose);
        let resolved_engine =
            select_engine_for_command(cfg.engine, cli.command.first().map(String::as_str))?;
        Ok((cfg, loaded_path, resolved_engine))
    }) {
        Ok((cfg, loaded_path, resolved_engine)) => {
            let probes = if cli.probe {
                let stats = Stats::new();
                let chain = ProxyChain::new(cfg.clone(), stats);
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => Some(rt.block_on(chain.probe_hops())),
                    Err(e) => {
                        eprintln!(
                            "{}",
                            Palette::stderr().error(&format!("probe runtime failed: {e}"))
                        );
                        return ExitCode::from(1);
                    }
                }
            } else {
                None
            };
            let all_ok = probes
                .as_ref()
                .map(|ps| ps.iter().all(|p| p.ok))
                .unwrap_or(true);
            if cli.json {
                println!(
                    "{}",
                    format_check_config_json(
                        &cfg,
                        loaded_path.as_deref(),
                        Some(resolved_engine),
                        probes.as_deref(),
                    )
                );
            } else {
                print_check_config_text(
                    &cfg,
                    loaded_path.as_deref(),
                    Some(resolved_engine),
                    probes.as_deref(),
                );
            }
            if all_ok {
                ExitCode::from(0)
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => {
            if cli.json {
                println!(
                    "{{\"valid\":false,\"error\":{}}}",
                    quote_json(&err.to_string())
                );
            } else {
                eprintln!("{}", Palette::stderr().error(&format!("config: {err}")));
            }
            ExitCode::from(1)
        }
    }
}

fn format_check_config_json(
    cfg: &Config,
    loaded_path: Option<&Path>,
    resolved_engine: Option<SelectedEngine>,
    probes: Option<&[rustychains::proxy::chain::HopProbeResult]>,
) -> String {
    let config_file = match loaded_path {
        Some(p) => quote_json(&p.display().to_string()),
        None => "null".to_string(),
    };
    let chain_len = match cfg.chain_len {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    };
    let resolved = match resolved_engine {
        Some(e) => quote_json(e.as_str()),
        None => "null".to_string(),
    };
    let ca_cert = match &cfg.ca_cert {
        Some(p) => quote_json(&p.display().to_string()),
        None => "null".to_string(),
    };
    let proxies_json: Vec<String> = cfg
        .proxies
        .iter()
        .map(|h| quote_json(&h.display_addr()))
        .collect();
    let probes_field = match probes {
        Some(ps) => {
            let items: Vec<String> = ps
                .iter()
                .map(|r| {
                    let err_json = match &r.error {
                        Some(e) => quote_json(e),
                        None => "null".to_string(),
                    };
                    format!(
                        "{{\"index\":{},\"addr\":{},\"ok\":{},\"latency_ms\":{},\"error\":{err_json}}}",
                        r.index,
                        quote_json(&r.addr),
                        r.ok,
                        r.latency_ms
                    )
                })
                .collect();
            format!(",\"probes\":[{}]", items.join(","))
        }
        None => String::new(),
    };

    format!(
        "{{\
\"valid\":true,\
\"config_file\":{config_file},\
\"mode\":{},\
\"chain_len\":{chain_len},\
\"engine\":{},\
\"resolved_engine\":{resolved},\
\"dns_mode\":{},\
\"upstream_dns\":{},\
\"connect_timeout_ms\":{},\
\"io_timeout_ms\":{},\
\"quiet\":{},\
\"insecure_tls\":{},\
\"ca_cert\":{ca_cert},\
\"proxies\":[{}]{probes_field}\
}}",
        quote_json(cfg.mode.as_str()),
        quote_json(cfg.engine.as_str()),
        quote_json(cfg.dns_mode.as_str()),
        quote_json(&cfg.upstream_dns),
        cfg.connect_timeout.as_millis(),
        cfg.io_timeout.as_millis(),
        cfg.quiet,
        cfg.insecure_tls,
        proxies_json.join(","),
    )
}

fn print_check_config_text(
    cfg: &Config,
    loaded_path: Option<&Path>,
    resolved_engine: Option<SelectedEngine>,
    probes: Option<&[rustychains::proxy::chain::HopProbeResult]>,
) {
    let p = Palette::stdout();
    println!("{}", p.step("Configuration valid"));
    match loaded_path {
        Some(path) => println!(
            "{}",
            p.item(&format!(
                "{} {}",
                p.dim("Config file :"),
                p.bold(&path.display().to_string())
            ))
        ),
        None => println!(
            "{}",
            p.item(&format!(
                "{} {}",
                p.dim("Config file :"),
                p.dim("(none, CLI flags only)")
            ))
        ),
    }
    match cfg.chain_len {
        Some(n) => println!(
            "{}",
            p.item(&format!(
                "{} {} {}",
                p.dim("Mode        :"),
                p.cyan(cfg.mode.as_str()),
                p.dim(&format!("(chain_len={n})"))
            ))
        ),
        None => println!(
            "{}",
            p.item(&format!(
                "{} {}",
                p.dim("Mode        :"),
                p.cyan(cfg.mode.as_str())
            ))
        ),
    }
    match resolved_engine {
        Some(e) => println!(
            "{}",
            p.item(&format!(
                "{} {} {}",
                p.dim("Engine      :"),
                cfg.engine.as_str(),
                p.green(&format!("(resolved: {})", e.as_str()))
            ))
        ),
        None => println!(
            "{}",
            p.item(&format!(
                "{} {} {}",
                p.dim("Engine      :"),
                cfg.engine.as_str(),
                p.yellow("(resolved: unavailable)")
            ))
        ),
    }
    println!(
        "{}",
        p.item(&format!(
            "{} {} {}",
            p.dim("DNS mode    :"),
            p.cyan(cfg.dns_mode.as_str()),
            p.dim(&format!("(upstream: {})", cfg.upstream_dns))
        ))
    );
    println!(
        "{}",
        p.item(&format!(
            "{} connect={}ms, io={}ms",
            p.dim("Timeouts    :"),
            cfg.connect_timeout.as_millis(),
            cfg.io_timeout.as_millis()
        ))
    );
    println!(
        "{}",
        p.item(&format!("{} {}", p.dim("Quiet       :"), cfg.quiet))
    );
    match &cfg.ca_cert {
        Some(path) => println!(
            "{}",
            p.item(&format!(
                "{} insecure={}, ca_cert={}",
                p.dim("TLS         :"),
                cfg.insecure_tls,
                path.display()
            ))
        ),
        None => println!(
            "{}",
            p.item(&format!(
                "{} insecure={}, ca_cert={}",
                p.dim("TLS         :"),
                cfg.insecure_tls,
                p.dim("none")
            ))
        ),
    }
    println!(
        "{}",
        p.section(&format!(
            "Proxy chain ({} hop{})",
            cfg.proxies.len(),
            if cfg.proxies.len() == 1 { "" } else { "s" }
        ))
    );
    for (idx, hop) in cfg.proxies.iter().enumerate() {
        let probe_suffix = probes.and_then(|ps| ps.get(idx)).map(|r| {
            if r.ok {
                format!(" {} ({}ms)", p.green("[OK]"), r.latency_ms)
            } else {
                format!(
                    " {} ({})",
                    p.red("[FAIL]"),
                    r.error.as_deref().unwrap_or("unreachable")
                )
            }
        });
        println!(
            "{}",
            p.item(&format!(
                "{}. {}{}",
                p.dim(&(idx + 1).to_string()),
                p.green(&hop.display_addr()),
                probe_suffix.as_deref().unwrap_or("")
            ))
        );
    }
}

fn run(cli: Cli) -> Result<i32> {
    if cli.command.is_empty() {
        return Err(RustyError::Config(
            "no target command specified (e.g. `rustychains -p socks5://127.0.0.1:1080 -- curl https://ifconfig.me`)"
                .to_string(),
        ));
    }

    let (cfg, _loaded_path) = load_and_merge_config(&cli)?;

    // Initialize tracing AFTER loading and merging config so `quiet = true` / `quiet_mode`
    // from config files suppresses info/warn logs.
    init_logging(cfg.quiet, cfg.verbose);

    let selected = select_engine_for_command(cfg.engine, cli.command.first().map(String::as_str))?;
    let show_stats = cfg.stats;
    let json_stats = cli.json;
    let fake_ip_prefix = cfg.fake_ip_prefix_v4;
    let stats = Stats::new();
    let chain = ProxyChain::new(cfg, stats.clone());
    let fake_ips = FakeIpTable::new(fake_ip_prefix);

    let exit_code = run_engine(selected, &cli.command, chain, fake_ips)?;

    if show_stats {
        if json_stats {
            stats.print_summary_json(selected.as_str());
        } else {
            stats.print_summary(selected.as_str());
        }
    }

    Ok(exit_code)
}

fn default_log_level(quiet: bool, verbose: u8) -> &'static str {
    if quiet {
        "error"
    } else {
        match verbose {
            0 => "error",
            1 => "info",
            2 => "debug",
            _ => "trace",
        }
    }
}

fn init_logging(quiet: bool, verbose: u8) {
    let default_level = default_log_level(quiet, verbose);
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .compact()
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_args_prints_help_and_flags_without_command_errors() {
        assert_eq!(classify_args(["rustychains"]), StartupAction::PrintHelp);
        assert_eq!(
            classify_args(std::iter::empty::<&str>()),
            StartupAction::PrintHelp
        );
        let help = Cli::command().render_help().to_string();
        assert!(help.contains("Usage:") && help.contains("rustychains"));

        let flag_only_args = ["rustychains", "-p", "socks5://127.0.0.1:1080"];
        assert_eq!(classify_args(flag_only_args), StartupAction::ParseCli);

        let cli = Cli::try_parse_from(flag_only_args).expect("parse cli");
        let err = run(cli).expect_err("flags without target command should error");
        assert!(
            matches!(err, RustyError::Config(ref msg) if msg.contains("no target command specified")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn config_quiet_sets_error_log_level() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conf_path = dir.path().join("proxychains.conf");
        std::fs::write(
            &conf_path,
            "dynamic_chain\nquiet_mode\n[ProxyList]\nsocks5 127.0.0.1 1080\n",
        )
        .expect("write conf");

        let cli = Cli::try_parse_from([
            "rustychains",
            "-f",
            conf_path.to_str().expect("utf8 path"),
            "--check-config",
        ])
        .expect("parse cli");

        let (cfg, loaded) = load_and_merge_config(&cli).expect("valid config");
        assert_eq!(loaded.as_deref(), Some(conf_path.as_path()));
        assert!(cfg.quiet);
        assert_eq!(default_log_level(cfg.quiet, cfg.verbose), "error");
    }

    #[test]
    fn check_config_json_output() {
        let cli = Cli::try_parse_from([
            "rustychains",
            "-p",
            "socks5://user:secret@127.0.0.1:1080",
            "--check-config",
            "--json",
        ])
        .expect("parse cli");
        let (cfg, loaded) = load_and_merge_config(&cli).expect("valid config");
        let json =
            format_check_config_json(&cfg, loaded.as_deref(), Some(SelectedEngine::Netns), None);
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains("\"valid\":true"));
        assert!(json.contains("\"proxies\":[\"socks5://127.0.0.1:1080\"]"));
        assert!(!json.contains("secret"));
    }

    #[test]
    fn load_and_merge_config_rejects_zero_timeouts_and_bad_upstream_dns() {
        let dir = tempfile::tempdir().expect("tempdir");

        let zero_conn = dir.path().join("zero_conn.toml");
        std::fs::write(
            &zero_conn,
            "connect_timeout_ms = 0\nproxies = [\"socks5://127.0.0.1:1080\"]\n",
        )
        .expect("write");
        let cli = Cli::try_parse_from([
            "rustychains",
            "-f",
            zero_conn.to_str().expect("utf8"),
            "--check-config",
        ])
        .expect("cli");
        assert!(load_and_merge_config(&cli).is_err());

        let zero_io = dir.path().join("zero_io.toml");
        std::fs::write(
            &zero_io,
            "io_timeout_ms = 0\nproxies = [\"socks5://127.0.0.1:1080\"]\n",
        )
        .expect("write");
        let cli = Cli::try_parse_from([
            "rustychains",
            "-f",
            zero_io.to_str().expect("utf8"),
            "--check-config",
        ])
        .expect("cli");
        assert!(load_and_merge_config(&cli).is_err());

        let bad_dns = dir.path().join("bad_dns.toml");
        std::fs::write(
            &bad_dns,
            "upstream_dns = \"1.1.1.1:0\"\nproxies = [\"socks5://127.0.0.1:1080\"]\n",
        )
        .expect("write");
        let cli = Cli::try_parse_from([
            "rustychains",
            "-f",
            bad_dns.to_str().expect("utf8"),
            "--check-config",
        ])
        .expect("cli");
        assert!(load_and_merge_config(&cli).is_err());
    }
}
