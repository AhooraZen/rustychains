pub mod netns;
pub mod preload;
pub mod ptrace;

use crate::config::{EngineKind, is_termux};
use crate::dns::FakeIpTable;
use crate::error::{Result, RustyError};
use crate::proxy::chain::ProxyChain;
use std::sync::Arc;
use tracing::info;

/// Concrete engine chosen after probing kernel capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedEngine {
    Netns,
    Ptrace,
    Preload,
}

impl SelectedEngine {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Netns => "netns",
            Self::Ptrace => "ptrace",
            Self::Preload => "preload",
        }
    }
}

/// Resolves `--engine auto|netns|ptrace|preload` into a concrete engine.
pub fn select_engine(requested: EngineKind) -> Result<SelectedEngine> {
    match requested {
        EngineKind::Netns => Ok(SelectedEngine::Netns),
        EngineKind::Ptrace => Ok(SelectedEngine::Ptrace),
        EngineKind::Preload => Ok(SelectedEngine::Preload),
        EngineKind::Auto => {
            let (netns_ok, _) = netns::namespace::probe_netns_available();
            if netns_ok {
                return Ok(SelectedEngine::Netns);
            }

            // On non-rooted Termux/Android, Bionic resolves DNS via `/dev/socket/dnsproxyd`
            // (Unix socket), so `preload` intercepts Bionic `getaddrinfo`+`connect` cleanly
            // without DNS leaks. Users running static Go/Rust binaries can pass `-e ptrace`.
            let is_termux_or_android = cfg!(target_os = "android") || is_termux();
            // SAFETY: geteuid() is always safe.
            let is_non_root = unsafe { libc::geteuid() } != 0;
            if is_termux_or_android && is_non_root {
                let (preload_ok, _) = preload::probe_preload_available();
                if preload_ok {
                    return Ok(SelectedEngine::Preload);
                }
            }

            let (ptrace_ok, _) = ptrace::seccomp::probe_ptrace_available();
            if ptrace_ok {
                return Ok(SelectedEngine::Ptrace);
            }
            let (preload_ok, _) = preload::probe_preload_available();
            if preload_ok {
                return Ok(SelectedEngine::Preload);
            }
            Err(RustyError::Config(
                "no interception engine is available on this system (run `rustychains --doctor`)"
                    .to_string(),
            ))
        }
    }
}

/// Runs the target command under the selected engine and returns its exact exit status.
pub fn run_engine(
    selected: SelectedEngine,
    command: &[String],
    chain: Arc<ProxyChain>,
    fake_ips: Arc<FakeIpTable>,
) -> Result<i32> {
    info!(
        "starting rustychains (arch={}) with engine={}",
        std::env::consts::ARCH,
        selected.as_str()
    );
    match selected {
        SelectedEngine::Netns => netns::run(command, chain, fake_ips),
        SelectedEngine::Ptrace => ptrace::run(command, chain, fake_ips),
        SelectedEngine::Preload => preload::run(command, chain, fake_ips),
    }
}
