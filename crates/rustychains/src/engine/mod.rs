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

/// Pure deterministic resolver for `--engine auto`, shared between runtime selection
/// and `rustychains --doctor` so both always agree.
#[must_use]
pub fn resolve_auto_engine(
    netns_ok: bool,
    ptrace_ok: bool,
    preload_ok: bool,
    is_android_or_termux: bool,
    is_non_root: bool,
) -> Option<(SelectedEngine, &'static str)> {
    if netns_ok {
        Some((
            SelectedEngine::Netns,
            "netns (zero-leak kernel namespace + smoltcp)",
        ))
    } else if is_android_or_termux && is_non_root && preload_ok {
        // On non-rooted Termux/Android, Bionic resolves DNS via `/dev/socket/dnsproxyd`
        // (Unix socket), so `preload` intercepts Bionic `getaddrinfo`+`connect` cleanly
        // without DNS leaks. Users running static Go/Rust binaries can pass `-e ptrace`.
        Some((
            SelectedEngine::Preload,
            "preload (LD_PRELOAD — optimal on non-rooted Termux/Bionic; use -e ptrace for static Go/Rust binaries)",
        ))
    } else if ptrace_ok {
        Some((
            SelectedEngine::Ptrace,
            "ptrace (seccomp-BPF syscall interception)",
        ))
    } else if preload_ok {
        Some((SelectedEngine::Preload, "preload (LD_PRELOAD fallback)"))
    } else {
        None
    }
}

/// Forwards `SIGINT`, `SIGTERM`, and `SIGWINCH` to a child process until cancelled.
pub(crate) async fn forward_child_signals(child_pid: Option<libc::pid_t>) -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigwinch = signal(SignalKind::window_change())?;

    loop {
        tokio::select! {
            _ = sigint.recv() => {
                if let Some(pid) = child_pid {
                    // SAFETY: forwarding SIGINT to our child process.
                    unsafe { libc::kill(pid, libc::SIGINT) };
                }
            }
            _ = sigterm.recv() => {
                if let Some(pid) = child_pid {
                    // SAFETY: forwarding SIGTERM to our child process.
                    unsafe { libc::kill(pid, libc::SIGTERM) };
                }
            }
            _ = sigwinch.recv() => {
                if let Some(pid) = child_pid {
                    // SAFETY: forwarding SIGWINCH to our child process.
                    unsafe { libc::kill(pid, libc::SIGWINCH) };
                }
            }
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
            let is_termux_or_android = cfg!(target_os = "android") || is_termux();
            // SAFETY: geteuid() is always safe.
            let is_non_root = unsafe { libc::geteuid() } != 0;
            let (preload_ok, _) = preload::probe_preload_available();
            if is_termux_or_android && is_non_root && preload_ok {
                return Ok(SelectedEngine::Preload);
            }
            let (ptrace_ok, _) = ptrace::seccomp::probe_ptrace_available();
            resolve_auto_engine(
                netns_ok,
                ptrace_ok,
                preload_ok,
                is_termux_or_android,
                is_non_root,
            )
            .map(|(engine, _)| engine)
            .ok_or_else(|| {
                RustyError::Config(
                    "no interception engine is available on this system (run `rustychains --doctor`)"
                        .to_string(),
                )
            })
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
