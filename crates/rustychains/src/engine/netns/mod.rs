pub mod namespace;
pub mod netlink;
pub mod packet;
pub mod stack;

use crate::dns::FakeIpTable;
use crate::engine::netns::namespace::spawn_isolated_child;
use crate::engine::netns::stack::run_tun_stack;
use crate::error::{Result, RustyError};
use crate::proxy::chain::ProxyChain;
use std::sync::Arc;
use tokio::signal::unix::{SignalKind, signal};
use tracing::debug;

/// Runs a command inside an isolated rootless network+user+mount namespace with `smoltcp`.
///
/// NOTE: Forks the child BEFORE building the Tokio runtime so `fork()` is 100% async-signal-safe.
pub fn run(command: &[String], chain: Arc<ProxyChain>, fake_ips: Arc<FakeIpTable>) -> Result<i32> {
    let isolated = spawn_isolated_child(command)?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| RustyError::Namespace(format!("failed to build Tokio runtime: {e}")))?;

    rt.block_on(async move {
        let (child_pid, tun_fd, mtu) = isolated.release_to_exec()?;
        debug!("netns child pid={child_pid} released to exec (mtu={mtu})");

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let stack_task = tokio::spawn(run_tun_stack(tun_fd, mtu, chain, fake_ips, shutdown_rx));

        // Forward SIGINT, SIGTERM, SIGWINCH cleanly to the isolated child.
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigwinch = signal(SignalKind::window_change())?;

        // Wait for child exit on a blocking thread so signals can be forwarded asynchronously.
        let wait_handle = tokio::task::spawn_blocking(move || wait_for_child(child_pid));

        let exit_code = tokio::select! {
            res = wait_handle => {
                res.map_err(|e| RustyError::Namespace(format!("waitpid task join error: {e}")))?
            }
            _ = async {
                loop {
                    tokio::select! {
                        _ = sigint.recv() => {
                            // SAFETY: forwarding SIGINT to our child process.
                            unsafe { libc::kill(child_pid, libc::SIGINT) };
                        }
                        _ = sigterm.recv() => {
                            // SAFETY: forwarding SIGTERM to our child process.
                            unsafe { libc::kill(child_pid, libc::SIGTERM) };
                        }
                        _ = sigwinch.recv() => {
                            // SAFETY: forwarding SIGWINCH to our child process.
                            unsafe { libc::kill(child_pid, libc::SIGWINCH) };
                        }
                    }
                }
            } => unreachable!(),
        };

        let _ = shutdown_tx.send(());
        let _ = stack_task.await;
        Ok(exit_code)
    })
}

fn wait_for_child(pid: libc::pid_t) -> i32 {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: waiting on our forked child pid.
        let rc = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return 1;
        }
        if libc::WIFEXITED(status) {
            return libc::WEXITSTATUS(status);
        }
        if libc::WIFSIGNALED(status) {
            return 128 + libc::WTERMSIG(status);
        }
    }
}
