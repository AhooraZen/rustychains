use crate::config::{is_termux, quote_json};
use crate::engine::netns::namespace::probe_netns_available;
use crate::engine::preload::probe_preload_available;
use crate::engine::ptrace::seccomp::probe_ptrace_available;
use crate::ui::Palette;
use std::fs;
use std::path::Path;

#[derive(Debug)]
struct DoctorReport {
    kernel: String,
    uid: u32,
    gid: u32,
    arch: &'static str,
    env_label: String,
    is_termux: bool,
    is_android: bool,
    dev_net_tun: bool,
    dev_tun: bool,
    tun_status: &'static str,
    yama: String,
    netns_ok: bool,
    netns_msg: String,
    ptrace_ok: bool,
    ptrace_msg: String,
    preload_ok: bool,
    preload_msg: String,
    auto_selected: Option<&'static str>,
    auto_reason: &'static str,
}

impl DoctorReport {
    fn collect() -> Self {
        let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        // SAFETY: geteuid/getegid are always safe.
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };

        let termux = is_termux();
        let is_android = cfg!(target_os = "android") || termux;

        let env_label = if termux {
            let termux_ver = std::env::var("TERMUX_VERSION").ok();
            let prefix = std::env::var("PREFIX").ok();
            format!(
                "Termux/Android (version={}, prefix={})",
                termux_ver.as_deref().unwrap_or("unknown"),
                prefix.as_deref().unwrap_or("unset"),
            )
        } else if is_android {
            "Android".to_string()
        } else {
            detect_linux_distro().unwrap_or_else(|| std::env::consts::OS.to_string())
        };

        let dev_net_tun = Path::new("/dev/net/tun").exists();
        let dev_tun = Path::new("/dev/tun").exists();
        let tun_status = match (dev_net_tun, dev_tun) {
            (true, true) => "/dev/net/tun, /dev/tun (present)",
            (true, false) => "/dev/net/tun (present)",
            (false, true) => "/dev/tun (present)",
            (false, false) => "MISSING (/dev/net/tun and /dev/tun not found)",
        };

        let yama = fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "not present".to_string());

        let (netns_ok, netns_msg) = probe_netns_available();
        let (ptrace_ok, ptrace_msg) = probe_ptrace_available();
        let (preload_ok, preload_msg) = probe_preload_available();

        let (auto_selected, auto_reason) = if netns_ok {
            (
                Some("netns"),
                "netns (zero-leak kernel namespace + smoltcp)",
            )
        } else if is_android && uid != 0 && preload_ok {
            (
                Some("preload"),
                "preload (LD_PRELOAD — optimal on non-rooted Termux/Bionic; use -e ptrace for static Go/Rust binaries)",
            )
        } else if ptrace_ok {
            (Some("ptrace"), "ptrace (seccomp-BPF syscall interception)")
        } else if preload_ok {
            (Some("preload"), "preload (LD_PRELOAD fallback)")
        } else {
            (None, "NONE")
        };

        Self {
            kernel,
            uid,
            gid,
            arch: std::env::consts::ARCH,
            env_label,
            is_termux: termux,
            is_android,
            dev_net_tun,
            dev_tun,
            tun_status,
            yama,
            netns_ok,
            netns_msg,
            ptrace_ok,
            ptrace_msg,
            preload_ok,
            preload_msg,
            auto_selected,
            auto_reason,
        }
    }

    fn ok(&self) -> bool {
        self.netns_ok || self.ptrace_ok || self.preload_ok
    }

    fn to_json(&self) -> String {
        let auto_selected = match self.auto_selected {
            Some(name) => quote_json(name),
            None => "null".to_string(),
        };
        format!(
            "{{\
\"version\":{},\
\"kernel\":{},\
\"uid\":{},\
\"gid\":{},\
\"arch\":{},\
\"environment\":{},\
\"is_termux\":{},\
\"is_android\":{},\
\"tun_device\":{{\"dev_net_tun\":{},\"dev_tun\":{},\"status\":{}}},\
\"ptrace_scope\":{},\
\"engines\":{{\
\"netns\":{{\"available\":{},\"message\":{}}},\
\"ptrace\":{{\"available\":{},\"message\":{}}},\
\"preload\":{{\"available\":{},\"message\":{}}}\
}},\
\"auto_selected\":{},\
\"auto_reason\":{},\
\"ok\":{}\
}}",
            quote_json(env!("CARGO_PKG_VERSION")),
            quote_json(&self.kernel),
            self.uid,
            self.gid,
            quote_json(self.arch),
            quote_json(&self.env_label),
            self.is_termux,
            self.is_android,
            self.dev_net_tun,
            self.dev_tun,
            quote_json(self.tun_status),
            quote_json(&self.yama),
            self.netns_ok,
            quote_json(&self.netns_msg),
            self.ptrace_ok,
            quote_json(&self.ptrace_msg),
            self.preload_ok,
            quote_json(&self.preload_msg),
            auto_selected,
            quote_json(self.auto_reason),
            self.ok(),
        )
    }

    fn print_text(&self) {
        let p = Palette::stdout();
        let ver = env!("CARGO_PKG_VERSION");

        println!(
            "{}",
            p.section(&format!("rustychains {ver} — environment doctor"))
        );
        println!(
            "{}",
            p.item(&format!(
                "{} Linux {} {}",
                p.dim("Kernel      :"),
                p.bold(&self.kernel),
                p.dim(&format!("(uid={}, gid={})", self.uid, self.gid))
            ))
        );
        println!(
            "{}",
            p.item(&format!("{} {}", p.dim("Arch        :"), p.cyan(self.arch)))
        );
        println!(
            "{}",
            p.item(&format!("{} {}", p.dim("Environment :"), self.env_label))
        );
        println!(
            "{}",
            p.item(&format!(
                "{} {}",
                p.dim("TUN device  :"),
                if self.dev_net_tun || self.dev_tun {
                    p.green(self.tun_status)
                } else {
                    p.yellow(self.tun_status)
                }
            ))
        );
        println!(
            "{}",
            p.item(&format!("{} {}", p.dim("ptrace_scope:"), self.yama))
        );

        println!("\n{}", p.section("Checking interception engines..."));
        let engines = [
            (
                "Engine 1 (netns)  ",
                "netns",
                self.netns_ok,
                &self.netns_msg,
            ),
            (
                "Engine 2 (ptrace) ",
                "ptrace",
                self.ptrace_ok,
                &self.ptrace_msg,
            ),
            (
                "Engine 3 (preload)",
                "preload",
                self.preload_ok,
                &self.preload_msg,
            ),
        ];
        for (label, id, ok, msg) in engines {
            let tag = if self.auto_selected == Some(id) {
                format!(" {}", p.cyan("★ auto"))
            } else {
                String::new()
            };
            println!(
                "{}",
                p.item(&format!(
                    "{} {} {}{tag}",
                    p.bold(label),
                    p.status_badge(ok),
                    if ok { msg.clone() } else { p.dim(msg) }
                ))
            );
        }

        println!();
        if self.auto_selected.is_some() {
            println!(
                "{}",
                p.step(&format!(
                    "--engine auto will select: {}",
                    p.cyan(self.auto_reason)
                ))
            );
        } else {
            println!(
                "{}",
                p.error("no interception engine available on this host")
            );
        }

        if self.is_android && self.uid != 0 {
            println!(
                "{}",
                p.dim(
                    "Note (Termux/Android): non-rooted Android disables CLONE_NEWUSER and /dev/tun;                      `preload` handles Bionic DNS/TCP, and `-e ptrace` works for static Go/Rust binaries."
                )
            );
        } else if !self.is_android && !self.netns_ok {
            println!(
                "{}",
                p.dim(
                    "Hint (Linux/Arch): for `netns`, verify `/dev/net/tun` exists (`modprobe tun`)                      and `sysctl kernel.unprivileged_userns_clone=1`."
                )
            );
        }
    }
}

/// Probes the current Linux/Android environment and prints a diagnostic report for `--doctor`.
pub fn run_doctor(json: bool) -> i32 {
    let report = DoctorReport::collect();
    if json {
        println!("{}", report.to_json());
    } else {
        report.print_text();
    }

    if report.ok() { 0 } else { 1 }
}

fn detect_linux_distro() -> Option<String> {
    let raw = fs::read_to_string("/etc/os-release").ok()?;
    for line in raw.lines() {
        if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
            return Some(val.trim().trim_matches('"').to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_json_format_contains_expected_fields() {
        let report = DoctorReport {
            kernel: "6.12.0".to_string(),
            uid: 1000,
            gid: 1000,
            arch: "x86_64",
            env_label: "Arch \"Linux\"".to_string(),
            is_termux: false,
            is_android: false,
            dev_net_tun: true,
            dev_tun: false,
            tun_status: "/dev/net/tun (present)",
            yama: "0".to_string(),
            netns_ok: true,
            netns_msg: "available".to_string(),
            ptrace_ok: true,
            ptrace_msg: "available".to_string(),
            preload_ok: false,
            preload_msg: "not found".to_string(),
            auto_selected: Some("netns"),
            auto_reason: "netns (zero-leak kernel namespace + smoltcp)",
        };
        let json = report.to_json();
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains(concat!("\"version\":\"", env!("CARGO_PKG_VERSION"), "\"")));
        assert!(json.contains("\"environment\":\"Arch \\\"Linux\\\"\""));
        assert!(json.contains("\"auto_selected\":\"netns\""));
        assert!(json.contains("\"ok\":true"));
    }
}
