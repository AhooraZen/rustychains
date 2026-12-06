//! Arch Linux `pacman` / `makepkg`-inspired terminal styling helpers.
//!
//! Automatically emits ANSI color codes only when writing to an interactive TTY
//! and neither `NO_COLOR` nor `TERM=dumb` is set. Pipes, `--json` output, and
//! redirected logs always stay plain text.

use std::io::IsTerminal;

/// ANSI styling context for either stdout or stderr.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    enabled: bool,
}

impl Palette {
    /// Returns a palette for `stdout`.
    #[must_use]
    pub fn stdout() -> Self {
        Self {
            enabled: color_allowed(std::io::stdout().is_terminal()),
        }
    }

    /// Returns a palette for `stderr`.
    #[must_use]
    pub fn stderr() -> Self {
        Self {
            enabled: color_allowed(std::io::stderr().is_terminal()),
        }
    }

    /// Returns a plain (uncolored) palette, useful in tests.
    #[must_use]
    pub const fn plain() -> Self {
        Self { enabled: false }
    }

    #[must_use]
    pub const fn is_colored(self) -> bool {
        self.enabled
    }

    fn wrap(self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    #[must_use]
    pub fn bold(self, text: &str) -> String {
        self.wrap("1", text)
    }

    #[must_use]
    pub fn dim(self, text: &str) -> String {
        self.wrap("2", text)
    }

    #[must_use]
    pub fn blue(self, text: &str) -> String {
        self.wrap("1;34", text)
    }

    #[must_use]
    pub fn cyan(self, text: &str) -> String {
        self.wrap("1;36", text)
    }

    #[must_use]
    pub fn green(self, text: &str) -> String {
        self.wrap("1;32", text)
    }

    #[must_use]
    pub fn yellow(self, text: &str) -> String {
        self.wrap("1;33", text)
    }

    #[must_use]
    pub fn red(self, text: &str) -> String {
        self.wrap("1;31", text)
    }

    /// `:: Section title` (pacman style)
    #[must_use]
    pub fn section(self, title: &str) -> String {
        format!("{} {}", self.blue("::"), self.bold(title))
    }

    /// `==> Primary status` (makepkg style)
    #[must_use]
    pub fn step(self, message: &str) -> String {
        format!("{} {}", self.green("==>"), self.bold(message))
    }

    /// `  -> Sub-item` (makepkg style)
    #[must_use]
    pub fn item(self, message: &str) -> String {
        format!("  {} {message}", self.blue("->"))
    }

    /// `==> WARNING: ...` (makepkg style)
    #[must_use]
    pub fn warning(self, message: &str) -> String {
        format!("{} {}", self.yellow("==> WARNING:"), self.bold(message))
    }

    /// `==> ERROR: ...` (makepkg style)
    #[must_use]
    pub fn error(self, message: &str) -> String {
        format!("{} {}", self.red("==> ERROR:"), self.bold(message))
    }

    /// `[OK]` in bold green or `[UNAVAILABLE]` in bold yellow.
    #[must_use]
    pub fn status_badge(self, ok: bool) -> String {
        if ok {
            self.green("[OK]")
        } else {
            self.yellow("[UNAVAILABLE]")
        }
    }
}

fn color_allowed(is_terminal: bool) -> bool {
    color_allowed_with(
        is_terminal,
        std::env::var_os("FORCE_COLOR").as_deref(),
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var("TERM").ok().as_deref(),
    )
}

fn color_allowed_with(
    is_terminal: bool,
    force_color: Option<&std::ffi::OsStr>,
    no_color: Option<&std::ffi::OsStr>,
    term: Option<&str>,
) -> bool {
    if force_color.is_some_and(|v| !v.is_empty() && v != "0") {
        return true;
    }
    if !is_terminal {
        return false;
    }
    if no_color.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    !matches!(term, Some("dumb") | Some(""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn plain_palette_emits_no_ansi_escapes() {
        let p = Palette::plain();
        assert_eq!(p.section("rustychains"), ":: rustychains");
        assert_eq!(p.step("Done"), "==> Done");
        assert_eq!(p.item("entry"), "  -> entry");
        assert_eq!(p.error("boom"), "==> ERROR: boom");
        assert_eq!(p.status_badge(true), "[OK]");
        assert_eq!(p.status_badge(false), "[UNAVAILABLE]");
    }

    #[test]
    fn color_allowed_respects_force_color_and_non_empty_no_color() {
        // FORCE_COLOR wins even when not a terminal
        assert!(color_allowed_with(false, Some(OsStr::new("1")), None, None));
        assert!(color_allowed_with(
            false,
            Some(OsStr::new("1")),
            Some(OsStr::new("1")),
            Some("dumb")
        ));
        // FORCE_COLOR="0" does not force color
        assert!(!color_allowed_with(
            false,
            Some(OsStr::new("0")),
            None,
            None
        ));
        // Empty NO_COLOR does not disable color on a terminal
        assert!(color_allowed_with(
            true,
            None,
            Some(OsStr::new("")),
            Some("xterm-256color")
        ));
        // Non-empty NO_COLOR disables color on a terminal
        assert!(!color_allowed_with(
            true,
            None,
            Some(OsStr::new("1")),
            Some("xterm-256color")
        ));
    }
}
