//! What the terminal can do: whether we may prompt, whether to style output, and how wide to
//! wrap. Detected once in `main` and injected through `cli::Deps`, so tests pin it.
//!
//! - **Prompts** only when stdin and stderr are terminals, `--no-input` was not given and `CI`
//!   is not set: scripts and agents never block on a question.
//! - **Style** (bold headings, dim summaries) only when stdout is a terminal, `NO_COLOR` is unset
//!   or empty (<https://no-color.org>) and `TERM` is not `dumb`. Piped output is plain text.
//! - **Width** comes from `COLUMNS`, then `stty size` on the controlling terminal (Unix), then 80.
//!   The crate forbids `unsafe`, so there is no `ioctl`.

use std::io::IsTerminal;

/// Fallback width when the terminal's is unknown.
pub const DEFAULT_WIDTH: usize = 80;
/// Narrowest width we lay out for (narrower terminals just wrap more).
const MIN_WIDTH: usize = 40;

#[derive(Debug, Clone, Copy)]
pub struct Term {
    /// May ask the user a question on stderr and read the answer from stdin.
    pub interactive: bool,
    /// Stdout is a terminal (a human is reading what we print).
    pub stdout_tty: bool,
    /// Stderr is a terminal (the update notice, ADR-071 §4, is shown only then).
    pub stderr_tty: bool,
    /// Style stdout with ANSI bold / dim.
    pub color: bool,
    /// Columns to wrap stdout at.
    pub width: usize,
}

impl Term {
    /// Plain output, no prompts: what scripts and tests get.
    pub fn plain(width: usize) -> Term {
        Term {
            interactive: false,
            stdout_tty: false,
            stderr_tty: false,
            color: false,
            width: width.max(MIN_WIDTH),
        }
    }

    /// Detect from the real process environment. `no_input` is `--no-input`.
    pub fn detect(no_input: bool) -> Term {
        let stdout_tty = std::io::stdout().is_terminal();
        let interactive = !no_input
            && !is_ci(std::env::var("CI").ok().as_deref())
            && std::io::stdin().is_terminal()
            && std::io::stderr().is_terminal();
        let color = stdout_tty
            && color_allowed(
                std::env::var_os("NO_COLOR")
                    .as_deref()
                    .map(|v| !v.is_empty()),
                std::env::var("TERM").ok().as_deref(),
            );
        Term {
            interactive,
            stdout_tty,
            stderr_tty: std::io::stderr().is_terminal(),
            color,
            width: detect_width(stdout_tty),
        }
    }

    pub fn bold(&self, s: &str) -> String {
        if self.color {
            format!("\u{1b}[1m{s}\u{1b}[0m")
        } else {
            s.to_string()
        }
    }

    pub fn dim(&self, s: &str) -> String {
        if self.color && !s.is_empty() {
            format!("\u{1b}[2m{s}\u{1b}[0m")
        } else {
            s.to_string()
        }
    }
}

/// `CI` set to anything but empty, `0` or `false` means a CI runner.
pub fn is_ci(ci: Option<&str>) -> bool {
    match ci {
        None => false,
        Some(v) => {
            let v = v.trim().to_ascii_lowercase();
            !(v.is_empty() || v == "0" || v == "false")
        }
    }
}

/// `no_color` is `Some(true)` when `NO_COLOR` is set to a non-empty value.
pub fn color_allowed(no_color: Option<bool>, term: Option<&str>) -> bool {
    no_color != Some(true) && term != Some("dumb")
}

/// Parse a `COLUMNS`-style value.
pub fn parse_width(raw: Option<&str>) -> Option<usize> {
    raw?.trim().parse::<usize>().ok().filter(|w| *w > 0)
}

fn detect_width(stdout_tty: bool) -> usize {
    if let Some(w) = parse_width(std::env::var("COLUMNS").ok().as_deref()) {
        return w.max(MIN_WIDTH);
    }
    if stdout_tty {
        if let Some(w) = stty_width() {
            return w.max(MIN_WIDTH);
        }
    }
    DEFAULT_WIDTH
}

/// `stty size` against the controlling terminal prints `"<rows> <cols>"`.
#[cfg(unix)]
fn stty_width() -> Option<usize> {
    let tty = std::fs::File::open("/dev/tty").ok()?;
    let out = std::process::Command::new("stty")
        .arg("size")
        .stdin(tty)
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    parse_width(text.split_whitespace().nth(1))
}

#[cfg(not(unix))]
fn stty_width() -> Option<usize> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ci_detection() {
        assert!(!is_ci(None));
        assert!(!is_ci(Some("")));
        assert!(!is_ci(Some("false")));
        assert!(!is_ci(Some("0")));
        assert!(is_ci(Some("true")));
        assert!(is_ci(Some("1")));
    }

    #[test]
    fn no_color_and_dumb_terminals_disable_style() {
        assert!(color_allowed(None, Some("xterm-256color")));
        assert!(color_allowed(Some(false), None));
        assert!(!color_allowed(Some(true), Some("xterm")));
        assert!(!color_allowed(None, Some("dumb")));
    }

    #[test]
    fn width_parsing() {
        assert_eq!(parse_width(Some("120")), Some(120));
        assert_eq!(parse_width(Some(" 90\n")), Some(90));
        assert_eq!(parse_width(Some("0")), None);
        assert_eq!(parse_width(Some("wide")), None);
        assert_eq!(parse_width(None), None);
    }

    #[test]
    fn plain_never_styles() {
        let t = Term::plain(10);
        assert_eq!(t.bold("x"), "x");
        assert_eq!(t.dim("x"), "x");
        assert_eq!(t.width, MIN_WIDTH);
        let c = Term {
            color: true,
            ..Term::plain(80)
        };
        assert_eq!(c.bold("x"), "\u{1b}[1mx\u{1b}[0m");
    }
}
