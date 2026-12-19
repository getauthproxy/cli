//! "A newer authproxy is available" (AuthProxy ADR-071 §4).
//!
//! - **Source:** the control plane's `X-AuthProxy-CLI-Latest` / `-Minimum` headers on any API response this run
//!   already made. No request of its own, nothing to GitHub.
//! - **When:** at the end of the run, on stderr, only when stderr is a terminal, never with `--json`, never in CI,
//!   never for `version` / `update`, and not when `AUTHPROXY_NO_UPDATE_NOTICE` is set to anything but `0` or empty.
//! - **How often:** once a day per (current, latest, minimum), remembered in `update-notice.json` in the config dir.
//!   A new release shows it again the same day. A stamp that can't be read or written never fails the command.
//! - **Wording:** below the minimum is stronger than "a newer version exists". The update command is
//!   `authproxy update`, with what it will run for a Homebrew or cargo install.

use crate::httpcore::header_of;
use crate::json::{self, num_from_i64, Json};
use crate::update::{self, fmt_version, parse_version, Method, Version};
use std::path::Path;

pub const ENV_SILENCE: &str = "AUTHPROXY_NO_UPDATE_NOTICE";
const STAMP_FILE: &str = "update-notice.json";
const DAY_SECS: i64 = 24 * 3600;

/// What the control plane announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Releases {
    pub latest: Version,
    pub minimum: Version,
}

/// Both CLI headers, each a strict `X.Y.Z`, else nothing (a malformed value is never shown).
pub fn releases_from_headers(headers: &[(String, String)]) -> Option<Releases> {
    let latest = parse_version(header_of(headers, "x-authproxy-cli-latest")?.trim())?;
    let minimum = parse_version(header_of(headers, "x-authproxy-cli-minimum")?.trim())?;
    Some(Releases { latest, minimum })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// A newer version exists.
    Outdated,
    /// Below the oldest supported version.
    Unsupported,
}

pub fn assess(current: Version, r: &Releases) -> Option<Level> {
    if current < r.minimum {
        Some(Level::Unsupported)
    } else if current < r.latest {
        Some(Level::Outdated)
    } else {
        None
    }
}

/// The lines to print.
pub fn message(current: Version, r: &Releases, level: Level, method: &Method) -> Vec<String> {
    let how = match method {
        Method::Homebrew => " (runs: brew upgrade getauthproxy/tap/authproxy)".to_string(),
        Method::Cargo => " (runs: cargo install … --force)".to_string(),
        Method::System => String::new(),
        _ => String::new(),
    };
    let command = if *method == Method::System {
        "your package manager".to_string()
    } else {
        format!("authproxy update{how}")
    };
    match level {
        Level::Outdated => vec![format!(
            "A newer authproxy is available: {} → {}. Update with: {command}",
            fmt_version(current),
            fmt_version(r.latest)
        )],
        Level::Unsupported => vec![
            format!(
                "authproxy {} is no longer supported (minimum {}) and may stop working.",
                fmt_version(current),
                fmt_version(r.minimum)
            ),
            format!("Update now with: {command}"),
        ],
    }
}

/// Whether a notice for (current, latest, minimum) is due, given the stamp file's contents.
pub fn due(stamp: Option<&str>, now_s: i64, current: Version, r: &Releases) -> bool {
    let Some(text) = stamp else { return true };
    let Ok(j) = json::parse(text) else {
        return true;
    };
    let same =
        |k: &str, v: Version| j.get(k).and_then(Json::as_str) == Some(fmt_version(v).as_str());
    let shown = j.get("shownAt").and_then(Json::as_i64).unwrap_or(0);
    !(same("current", current) && same("latest", r.latest) && same("minimum", r.minimum))
        || now_s.saturating_sub(shown) >= DAY_SECS
        || shown > now_s
}

pub fn stamp_json(now_s: i64, current: Version, r: &Releases) -> String {
    Json::Obj(vec![
        ("shownAt".into(), num_from_i64(now_s)),
        ("current".into(), Json::Str(fmt_version(current))),
        ("latest".into(), Json::Str(fmt_version(r.latest))),
        ("minimum".into(), Json::Str(fmt_version(r.minimum))),
    ])
    .to_compact()
}

/// Whether this run may show a notice at all.
pub struct Gate<'a> {
    pub stderr_tty: bool,
    pub json: bool,
    pub command: Option<&'a str>,
    pub env: &'a dyn Fn(&str) -> Option<String>,
}

impl Gate<'_> {
    pub fn allows(&self) -> bool {
        let silenced = (self.env)(ENV_SILENCE).is_some_and(|v| !v.is_empty() && v != "0");
        self.stderr_tty
            && !self.json
            && !silenced
            && !crate::term::is_ci((self.env)("CI").as_deref())
            && !matches!(self.command, Some("version" | "update"))
    }
}

/// Print the notice if one is due, and remember it. `config_dir` holds the stamp; `exe` is this binary's resolved
/// path (for the update command's wording).
pub fn maybe_show(
    releases: Option<Releases>,
    current: &str,
    gate: &Gate,
    now_s: i64,
    config_dir: &Path,
    exe: Option<&Path>,
    err: &dyn Fn(&str),
) {
    let (Some(r), Some(current)) = (releases, parse_version(current)) else {
        return;
    };
    let Some(level) = assess(current, &r) else {
        return;
    };
    if !gate.allows() {
        return;
    }
    let path = config_dir.join(STAMP_FILE);
    let stamp = std::fs::read_to_string(&path).ok();
    if !due(stamp.as_deref(), now_s, current, &r) {
        return;
    }
    let method = exe
        .map(|e| update::detect_method(e, gate.env))
        .unwrap_or(Method::Unmanaged);
    for line in message(current, &r, level, &method) {
        err(&line);
    }
    if std::fs::create_dir_all(config_dir).is_ok() {
        let _ = crate::store::write_private_file(&path, &stamp_json(now_s, current, &r));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }
    const R: Releases = Releases {
        latest: (0, 6, 0),
        minimum: (0, 4, 0),
    };

    #[test]
    fn headers_must_both_be_strict_versions() {
        let ok = h(&[
            ("X-AuthProxy-CLI-Latest", "0.6.0"),
            ("x-authproxy-cli-minimum", "0.4.0"),
        ]);
        assert_eq!(releases_from_headers(&ok), Some(R));
        assert_eq!(
            releases_from_headers(&h(&[("X-AuthProxy-CLI-Latest", "0.6.0")])),
            None
        );
        let bad = h(&[
            ("X-AuthProxy-CLI-Latest", "0.6.0\x1b[31m"),
            ("X-AuthProxy-CLI-Minimum", "0.4.0"),
        ]);
        assert_eq!(releases_from_headers(&bad), None);
    }

    #[test]
    fn levels_and_wording() {
        assert_eq!(assess((0, 6, 0), &R), None);
        assert_eq!(assess((0, 7, 0), &R), None);
        assert_eq!(assess((0, 5, 0), &R), Some(Level::Outdated));
        assert_eq!(assess((0, 3, 9), &R), Some(Level::Unsupported));
        assert_eq!(
            message((0, 5, 0), &R, Level::Outdated, &Method::Unmanaged),
            ["A newer authproxy is available: 0.5.0 → 0.6.0. Update with: authproxy update"]
        );
        assert_eq!(
            message((0, 3, 0), &R, Level::Unsupported, &Method::Homebrew),
            [
                "authproxy 0.3.0 is no longer supported (minimum 0.4.0) and may stop working.",
                "Update now with: authproxy update (runs: brew upgrade getauthproxy/tap/authproxy)"
            ]
        );
    }

    #[test]
    fn once_a_day_per_version_triple() {
        let now = 1_800_000_000;
        assert!(due(None, now, (0, 5, 0), &R));
        assert!(due(Some("not json"), now, (0, 5, 0), &R));
        let s = stamp_json(now - 3600, (0, 5, 0), &R);
        assert!(!due(Some(&s), now, (0, 5, 0), &R), "shown an hour ago");
        assert!(due(Some(&s), now + DAY_SECS, (0, 5, 0), &R), "a day later");
        let newer = Releases {
            latest: (0, 7, 0),
            ..R
        };
        assert!(
            due(Some(&s), now, (0, 5, 0), &newer),
            "a new release shows it again"
        );
        assert!(
            due(Some(&s), now, (0, 5, 1), &R),
            "another current version too"
        );
        assert!(
            due(
                Some(&stamp_json(now + 999, (0, 5, 0), &R)),
                now,
                (0, 5, 0),
                &R
            ),
            "a stamp from the future"
        );
    }

    #[test]
    fn the_gate() {
        let none = |_: &str| None;
        let base = Gate {
            stderr_tty: true,
            json: false,
            command: Some("sites"),
            env: &none,
        };
        assert!(base.allows());
        assert!(!Gate {
            stderr_tty: false,
            ..base
        }
        .allows());
        assert!(!Gate { json: true, ..base }.allows());
        assert!(!Gate {
            command: Some("update"),
            ..base
        }
        .allows());
        assert!(!Gate {
            command: Some("version"),
            ..base
        }
        .allows());
        let silenced = |k: &str| (k == ENV_SILENCE).then(|| "1".to_string());
        assert!(!Gate {
            env: &silenced,
            ..base
        }
        .allows());
        let zero = |k: &str| (k == ENV_SILENCE).then(|| "0".to_string());
        assert!(Gate { env: &zero, ..base }.allows());
        let ci = |k: &str| (k == "CI").then(|| "true".to_string());
        assert!(!Gate { env: &ci, ..base }.allows());
    }

    #[test]
    fn maybe_show_prints_once_and_writes_the_stamp() {
        let _g = crate::testutil::env_lock();
        crate::testutil::with_temp_config_dir(|dir| {
            let lines = RefCell::new(Vec::<String>::new());
            let err = |s: &str| lines.borrow_mut().push(s.to_string());
            let none = |_: &str| None;
            let gate = Gate {
                stderr_tty: true,
                json: false,
                command: Some("sites"),
                env: &none,
            };
            let now = 1_800_000_000;
            maybe_show(Some(R), "0.5.0", &gate, now, dir, None, &err);
            assert_eq!(lines.borrow().len(), 1);
            maybe_show(Some(R), "0.5.0", &gate, now + 60, dir, None, &err);
            assert_eq!(lines.borrow().len(), 1, "not twice in a day");
            maybe_show(Some(R), "0.6.0", &gate, now + 60, dir, None, &err);
            assert_eq!(lines.borrow().len(), 1, "nothing when current");
            maybe_show(None, "0.5.0", &gate, now + DAY_SECS, dir, None, &err);
            assert_eq!(lines.borrow().len(), 1, "nothing without headers");
            maybe_show(Some(R), "0.5.0-dev", &gate, now + DAY_SECS, dir, None, &err);
            assert_eq!(lines.borrow().len(), 1, "nothing for a dev build");
        });
    }
}
