//! `authproxy tunnel …`: a shortcut to the separate AuthProxy connector.
//!
//! Tunnels are run by `authproxy-connector`, a separate program with its own releases and
//! container image. This CLI stays a control-plane client: `authproxy tunnel <args…>` only finds
//! `authproxy-connector` on `PATH` and hands it the arguments unchanged.
//!
//! - **Precedence:** `tunnel` as the first argument is handled before anything else (global flags,
//!   the manifest, the network), so it can never be shadowed by a manifest-generated command. The
//!   manifest's tunnel operations live under `sites` (`authproxy sites tunnel-get …`).
//! - **Credentials:** the CLI adds nothing to the connector's arguments or environment. Its own
//!   cached session is never passed on, and nothing is ever put in `argv`; the connector
//!   authenticates on its own (for example with `AUTHPROXY_CONNECTOR_KEY` in its environment).
//! - **Lookup:** only absolute `PATH` entries are searched, so an empty entry or `.` can't make
//!   it run a file from the current directory.
//! - **Unix:** the CLI `exec`s the connector, which replaces this process (signals and the exit
//!   status are the connector's own). **Windows:** it runs the connector, waits, and exits with
//!   its exit code.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The connector program's name (without `.exe`).
pub const CONNECTOR_BIN: &str = "authproxy-connector";

/// The always-on connector in Docker, as the dashboard prints it (with placeholders). The key is a
/// connector key from the dashboard, passed in the environment, never on the command line.
pub const DOCKER_EXAMPLE: &str = "docker run -d --restart unless-stopped -e AUTHPROXY_CONNECTOR_KEY=<connector key> ghcr.io/getauthproxy/connector run <org>/<slug> --to http://<service>:3000";

/// Exit code when the connector is not installed (the shell's "command not found").
pub const EXIT_NOT_FOUND: i32 = 127;

/// True when `argv` (without the program name) asks for the tunnel shortcut.
/// The connector (0.3.0) reads only the default sign-in, so a profile asked for here would be
/// ignored silently: refuse it.
pub fn profile_refusal(args: &[String], profile_env: Option<&str>) -> Option<String> {
    let flag = args
        .iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "--profile" || a.starts_with("--profile="));
    let env = profile_env.is_some_and(|p| !p.is_empty() && p != crate::store::DEFAULT_PROFILE);
    (flag || env).then(|| {
        "error: `authproxy tunnel` uses your default sign-in for now (the connector doesn't read profiles yet): \
         remove --profile / unset AUTHPROXY_PROFILE"
            .to_string()
    })
}

pub fn is_tunnel_invocation(argv: &[String]) -> bool {
    argv.first().map(String::as_str) == Some("tunnel")
}

#[cfg(test)]
fn connector_file_name() -> String {
    if cfg!(windows) {
        format!("{CONNECTOR_BIN}.exe")
    } else {
        CONNECTOR_BIN.to_string()
    }
}

/// Find the connector in a `PATH` value. `is_runnable` decides whether a candidate file can be
/// run (injected so tests don't depend on the real file system). Relative entries are skipped.
pub fn find_in_path(
    path_var: Option<&OsStr>,
    is_runnable: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    find_program_in_path(CONNECTOR_BIN, path_var, is_runnable)
}

/// Find any program (`kill` for `authproxy share`) the same way: absolute `PATH` entries only, `.exe` on Windows.
pub fn find_program_in_path(
    program: &str,
    path_var: Option<&OsStr>,
    is_runnable: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let name = if cfg!(windows) {
        format!("{program}.exe")
    } else {
        program.to_string()
    };
    std::env::split_paths(path_var?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(&name))
        .find(|candidate| is_runnable(candidate))
}

/// A regular file that the current user may execute (Unix), or any regular file (Windows).
pub fn is_runnable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// What to print when the connector is not on `PATH`.
pub fn install_help() -> String {
    [
        format!("`authproxy tunnel` runs the AuthProxy connector ({CONNECTOR_BIN}), which was not found on your PATH."),
        String::new(),
        "Tunnels are run by the connector, a separate program. Install it with one of:".to_string(),
        "  brew install getauthproxy/tap/authproxy-connector".to_string(),
        "  curl -fsSL https://github.com/getauthproxy/connector/releases/latest/download/install.sh | sh".to_string(),
        format!("  {DOCKER_EXAMPLE}"),
        String::new(),
        "Windows and other ways to install it: https://authproxy.app/docs/connector".to_string(),
        String::new(),
        format!("Then run `authproxy tunnel …` again, or `{CONNECTOR_BIN} …` directly."),
    ]
    .join("\n")
}

/// Run the tunnel shortcut with the arguments after `tunnel`, and return the exit code to use.
/// On Unix a successful `exec` never returns.
pub fn run(args: &[String], err: &dyn Fn(&str)) -> i32 {
    if let Some(msg) = profile_refusal(args, std::env::var("AUTHPROXY_PROFILE").ok().as_deref()) {
        err(&msg);
        return 2;
    }
    let path_var = std::env::var_os("PATH");
    let Some(connector) = find_in_path(path_var.as_deref(), &is_runnable_file) else {
        err(&install_help());
        return EXIT_NOT_FOUND;
    };
    run_connector(&connector, args, err)
}

#[cfg(unix)]
pub(crate) fn run_connector(connector: &Path, args: &[String], err: &dyn Fn(&str)) -> i32 {
    use std::os::unix::process::CommandExt;
    // `exec` only returns on failure.
    let e = Command::new(connector).args(args).exec();
    err(&format!(
        "error: could not run {}: {e}",
        connector.display()
    ));
    1
}

#[cfg(not(unix))]
pub(crate) fn run_connector(connector: &Path, args: &[String], err: &dyn Fn(&str)) -> i32 {
    match Command::new(connector).args(args).status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => {
            err(&format!(
                "error: could not run {}: {e}",
                connector.display()
            ));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_profile_is_refused_for_the_tunnel() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(profile_refusal(&a(&["run", "acme/x", "--profile", "work"]), None).is_some());
        assert!(profile_refusal(&a(&["run", "--profile=work"]), None).is_some());
        assert!(profile_refusal(&a(&["run", "acme/x"]), Some("work")).is_some());
        assert!(profile_refusal(&a(&["run", "acme/x"]), Some("default")).is_none());
        assert!(profile_refusal(&a(&["run", "acme/x"]), Some("")).is_none());
        assert!(profile_refusal(&a(&["run", "acme/x"]), None).is_none());
        // After `--`, arguments belong to the local app, not to us.
        assert!(profile_refusal(&a(&["run", "--", "--profile"]), None).is_none());
    }

    use super::*;
    use std::ffi::OsString;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn only_a_leading_tunnel_is_the_shortcut() {
        assert!(is_tunnel_invocation(&s(&["tunnel"])));
        assert!(is_tunnel_invocation(&s(&["tunnel", "run", "acme/blog"])));
        assert!(!is_tunnel_invocation(&s(&[])));
        assert!(!is_tunnel_invocation(&s(&["sites", "tunnel-get"])));
        assert!(!is_tunnel_invocation(&s(&["--json", "tunnel"])));
        assert!(!is_tunnel_invocation(&s(&["tunnels"])));
    }

    fn abs(dir: &str) -> PathBuf {
        // An absolute path on every platform.
        std::env::temp_dir().join(dir)
    }

    #[test]
    fn finds_the_first_runnable_match_in_path_order() {
        let a = abs("ap-a");
        let b = abs("ap-b");
        let c = abs("ap-c");
        let path = std::env::join_paths([&a, &b, &c]).unwrap();
        let want_b = b.join(connector_file_name());
        let want_c = c.join(connector_file_name());
        let found = find_in_path(Some(&path), &|p| p == want_b || p == want_c);
        assert_eq!(found, Some(want_b));
    }

    #[test]
    fn skips_relative_and_empty_entries() {
        let mut path = OsString::from(".");
        path.push(if cfg!(windows) { ";" } else { ":" });
        path.push("relative/bin");
        // Even if a file "exists" there, a relative entry is never searched.
        assert_eq!(find_in_path(Some(&path), &|_| true), None);
        assert_eq!(find_in_path(Some(OsStr::new("")), &|_| true), None);
        assert_eq!(find_in_path(None, &|_| true), None);
    }

    #[test]
    fn any_program_is_found_from_absolute_entries_only() {
        let mut path = OsString::from(".");
        path.push(if cfg!(windows) { ";" } else { ":" });
        path.push(abs("ap-k"));
        let want = abs("ap-k").join(if cfg!(windows) { "kill.exe" } else { "kill" });
        // A `kill` in `.` is never chosen, even if "runnable".
        assert_eq!(
            find_program_in_path("kill", Some(&path), &|_| true),
            Some(want)
        );
        assert_eq!(
            find_program_in_path("kill", Some(OsStr::new(".")), &|_| true),
            None
        );
    }

    #[test]
    fn not_found_when_nothing_is_runnable() {
        let path = std::env::join_paths([abs("ap-x")]).unwrap();
        assert_eq!(find_in_path(Some(&path), &|_| false), None);
    }

    #[test]
    fn install_help_names_the_connector_and_both_install_paths() {
        let h = install_help();
        assert!(h.contains("authproxy-connector"));
        assert!(h.contains("ghcr.io/getauthproxy/connector"));
        assert!(h.contains("-e AUTHPROXY_CONNECTOR_KEY=<connector key> "));
        assert!(!h.contains("TUNNEL_KEY"));
        assert!(h.contains("install.sh"));
        assert!(h.contains("brew install getauthproxy/tap/authproxy-connector"));
    }
}
