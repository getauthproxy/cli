//! End-to-end tests of `authproxy tunnel …` against the real binary, on every CI OS.
//!
//! The "connector" is a copy of the `authproxy` binary itself, named `authproxy-connector`
//! and put alone on `PATH`: whatever it prints or returns came through the shortcut.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_authproxy");

fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

fn scratch_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("apcli-tunnel-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding only a fake connector (a copy of this binary).
fn dir_with_fake_connector(tag: &str) -> PathBuf {
    let dir = scratch_dir(tag);
    std::fs::copy(BIN, dir.join(exe("authproxy-connector"))).unwrap();
    dir
}

/// Run `authproxy <args>` with `PATH` set to `path_dir` only, and no AuthProxy session around.
/// Each test passes its own tag: tests run in parallel, so they must not share directories.
fn run(path_dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let tag = path_dir.file_name().unwrap().to_string_lossy().into_owned();
    let config = scratch_dir(&format!("{tag}-config"));
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env("PATH", path_dir)
        .env("AUTHPROXY_CONFIG_DIR", &config)
        .env_remove("AUTHPROXY_AS_BASE")
        .env_remove("AUTHPROXY_API_BASE")
        .env_remove("AUTHPROXY_RESOURCE");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    let _ = std::fs::remove_dir_all(&config);
    out
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn forwards_arguments_and_output_to_the_connector() {
    let dir = dir_with_fake_connector("fwd");
    let out = run(&dir, &["tunnel", "--version"], &[]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    // The copy printed its own version: the arguments reached it unchanged.
    assert!(
        text(&out.stdout).starts_with("authproxy "),
        "stdout: {}",
        text(&out.stdout)
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn propagates_the_connector_exit_code() {
    let dir = dir_with_fake_connector("exit");
    // The fake connector refuses this origin override at startup and exits 1. The CLI itself
    // must not read it: `tunnel` is handled before any configuration is loaded.
    let out = run(
        &dir,
        &["tunnel", "help"],
        &[("AUTHPROXY_AS_BASE", "ftp://not-an-origin")],
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("fatal"),
        "stderr: {}",
        text(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn prints_install_help_and_exits_127_without_a_connector() {
    let empty = scratch_dir("empty");
    let out = run(&empty, &["tunnel", "run", "acme/blog"], &[]);
    assert_eq!(out.status.code(), Some(127));
    let err = text(&out.stderr);
    assert!(err.contains("authproxy-connector"), "stderr: {err}");
    assert!(
        err.contains("ghcr.io/getauthproxy/connector"),
        "stderr: {err}"
    );
    assert!(err.contains("AUTHPROXY_CONNECTOR_KEY="), "stderr: {err}");
    assert!(text(&out.stdout).is_empty());
    let _ = std::fs::remove_dir_all(empty);
}

#[test]
fn tunnel_must_be_the_first_argument() {
    // Anything else goes through the normal command path (here: the global --version flag).
    let dir = dir_with_fake_connector("order");
    let out = run(&dir, &["--version", "tunnel"], &[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).starts_with("authproxy "));
    let _ = std::fs::remove_dir_all(dir);
}
