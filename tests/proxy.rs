//! The real binary behind an HTTP proxy: a fake one that maps `authproxy.test`, a name nothing else resolves, to a local
//! TLS server. The test CA needs the `openssl` command: Linux only.
#![cfg(target_os = "linux")]

mod common;

use common::{control_plane, test_ca, Outcome, Server, BIN, PROXY_VARS};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

// Made up, and joined at run time so that no literal URL holds credentials.
const USER: &str = "jo";
const PASSWORD: &str = "s3same";
/// `jo:s3same` in base64.
const BASIC: &str = "Basic am86czNzYW1l";

/// An HTTP proxy that knows only `authproxy.test`, and keeps each request head it received.
struct Proxy {
    address: String,
    heads: Arc<Mutex<Vec<String>>>,
}

impl Proxy {
    /// `answer` is sent instead of opening a tunnel, when there is one.
    fn start(answer: Option<&'static str>) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&heads);
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let mut sock = sock.unwrap();
                let mut head = String::new();
                let mut reader = BufReader::new(sock.try_clone().unwrap());
                while !head.ends_with("\r\n\r\n") && reader.read_line(&mut head).unwrap() > 0 {}
                let port = head
                    .strip_prefix("CONNECT authproxy.test:")
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|port| port.parse::<u16>().ok());
                log.lock().unwrap().push(head);
                let (Some(port), None) = (port, answer) else {
                    let _ = sock.write_all(answer.unwrap_or("HTTP/1.1 502 No\r\n\r\n").as_bytes());
                    continue;
                };
                let server = TcpStream::connect(("127.0.0.1", port)).unwrap();
                sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .unwrap();
                for (mut from, mut to) in [
                    (sock.try_clone().unwrap(), server.try_clone().unwrap()),
                    (server, sock),
                ] {
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut from, &mut to);
                        let _ = to.shutdown(std::net::Shutdown::Write);
                    });
                }
            }
        });
        Proxy { address, heads }
    }

    fn url(&self) -> String {
        ["http://", USER, ":", PASSWORD, "@", &self.address].concat()
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.heads.lock().unwrap())
    }
}

/// No output may hold the password, plain or encoded.
#[track_caller]
fn assert_no_secret(out: &Outcome) {
    for text in [&out.stdout, &out.stderr] {
        assert!(!text.contains(PASSWORD), "{out:?}");
        assert!(!text.contains(&BASIC["Basic ".len()..]), "{out:?}");
    }
}

#[test]
fn sign_in_and_api_calls_go_through_the_proxy() {
    let dir = test_ca("proxy-run");
    let server = Server::start_with(&dir.join("leaf.pem"), &dir.join("leaf.key"), control_plane);
    let proxy = Proxy::start(None);
    let ca = dir.join("ca.pem");
    let url = proxy.url();
    let env = [
        ("SSL_CERT_FILE", ca.as_path()),
        ("HTTPS_PROXY", Path::new(&url)),
    ];

    let login = server.run_as("authproxy.test", &["login", "--verbose"], &dir, &env);
    assert_eq!(login.code, Some(0), "{login:?}");
    assert_eq!(login.requests.len(), 4, "{login:?}");
    assert_no_secret(&login);

    let list = ["sites", "list", "--org", "acme", "--verbose"];
    let list = server.run_as("authproxy.test", &list, &dir, &env);
    assert_eq!(list.code, Some(0), "{list:?}");
    assert_eq!(list.requests.len(), 2, "{list:?}");
    assert_no_secret(&list);

    // One tunnel per request, plus the first of each run, tried with the built-in roots alone. The proxy saw nothing
    // but `CONNECT` and its own headers.
    let heads = proxy.take();
    assert_eq!(heads.len(), 4 + 1 + 2 + 1);
    for head in heads {
        let target = format!("authproxy.test:{}", server.port);
        assert!(
            head.starts_with(&format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n")),
            "{head}"
        );
        assert!(head.contains(&format!("Proxy-Authorization: {BASIC}\r\n")));
        assert!(head.contains("User-Agent: authproxy-cli/"), "{head}");
        assert_eq!(head.lines().count(), 5, "{head}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_certificate_is_still_checked_behind_the_proxy() {
    let dir = test_ca("proxy-cert");
    let server = Server::start(&dir.join("leaf.pem"), &dir.join("leaf.key"));
    let proxy = Proxy::start(None);
    let env = [("HTTPS_PROXY", Path::new(&proxy.address))];
    let out = server.run_as("authproxy.test", &["login"], &dir, &env);
    assert_eq!(out.code, Some(1), "{out:?}");
    assert!(out.requests.is_empty(), "{out:?}");
    assert!(
        out.stderr
            .contains("the certificate received for authproxy.test is signed by an authority"),
        "{out:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn no_proxy_and_loopback_connect_directly() {
    let dir = test_ca("proxy-none");
    let server = Server::start(&dir.join("leaf.pem"), &dir.join("leaf.key"));
    let proxy = Proxy::start(None);
    let ca = dir.join("ca.pem");
    // The server is on 127.0.0.1: reached without the proxy, whatever the variables say.
    let mut env: Vec<(&str, &Path)> = PROXY_VARS
        .iter()
        .map(|v| (*v, Path::new(&proxy.address)))
        .collect();
    env.extend([
        ("no_proxy", Path::new("")),
        ("NO_PROXY", Path::new("")),
        ("SSL_CERT_FILE", &ca),
    ]);
    let out = server.run_as("127.0.0.1", &["login"], &dir, &env);
    assert_eq!(out.requests.len(), 1, "{out:?}");
    // A name of the list: the proxy isn't asked, so it can't be resolved.
    env.push(("NO_PROXY", Path::new("other.test, .test:1, authproxy.test")));
    let out = server.run_as("authproxy.test", &["login"], &dir, &env);
    assert_eq!(out.code, Some(1), "{out:?}");
    assert!(out.requests.is_empty(), "{out:?}");
    assert!(proxy.take().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_setting_that_cannot_be_used_is_said_twice_and_never_shown() {
    let dir = test_ca("proxy-bad");
    let server = Server::start(&dir.join("leaf.pem"), &dir.join("leaf.key"));
    let url = ["socks5://", USER, ":", PASSWORD, "@127.0.0.1:1"].concat();
    let env = [("ALL_PROXY", Path::new(&url))];
    let out = server.run_as("authproxy.test", &["login"], &dir, &env);
    assert_eq!(out.code, Some(1), "{out:?}");
    assert_no_secret(&out);
    let lines: Vec<&str> = out.stderr.lines().collect();
    assert_eq!(
        lines[0],
        "warning: ALL_PROXY is ignored, connecting without a proxy: only http:// proxies are supported"
    );
    let error = lines.last().unwrap();
    assert!(error.starts_with("error: "), "{out:?}");
    // Nothing is said where nothing connects.
    for args in [&["--version"][..], &["-v"], &["share", "--help"], &["help"]] {
        let quiet = server.run_as("authproxy.test", args, &dir, &env);
        assert!(!quiet.stderr.contains("ALL_PROXY"), "{args:?}: {quiet:?}");
    }
    assert!(
        error.ends_with("(ALL_PROXY is set but was ignored: only http:// proxies are supported)"),
        "{out:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// `share` creates the site through the proxy, then hands the local target to the connector untouched. Neither the
/// proxy nor the app hears of the other.
#[test]
fn the_local_app_of_share_never_goes_through_the_proxy() {
    use std::os::unix::fs::PermissionsExt;
    let dir = test_ca("proxy-share");
    let server = Server::start_with(&dir.join("leaf.pem"), &dir.join("leaf.key"), control_plane);
    let proxy = Proxy::start(None);
    let bin = dir.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let connector = bin.join("authproxy-connector");
    std::fs::write(&connector, "#!/bin/sh\necho \"connector: $*\"\n").unwrap();
    std::fs::set_permissions(&connector, std::fs::Permissions::from_mode(0o755)).unwrap();
    let app = TcpListener::bind("127.0.0.1:0").unwrap();
    app.set_nonblocking(true).unwrap();
    let app_port = app.local_addr().unwrap().port().to_string();

    let ca = dir.join("ca.pem");
    let url = proxy.url();
    let mut env: Vec<(&str, &Path)> = PROXY_VARS.iter().map(|v| (*v, Path::new(&url))).collect();
    env.extend([
        ("no_proxy", Path::new("")),
        ("NO_PROXY", Path::new("")),
        ("SSL_CERT_FILE", &ca),
        ("PATH", &bin),
    ]);
    let login = server.run_as("authproxy.test", &["login"], &dir, &env);
    assert_eq!(login.code, Some(0), "{login:?}");
    let share = ["share", &app_port, "--name", "myapp"];
    let share = server.run_as("authproxy.test", &share, &dir, &env);
    assert_eq!(share.code, Some(0), "{share:?}");
    assert!(
        share.stdout.contains(&format!(
            "connector: run acme/myapp --to http://localhost:{app_port}"
        )),
        "{share:?}"
    );
    assert!(share
        .requests
        .contains(&"POST /api/acme/shares HTTP/1.1".to_string()));
    assert_no_secret(&share);
    let heads = proxy.take();
    assert!(!heads.is_empty());
    for head in heads {
        assert!(head.starts_with("CONNECT authproxy.test:"), "{head}");
    }
    assert!(app.accept().is_err(), "the CLI connected to the app");
    let _ = std::fs::remove_dir_all(dir);
}

/// `update` asks for GitHub through the proxy, and a refusal says what to do.
#[test]
fn update_goes_through_the_proxy() {
    for (answer, words) in [
        (
            "HTTP/1.1 403 Forbidden\r\n\r\n",
            ["doesn't allow github.com:443", "network team"],
        ),
        (
            "HTTP/1.1 407 No\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\r\n",
            ["refused the user name or password", "HTTPS_PROXY"],
        ),
    ] {
        let proxy = Proxy::start(Some(answer));
        let mut cmd = Command::new(BIN);
        cmd.args(["update", "--check", "--no-connector"]);
        for var in PROXY_VARS {
            cmd.env_remove(var);
        }
        let out = cmd.env("HTTPS_PROXY", proxy.url()).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        for word in words {
            assert!(stderr.contains(word), "no {word:?} in {stderr}");
        }
        assert!(!stderr.contains(PASSWORD), "{stderr}");
        let heads = proxy.take();
        assert_eq!(heads.len(), 1);
        assert!(heads[0].starts_with("CONNECT github.com:443 HTTP/1.1\r\n"));
    }
}
