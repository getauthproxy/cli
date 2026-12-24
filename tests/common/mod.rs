//! Shared by the end-to-end tests: a TLS server with a certificate from a throwaway CA, and the real binary run
//! against it.

// Each test file uses its own part of this, and most of them only run on Linux.
#![allow(dead_code)]

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub const BIN: &str = env!("CARGO_BIN_EXE_authproxy");
pub const REFUSAL: &str = "AUTHPROXY_BUILTIN_CA_ONLY";

pub const PROXY_VARS: [&str; 8] = [
    "https_proxy",
    "HTTPS_PROXY",
    "http_proxy",
    "HTTP_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
];

/// The answer to a request line (`POST /_as/token HTTP/1.1`), given how many times it was seen before.
pub type Reply = fn(&str, usize) -> (u16, &'static str);

/// A TLS server that keeps the request lines it could decrypt, and counts the connections refused by the client.
pub struct Server {
    pub port: u16,
    pub received: Arc<Mutex<Vec<String>>>,
    pub refused: Arc<AtomicUsize>,
}

impl Server {
    /// Every request gets an OAuth error: `login` stops after one, with exit code 3.
    pub fn start(cert: &Path, key: &Path) -> Server {
        Server::start_with(cert, key, |_, _| {
            (400, r#"{"error":"test_server_reached"}"#)
        })
    }

    pub fn start_with(cert: &Path, key: &Path, reply: Reply) -> Server {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_file(cert).unwrap()],
                PrivateKeyDer::from_pem_file(key).unwrap(),
            )
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&received);
        let refused = Arc::new(AtomicUsize::new(0));
        let refusals = Arc::clone(&refused);
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let mut conn = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                let mut sock = sock.unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut sock);
                let mut buf = [0u8; 4096];
                let Ok(n) = tls.read(&mut buf) else {
                    // The client refused the certificate: nothing was received.
                    refusals.fetch_add(1, Ordering::SeqCst);
                    continue;
                };
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let line = request.lines().next().unwrap_or_default().to_string();
                let mut log = log.lock().unwrap();
                let seen = log.iter().filter(|l| **l == line).count();
                let (status, body) = reply(&line, seen);
                log.push(line);
                drop(log);
                let _ = write!(
                    tls,
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                conn.send_close_notify();
                let _ = conn.complete_io(&mut sock);
            }
        });
        Server {
            port,
            received,
            refused,
        }
    }

    /// Run `authproxy login` against this server with only these trust variables set.
    pub fn login(&self, dir: &Path, env: &[(&str, &Path)]) -> Outcome {
        self.run(&["login", "--no-input"], dir, env)
    }

    pub fn run(&self, args: &[&str], dir: &Path, env: &[(&str, &Path)]) -> Outcome {
        self.run_as("127.0.0.1", args, dir, env)
    }

    /// [`Server::run`] with this server under another host name (only a proxy can resolve `authproxy.test`).
    pub fn run_as(&self, host: &str, args: &[&str], dir: &Path, env: &[(&str, &Path)]) -> Outcome {
        let base = format!("https://{host}:{}", self.port);
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .env("AUTHPROXY_CONFIG_DIR", dir.join("config"))
            .env("AUTHPROXY_AS_BASE", &base)
            .env("AUTHPROXY_API_BASE", &base)
            .env("AUTHPROXY_RESOURCE", &base);
        for var in ["SSL_CERT_FILE", "SSL_CERT_DIR", REFUSAL]
            .iter()
            .chain(&PROXY_VARS)
        {
            cmd.env_remove(var);
        }
        cmd.envs(env.iter().copied());
        let out = cmd.output().unwrap();
        let requests = std::mem::take(&mut *self.received.lock().unwrap());
        Outcome {
            refused: self.refused.swap(0, Ordering::SeqCst),
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            requests,
        }
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// The request lines the server received.
    pub requests: Vec<String>,
    /// Connections the client gave up because of the certificate. Counted for sure only when a later one went
    /// through (the client may exit before the server has seen the last refusal).
    pub refused: usize,
}

pub fn test_ca(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("apcli-trust-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/test-ca.sh");
    let out = Command::new(script).arg(&dir).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    dir
}

/// A control plane good enough for `login` (one pending poll), `sites list` and `share`.
pub fn control_plane(line: &str, seen: usize) -> (u16, &'static str) {
    match line.split_whitespace().nth(1).unwrap_or_default() {
        "/_as/register" => (201, r#"{"client_id":"test-client"}"#),
        "/_as/device_authorization" => (
            200,
            r#"{"device_code":"d","user_code":"AAAA-BBBB","verification_uri":"https://127.0.0.1/","interval":1,"expires_in":60}"#,
        ),
        "/_as/token" if seen == 0 => (400, r#"{"error":"authorization_pending"}"#),
        "/_as/token" => (
            200,
            r#"{"access_token":"test-access","refresh_token":"test-refresh","expires_in":3600}"#,
        ),
        "/api/_manifest" => (200, authproxy::fixtures::sample_manifest_str()),
        "/api/acme/sites" => (200, "[]"),
        "/api/orgs" => (200, r#"{"organizations":[{"slug":"acme","name":"Acme"}]}"#),
        "/api/acme/shares" => (
            200,
            r#"{"success":true,"created":true,"ownerEmail":"me@example.com","allow":{"emails":["me@example.com"],"domains":[]},"site":{"slug":"myapp","name":"myapp","url":"https://myapp.example","tunnel":{"status":"never_connected"}}}"#,
        ),
        _ => (404, "{}"),
    }
}
