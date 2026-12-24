//! Which certificate authorities the real binary accepts, against a local TLS server whose certificate comes from a
//! throwaway CA (`scripts/test-ca.sh`), like on a network that re-signs TLS.
//!
//! The CA is made with the `openssl` command, so these run on Linux. `system_store_is_accepted` changes the machine's
//! trust store and is ignored by default: CI installs the CA on Linux, macOS and Windows, then runs it.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

const BIN: &str = env!("CARGO_BIN_EXE_authproxy");
const REFUSAL: &str = "AUTHPROXY_BUILTIN_CA_ONLY";

/// A TLS server that answers every request with an OAuth error, and keeps what it could decrypt.
struct Server {
    port: u16,
    received: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start(cert: &Path, key: &Path) -> Server {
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
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let mut conn = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                let mut sock = sock.unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut sock);
                let mut buf = [0u8; 4096];
                // An error here is the client refusing the certificate: nothing was received.
                if let Ok(n) = tls.read(&mut buf) {
                    log.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                    let body = r#"{"error":"test_server_reached"}"#;
                    let _ = write!(
                        tls,
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    conn.send_close_notify();
                    let _ = conn.complete_io(&mut sock);
                }
            }
        });
        Server { port, received }
    }

    /// Run `authproxy login` against this server with only these trust variables set.
    fn login(&self, dir: &Path, env: &[(&str, &Path)]) -> Outcome {
        let base = format!("https://127.0.0.1:{}", self.port);
        let mut cmd = Command::new(BIN);
        cmd.args(["login", "--no-input"])
            .env("AUTHPROXY_CONFIG_DIR", dir.join("config"))
            .env("AUTHPROXY_AS_BASE", &base)
            .env("AUTHPROXY_API_BASE", &base)
            .env("AUTHPROXY_RESOURCE", &base);
        for var in ["SSL_CERT_FILE", "SSL_CERT_DIR", REFUSAL] {
            cmd.env_remove(var);
        }
        cmd.envs(env.iter().copied());
        let out = cmd.output().unwrap();
        let requests = std::mem::take(&mut *self.received.lock().unwrap());
        Outcome {
            code: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            requests,
        }
    }
}

#[derive(Debug)]
struct Outcome {
    code: Option<i32>,
    stderr: String,
    requests: Vec<String>,
}

impl Outcome {
    #[track_caller]
    fn assert_reached(&self) {
        assert_eq!(self.requests.len(), 1, "{self:?}");
        assert!(self.requests[0].starts_with("POST /_as/register"));
        assert_eq!(self.code, Some(3), "{self:?}");
    }

    /// Refused before any request byte was sent, with an error of two lines that holds each of `words`.
    #[track_caller]
    fn assert_refused(&self, words: &[&str]) {
        assert!(self.requests.is_empty(), "{self:?}");
        assert_eq!(self.code, Some(1), "{self:?}");
        let lines: Vec<&str> = self
            .stderr
            .lines()
            .skip_while(|l| l.starts_with("warning: using overridden origins"))
            .collect();
        assert_eq!(lines.len(), 2, "{self:?}");
        assert!(
            lines[0].starts_with("error: the certificate received for 127.0.0.1"),
            "{self:?}"
        );
        for word in words {
            assert!(self.stderr.contains(word), "no {word:?} in {self:?}");
        }
    }
}

#[cfg(target_os = "linux")]
fn test_ca(tag: &str) -> PathBuf {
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

#[cfg(target_os = "linux")]
#[test]
fn an_unknown_ca_is_refused_with_the_cause_and_the_fix() {
    let dir = test_ca("unknown");
    let server = Server::start(&dir.join("leaf.pem"), &dir.join("leaf.key"));
    let out = server.login(&dir, &[]);
    out.assert_refused(&["company proxy", "SSL_CERT_FILE", "trust store"]);
    assert!(!out.stderr.contains("UnknownIssuer"), "{out:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
#[test]
fn ssl_cert_file_and_ssl_cert_dir_are_accepted() {
    let dir = test_ca("accepted");
    let server = Server::start(&dir.join("leaf.pem"), &dir.join("leaf.key"));
    let ca = dir.join("ca.pem");
    let ca_dir = dir.join("cas");
    std::fs::create_dir(&ca_dir).unwrap();
    std::fs::copy(&ca, ca_dir.join("company.pem")).unwrap();
    server
        .login(&dir, &[("SSL_CERT_FILE", &ca)])
        .assert_reached();
    server
        .login(&dir, &[("SSL_CERT_DIR", &ca_dir)])
        .assert_reached();
    // A broken file next to a good directory doesn't get in the way.
    server
        .login(
            &dir,
            &[
                ("SSL_CERT_FILE", &dir.join("missing.pem")),
                ("SSL_CERT_DIR", &ca_dir),
            ],
        )
        .assert_reached();
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
#[test]
fn a_broken_ssl_cert_file_is_named() {
    let dir = test_ca("broken");
    let server = Server::start(&dir.join("leaf.pem"), &dir.join("leaf.key"));

    let missing = dir.join("missing.pem");
    server
        .login(&dir, &[("SSL_CERT_FILE", &missing)])
        .assert_refused(&["SSL_CERT_FILE", missing.to_str().unwrap(), "can't be read"]);

    let not_pem = dir.join("not-a-certificate.pem");
    std::fs::write(&not_pem, "hello").unwrap();
    server
        .login(&dir, &[("SSL_CERT_FILE", &not_pem)])
        .assert_refused(&[
            "SSL_CERT_FILE",
            not_pem.to_str().unwrap(),
            "no valid PEM certificate",
        ]);

    // Readable, but another authority's.
    let other = test_ca("broken-other");
    let other_ca = other.join("ca.pem");
    server
        .login(&dir, &[("SSL_CERT_FILE", &other_ca)])
        .assert_refused(&["not in SSL_CERT_FILE", other_ca.to_str().unwrap()]);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(other);
}

#[cfg(target_os = "linux")]
#[test]
fn the_refusal_variable_trusts_the_built_in_roots_only() {
    let dir = test_ca("refusal");
    let server = Server::start(&dir.join("leaf.pem"), &dir.join("leaf.key"));
    let ca = dir.join("ca.pem");
    server
        .login(&dir, &[("SSL_CERT_FILE", &ca), (REFUSAL, Path::new("1"))])
        .assert_refused(&[REFUSAL, "unset it"]);
    // `0` means off.
    server
        .login(&dir, &[("SSL_CERT_FILE", &ca), (REFUSAL, Path::new("0"))])
        .assert_reached();
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
#[test]
fn a_trusted_ca_does_not_excuse_an_expired_certificate() {
    let dir = test_ca("expired");
    let server = Server::start(&dir.join("expired.pem"), &dir.join("leaf.key"));
    server
        .login(&dir, &[("SSL_CERT_FILE", &dir.join("ca.pem"))])
        .assert_refused(&["expired", "date and time"]);
    let _ = std::fs::remove_dir_all(dir);
}

/// Needs the CA of `$TEST_CA_DIR` (made by `scripts/test-ca.sh`) in this machine's trust store; see `ci.yml`.
#[test]
#[ignore]
fn system_store_is_accepted() {
    let dir = PathBuf::from(std::env::var_os("TEST_CA_DIR").expect("TEST_CA_DIR"));
    let server = Server::start(&dir.join("leaf.pem"), &dir.join("leaf.key"));
    server.login(&dir, &[]).assert_reached();
    server
        .login(&dir, &[(REFUSAL, Path::new("1"))])
        .assert_refused(&[REFUSAL]);
}

/// The other half of the check above: before the CA is installed, the same server is refused.
#[test]
#[ignore]
fn system_store_without_the_ca_refuses() {
    let dir = PathBuf::from(std::env::var_os("TEST_CA_DIR").expect("TEST_CA_DIR"));
    let server = Server::start(&dir.join("leaf.pem"), &dir.join("leaf.key"));
    server.login(&dir, &[]).assert_refused(&["trust store"]);
}
