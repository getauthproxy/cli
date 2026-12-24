//! Which certificate authorities the CLI trusts, and what it says when that isn't enough.
//!
//! 1. Mozilla's roots, compiled into the binary (`webpki-roots`), are always trusted and always tried first.
//! 2. Only when they refuse a server's certificate does the CLI read more roots, and connects again with both sets:
//!    the files named by `SSL_CERT_FILE` / `SSL_CERT_DIR` when one is set, else the operating system's trust store.
//!    This is what makes the CLI work behind a company proxy that re-signs TLS. On any other network nothing is read,
//!    so there is no start-up cost and no keychain access.
//! 3. `AUTHPROXY_BUILTIN_CA_ONLY=1` stops at step 1. So does `authproxy update`, always: a program and its checksums come
//!    over the same connection, so a proxy that is trusted could replace both.
//!
//! Every connection is verified by rustls's own verifier; nothing here (and no option) turns verification off.

use rustls::pki_types::CertificateDer;
use rustls::{CertificateError, ClientConfig, RootCertStore};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Set (to anything but empty, `0` or `false`): trust the built-in roots and nothing else.
pub const ENV_BUILTIN_ONLY: &str = "AUTHPROXY_BUILTIN_CA_ONLY";
const ENV_CERT_FILE: &str = "SSL_CERT_FILE";
const ENV_CERT_DIR: &str = "SSL_CERT_DIR";

/// A server certificate the CLI refused. Its text names the likely cause and the fix.
#[derive(Debug)]
pub struct Untrusted(String);

impl fmt::Display for Untrusted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Untrusted {}

/// True for the errors made by [`explain`]: trying again won't help.
pub fn is_untrusted(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<Untrusted>())
}

/// `AUTHPROXY_BUILTIN_CA_ONLY` is set. A value that isn't UTF-8 counts as set.
pub fn builtin_only() -> bool {
    is_on(std::env::var_os(ENV_BUILTIN_ONLY).as_deref())
}

fn is_on(value: Option<&OsStr>) -> bool {
    value.is_some_and(|v| match v.to_str() {
        Some(s) => crate::term::is_ci(Some(s)),
        None => true,
    })
}

/// A client configuration that trusts the built-in roots only.
pub fn builtin_config() -> Arc<ClientConfig> {
    config(builtin_roots())
}

fn builtin_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

fn config(roots: RootCertStore) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// The roots found outside the binary.
pub struct Extra {
    /// Built-in roots plus the ones found; `None` when none was usable.
    pub config: Option<Arc<ClientConfig>>,
    /// The second line of the error when a certificate is still refused.
    advice: String,
}

/// Read `SSL_CERT_FILE` / `SSL_CERT_DIR`, or the system's trust store when neither is set.
pub fn load_extra() -> Extra {
    let sources = env_sources(
        std::env::var_os(ENV_CERT_FILE),
        std::env::var_os(ENV_CERT_DIR),
    );
    if sources.is_empty() {
        load_system()
    } else {
        load_sources(&sources)
    }
}

/// The variables that name a file or a directory, as (variable, path). They replace the system's store, as they do
/// for OpenSSL.
fn env_sources(file: Option<OsString>, dirs: Option<OsString>) -> Vec<(&'static str, PathBuf)> {
    let mut sources = Vec::new();
    if let Some(file) = file {
        sources.push((ENV_CERT_FILE, PathBuf::from(file)));
    }
    if let Some(dirs) = dirs {
        sources.extend(
            std::env::split_paths(&dirs)
                .filter(|d| !d.as_os_str().is_empty())
                .map(|d| (ENV_CERT_DIR, d)),
        );
    }
    sources
}

fn load_sources(sources: &[(&'static str, PathBuf)]) -> Extra {
    let mut roots = builtin_roots();
    let mut usable = 0;
    let mut broken = Vec::new();
    for (var, path) in sources {
        match load_path(var, path, &mut roots) {
            Ok(n) => usable += n,
            Err(problem) => broken.push(problem),
        }
    }
    let advice = if broken.is_empty() {
        let named: Vec<String> = sources
            .iter()
            .map(|(var, path)| format!("{var} ({})", path.display()))
            .collect();
        format!(
            "That authority is not in {}: add its CA certificate (PEM) there, or unset the variable to use this \
             computer's trust store.",
            named.join(" or ")
        )
    } else {
        format!(
            "{}. Fix it, or unset the variable to use this computer's trust store.",
            broken.join("; ")
        )
    };
    Extra {
        config: (usable > 0).then(|| config(roots)),
        advice,
    }
}

/// Add the certificates of one file or directory; how many were usable, or what is wrong with it.
fn load_path(var: &str, path: &Path, roots: &mut RootCertStore) -> Result<usize, String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{var} is set but empty"));
    }
    let (file, dir) = if var == ENV_CERT_FILE {
        (Some(path), None)
    } else {
        (None, Some(path))
    };
    let found = rustls_native_certs::load_certs_from_paths(file, dir);
    let usable = add(roots, found.certs);
    if usable > 0 {
        return Ok(usable);
    }
    Err(match found.errors.into_iter().next().map(|e| e.kind) {
        Some(rustls_native_certs::ErrorKind::Io { inner, .. }) => {
            format!(
                "{var} names {}, which can't be read: {inner}",
                path.display()
            )
        }
        _ => format!(
            "{var} names {}, which holds no valid PEM certificate",
            path.display()
        ),
    })
}

fn load_system() -> Extra {
    let mut roots = builtin_roots();
    let usable = add(&mut roots, rustls_native_certs::load_native_certs().certs);
    Extra {
        config: (usable > 0).then(|| config(roots)),
        advice: "Ask your IT team for its CA certificate and add it to this computer's trust store, or save it as a \
                 PEM file and set SSL_CERT_FILE to its path."
            .into(),
    }
}

fn add(roots: &mut RootCertStore, certs: Vec<CertificateDer<'static>>) -> usize {
    roots.add_parsable_certificates(certs).0
}

/// The certificate problem behind a failed TLS connection, if that is what it was.
pub fn certificate_error(e: &io::Error) -> Option<&CertificateError> {
    match e.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::InvalidCertificate(c) => Some(c),
        _ => None,
    }
}

fn is_date_problem(e: &CertificateError) -> bool {
    use CertificateError::*;
    matches!(
        e,
        Expired | ExpiredContext { .. } | NotValidYet | NotValidYetContext { .. }
    )
}

fn is_name_problem(e: &CertificateError) -> bool {
    use CertificateError::*;
    matches!(e, NotValidForName | NotValidForNameContext { .. })
}

/// More roots could make this certificate acceptable (they can't fix a wrong date or name).
pub fn more_roots_may_help(e: &CertificateError) -> bool {
    !is_date_problem(e) && !is_name_problem(e)
}

/// The error to show for a refused certificate: the likely cause, then the fix. `extra` is `None` when
/// `AUTHPROXY_BUILTIN_CA_ONLY` kept the CLI from looking further.
pub fn explain(host: &str, e: &CertificateError, extra: Option<&Extra>) -> io::Error {
    let text = if is_date_problem(e) {
        format!(
            "the certificate received for {host} is expired or not valid yet.\n\
             Check this computer's date and time first. If they are right, the server or a proxy on this network has \
             an outdated certificate."
        )
    } else if is_name_problem(e) {
        format!(
            "the certificate received for {host} belongs to another site.\n\
             Something on this network answered in its place, often a Wi-Fi sign-in page or a proxy: sign in to the \
             network, or try another one."
        )
    } else {
        let what = match e {
            CertificateError::UnknownIssuer => format!(
                "the certificate received for {host} is signed by an authority that is not trusted here"
            ),
            other => format!("the certificate received for {host} was refused ({other})"),
        };
        let advice = match extra {
            Some(extra) => extra.advice.clone(),
            None => format!(
                "{ENV_BUILTIN_ONLY} is set, so only the built-in authorities are trusted: unset it to accept this \
                 computer's trust store too."
            ),
        };
        format!(
            "{what}, probably because a company proxy or an antivirus inspects HTTPS on this network.\n{advice}"
        )
    };
    io::Error::new(io::ErrorKind::InvalidData, Untrusted(text))
}

/// The error of `authproxy update`, which never looks past the built-in roots: one line, why and what to do instead.
pub fn explain_update(host: &str, e: &CertificateError) -> io::Error {
    if !more_roots_may_help(e) {
        return explain(host, e, None);
    }
    io::Error::new(
        io::ErrorKind::InvalidData,
        Untrusted("a company proxy or an antivirus probably inspects HTTPS on this network, and updates accept only the \
             certificate authorities built into authproxy, because such a proxy could replace the program. Update with \
             Homebrew or the installer instead: https://github.com/getauthproxy/cli#install".into()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_is_on_unless_empty_zero_or_false() {
        for off in ["", "0", "false", "FALSE"] {
            assert!(!is_on(Some(OsStr::new(off))), "{off:?}");
        }
        assert!(!is_on(None));
        for on in ["1", "true", "yes"] {
            assert!(is_on(Some(OsStr::new(on))), "{on:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_refusal_that_is_not_utf8_still_refuses() {
        use std::os::unix::ffi::OsStrExt;
        assert!(is_on(Some(OsStr::from_bytes(b"\xff"))));
    }

    #[test]
    fn sources_come_from_both_variables_and_skip_empty_directories() {
        let dirs = std::env::join_paths(["", "a", "b"]).unwrap();
        assert_eq!(
            env_sources(Some("f.pem".into()), Some(dirs)),
            [
                (ENV_CERT_FILE, PathBuf::from("f.pem")),
                (ENV_CERT_DIR, PathBuf::from("a")),
                (ENV_CERT_DIR, PathBuf::from("b")),
            ]
        );
        assert!(env_sources(None, Some("".into())).is_empty());
        assert!(env_sources(None, None).is_empty());
    }

    #[test]
    fn an_empty_ssl_cert_file_is_named_as_the_problem() {
        let extra = load_sources(&[(ENV_CERT_FILE, PathBuf::new())]);
        assert!(extra.config.is_none());
        assert!(extra.advice.starts_with("SSL_CERT_FILE is set but empty."));
    }

    #[test]
    fn dates_and_names_are_explained_without_asking_for_more_roots() {
        for (e, word) in [
            (CertificateError::Expired, "date and time"),
            (CertificateError::NotValidYet, "date and time"),
            (CertificateError::NotValidForName, "another site"),
        ] {
            assert!(!more_roots_may_help(&e));
            let shown = explain("api.example", &e, None);
            assert!(is_untrusted(&shown));
            let text = shown.to_string();
            assert!(text.contains(word), "{text}");
            assert!(!text.contains(ENV_BUILTIN_ONLY), "{text}");
        }
        assert!(more_roots_may_help(&CertificateError::UnknownIssuer));
        assert!(more_roots_may_help(&CertificateError::BadSignature));
    }

    #[test]
    fn other_errors_are_not_certificate_errors() {
        let e = io::Error::other("could not resolve api.example");
        assert!(certificate_error(&e).is_none());
        assert!(!is_untrusted(&e));
    }
}
