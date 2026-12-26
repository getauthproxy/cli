//! Outbound HTTP proxies: `https_proxy`, `HTTPS_PROXY`, `all_proxy`, `ALL_PROXY` (the first one set wins) and
//! `no_proxy`, `NO_PROXY`.
//!
//! The proxy only carries bytes: it is asked for a tunnel (`CONNECT host:port`), and TLS, with its verification, runs
//! end to end through it. A value that can't be used is never printed (it may hold a password): the CLI warns, naming
//! the variable, and connects directly.

use crate::config;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv6Addr, TcpStream};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const PROXY_VARS: [&str; 4] = ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"];
const NO_PROXY_VARS: [&str; 2] = ["no_proxy", "NO_PROXY"];
/// The most an answer to `CONNECT` may hold before its blank line.
const MAX_ANSWER: usize = 16 * 1024;

/// The hosts of the CLI and of `authproxy update`, for `NO_PROXY`.
const OUR_HOSTS: &str = "authproxy.app,github.com,githubusercontent.com";

/// A failure of the proxy itself, never of the host behind it.
#[derive(Debug)]
struct ProxyFailure(String);

impl std::fmt::Display for ProxyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProxyFailure {}

/// True when the proxy failed in a way that trying again doesn't fix: it can't be reached, doesn't answer, or refuses.
pub fn is_proxy_failure(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<ProxyFailure>())
}

#[cfg(test)]
pub fn failure_for_tests() -> io::Error {
    io::Error::other(ProxyFailure("the proxy p:1 (HTTPS_PROXY) refused".into()))
}

type Env<'a> = &'a dyn Fn(&str) -> Option<OsString>;

/// A proxy to use. Holds a password, so it must never implement `Debug`.
struct Proxy {
    /// Without brackets, for the resolver.
    host: String,
    port: u16,
    /// The `Proxy-Authorization` value.
    auth: Option<String>,
    /// The variable it came from.
    var: &'static str,
}

enum Setting {
    None,
    Use(Proxy),
    /// The variable is set to something the CLI can't use, and why.
    Ignored(&'static str, &'static str),
}

/// The proxy settings of this process.
pub struct Settings {
    proxy: Setting,
    no_proxy: String,
}

/// The settings from the environment, read once.
pub fn settings() -> &'static Settings {
    static SETTINGS: OnceLock<Settings> = OnceLock::new();
    SETTINGS.get_or_init(|| Settings::from_env(&|k: &str| std::env::var_os(k)))
}

/// The first of `vars` that is set to something else than blanks.
fn first_set(vars: &[&'static str], env: Env) -> Option<(&'static str, OsString)> {
    vars.iter().find_map(|var| {
        env(var)
            .filter(|v| !v.to_string_lossy().trim().is_empty())
            .map(|v| (*var, v))
    })
}

impl Settings {
    fn from_env(env: Env) -> Settings {
        let proxy = match first_set(&PROXY_VARS, env) {
            None => Setting::None,
            Some((var, value)) => match value
                .to_str()
                .ok_or("its value is not valid text")
                .and_then(|v| parse(v.trim(), var))
            {
                Ok(proxy) => Setting::Use(proxy),
                Err(why) => Setting::Ignored(var, why),
            },
        };
        let no_proxy = first_set(&NO_PROXY_VARS, env)
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .unwrap_or_default();
        Settings { proxy, no_proxy }
    }

    /// What to say at start about a setting that is ignored.
    pub fn warning(&self) -> Option<String> {
        match self.proxy {
            Setting::Ignored(var, why) => Some(format!(
                "warning: {var} is ignored, connecting without a proxy: {why}"
            )),
            _ => None,
        }
    }

    /// Open a connection to `host:port`, through the proxy unless the host is excluded. `connect` opens a TCP
    /// connection; the proxy's whole answer may take `timeout`.
    pub fn open(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
        connect: &dyn Fn(&str, u16) -> io::Result<TcpStream>,
    ) -> io::Result<TcpStream> {
        if is_loopback(host) || excluded(&self.no_proxy, host, port) {
            return connect(host, port);
        }
        match &self.proxy {
            Setting::None => connect(host, port),
            Setting::Use(proxy) => proxy.tunnel(host, port, timeout, connect),
            Setting::Ignored(var, why) => connect(host, port).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("{e} ({var} is set but was ignored: {why})"),
                )
            }),
        }
    }
}

/// `[http://][user[:password]@]host[:port][/]`. The errors never quote the value.
fn parse(value: &str, var: &'static str) -> Result<Proxy, &'static str> {
    const SHAPE: &str = "expected http://host:port, with user:password@ before the host if needed";
    let rest = match value.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
        Some((scheme, _))
            if scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)) =>
        {
            return Err("only http:// proxies are supported");
        }
        _ => value,
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains(['/', '?', '#']) {
        return Err("it has a path, or a password with / ? or # not percent-encoded");
    }
    let (userinfo, hostport) = match rest.rsplit_once('@') {
        Some((userinfo, hostport)) => (userinfo, hostport),
        None => ("", rest),
    };
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (host, after) = v6.split_once(']').ok_or(SHAPE)?;
        host.parse::<Ipv6Addr>().map_err(|_| SHAPE)?;
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(SHAPE)?),
        };
        (host, port)
    } else {
        let (host, port) = match hostport.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (hostport, None),
        };
        let valid = |b: u8| b.is_ascii_alphanumeric() || b"-._".contains(&b);
        if host.is_empty() || !host.bytes().all(valid) {
            return Err(SHAPE);
        }
        (host, port)
    };
    let port = port
        .map_or(Some(80), parse_port)
        .ok_or("its port is not valid")?;
    let auth = if userinfo.is_empty() {
        None
    } else {
        let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        const ENCODING: &str = "its user name or password is not correctly percent-encoded";
        let user = percent_decode(user).ok_or(ENCODING)?;
        let password = percent_decode(password).ok_or(ENCODING)?;
        // Basic can't carry it: the first colon ends the name.
        if user.contains(&b':') {
            return Err("its user name contains a colon");
        }
        let pair = [user.as_slice(), b":", &password].concat();
        Some(format!("Basic {}", base64(&pair)))
    };
    Ok(Proxy {
        host: host.to_string(),
        port,
        auth,
        var,
    })
}

/// 1 to 65535, digits only.
fn parse_port(s: &str) -> Option<u16> {
    s.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| s.parse().ok())
        .flatten()
        .filter(|p| *p != 0)
}

fn percent_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut digit = || char::from(bytes.next()?).to_digit(16);
            out.push((digit()? * 16 + digit()?) as u8);
        } else {
            out.push(b);
        }
    }
    Some(out)
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let group = byte(0) << 16 | byte(1) << 8 | byte(2);
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(ALPHABET[(group >> (18 - 6 * i) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

fn unbracketed(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// `localhost` and loopback addresses never go through a proxy.
fn is_loopback(host: &str) -> bool {
    let host = unbracketed(host);
    match host.parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical().is_loopback(),
        Err(_) => host
            .strip_suffix('.')
            .unwrap_or(host)
            .eq_ignore_ascii_case("localhost"),
    }
}

/// True when the `NO_PROXY` list covers `host:port`.
fn excluded(no_proxy: &str, host: &str, port: u16) -> bool {
    let host = unbracketed(host).to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host);
    let ip = host.parse::<IpAddr>().ok();
    no_proxy
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|entry| !entry.is_empty())
        .any(|entry| {
            if entry == "*" {
                return true;
            }
            // `name:port`, `[v6]:port`; a bare IPv6 address has several colons and no port.
            let (name, only_port) = match entry.rsplit_once(':') {
                Some((name, p)) if name.ends_with(']') || !name.contains(':') => (name, Some(p)),
                _ => (entry, None),
            };
            if only_port.is_some_and(|p| parse_port(p) != Some(port)) {
                return false;
            }
            let name = unbracketed(name).to_ascii_lowercase();
            if let Some(ip) = ip {
                return name.parse::<IpAddr>().is_ok_and(|n| n == ip);
            }
            let name = name
                .strip_prefix("*.")
                .or_else(|| name.strip_prefix('.'))
                .unwrap_or(&name);
            let name = name.strip_suffix('.').unwrap_or(name);
            !name.is_empty()
                && host
                    .strip_suffix(name)
                    .is_some_and(|before| before.is_empty() || before.ends_with('.'))
        })
}

impl Proxy {
    /// `host:port`, as shown to the user (the host was checked when parsed).
    fn address(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn message(&self, what: &str) -> String {
        format!("the proxy {} ({}) {what}", self.address(), self.var)
    }

    fn error(&self, kind: io::ErrorKind, what: &str) -> io::Error {
        io::Error::new(kind, ProxyFailure(self.message(what)))
    }

    /// For somebody whose computer never needed the proxy: the variable may be old, or meant for another program.
    fn way_around(&self) -> String {
        format!(
            "If this computer can connect without the proxy, unset {}, or add {OUR_HOSTS} to NO_PROXY.",
            self.var
        )
    }

    fn tunnel(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
        connect: &dyn Fn(&str, u16) -> io::Result<TcpStream>,
    ) -> io::Result<TcpStream> {
        // Anything else could end the request line and add headers.
        if host.is_empty() || !host.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the host name has characters that can't be sent to a proxy",
            ));
        }
        let target = format!("{host}:{port}");
        let mut sock = connect(&self.host, self.port).map_err(|e| {
            let what = format!("can't be reached: {e}. {}", self.way_around());
            self.error(e.kind(), &what)
        })?;
        let mut request = format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: {}\r\n",
            config::product_token()
        );
        if let Some(auth) = &self.auth {
            request.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        request.push_str("\r\n");
        let head = sock
            .write_all(request.as_bytes())
            .and_then(|()| read_answer(&mut sock, Instant::now() + timeout))
            .map_err(|e| {
                let what = match e.kind() {
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                        format!("did not answer within {} seconds", timeout.as_secs())
                    }
                    _ => format!("did not answer correctly: {e}"),
                };
                self.error(e.kind(), &format!("{what}. {}", self.way_around()))
            })?;
        match status_of(&head) {
            Some(200..=299) => Ok(sock),
            status => Err(self.refusal(status, &head, &target)),
        }
    }

    /// The error for an answer other than 2xx: what happened, then what to do.
    fn refusal(&self, status: Option<u16>, head: &str, target: &str) -> io::Error {
        let what = match status {
            Some(407) => {
                let schemes = offered_schemes(head);
                let basic =
                    schemes.is_empty() || schemes.iter().any(|s| s.eq_ignore_ascii_case("basic"));
                if !basic {
                    let mut shown = schemes.clone();
                    if shown.len() > 3 {
                        shown.truncate(3);
                        shown.push("…".to_string());
                    }
                    format!(
                        "asks for a kind of sign-in that authproxy doesn't support ({}; only Basic is). Ask your \
                         network team for a proxy that accepts Basic, or for direct access to {target}.",
                        shown.join(", ")
                    )
                } else if self.auth.is_some() {
                    format!(
                        "refused the user name or password in {}. Check them; special characters must be \
                         percent-encoded (@ is %40).",
                        self.var
                    )
                } else {
                    format!(
                        "asks for a password. Set {}=http://{}@{} (special characters percent-encoded).",
                        self.var,
                        "user:password",
                        self.address()
                    )
                }
            }
            Some(403) => format!(
                "doesn't allow {target}. {} Otherwise ask your network team to allow it.",
                self.way_around()
            ),
            // It works, but didn't get through to the host this time.
            Some(status @ (502..=504)) => {
                let what = format!("answered HTTP {status} when asked to connect to {target}.");
                return io::Error::new(io::ErrorKind::ConnectionRefused, self.message(&what));
            }
            Some(status) => format!(
                "answered HTTP {status} when asked to connect to {target}. {}",
                self.way_around()
            ),
            None => format!(
                "did not answer like an HTTP proxy. Check its address and port. {}",
                self.way_around()
            ),
        };
        self.error(io::ErrorKind::ConnectionRefused, &what)
    }
}

/// Read up to the blank line, one byte at a time: what follows belongs to the tunnel.
fn read_answer(sock: &mut TcpStream, deadline: Instant) -> io::Result<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && !head.ends_with(b"\n\n") {
        if head.len() >= MAX_ANSWER {
            return Err(io::Error::other("its answer is too long"));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        sock.set_read_timeout(Some(left))?;
        match sock.read(&mut byte) {
            Ok(0) => return Err(io::Error::other("it closed the connection")),
            Ok(_) => head.push(byte[0]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// The status of `HTTP/1.x NNN …`.
fn status_of(head: &str) -> Option<u16> {
    let mut words = head.lines().next()?.split_whitespace();
    words.next()?.strip_prefix("HTTP/1.")?;
    let status = words.next()?;
    (status.len() == 3).then(|| status.parse().ok()).flatten()
}

/// The schemes of `Proxy-Authenticate`: one per header, or several split by commas (as are the parameters of each).
/// Only the characters of a name, so that nothing else of the answer reaches the terminal.
fn offered_schemes(head: &str) -> Vec<String> {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("proxy-authenticate"))
        .flat_map(|(_, value)| value.split(','))
        .filter_map(|part| part.split_whitespace().next())
        .filter(|word| !word.contains(['=', '"']))
        .map(|word| {
            let plain = |c: &char| c.is_ascii_alphanumeric() || "-_.".contains(*c);
            let name: String = word.chars().filter(plain).take(40).collect();
            if name.is_empty() {
                "unknown".to_string()
            } else {
                name
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    // Made up, and joined at run time so that no literal URL holds credentials.
    const USER: &str = "jo";
    const PASSWORD: &str = "p@ss:w%rd";
    const ENCODED: &str = "p%40ss%3Aw%25rd";

    fn with_credentials(password: &str, at: &str) -> String {
        ["http://", USER, ":", password, "@", at].concat()
    }

    fn settings_of(pairs: &[(&str, &str)]) -> Settings {
        Settings::from_env(&|k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| OsString::from(v))
        })
    }

    /// `host port auth`, or the reason it is refused.
    fn parsed(value: &str) -> Result<(String, u16, Option<String>), &'static str> {
        parse(value, "HTTPS_PROXY").map(|p| (p.host, p.port, p.auth))
    }

    #[test]
    fn values() {
        let plain = |h: &str, p| Ok((h.to_string(), p, None));
        assert_eq!(parsed("proxy.corp"), plain("proxy.corp", 80));
        assert_eq!(parsed("proxy.corp:3128"), plain("proxy.corp", 3128));
        assert_eq!(parsed("HTTP://proxy.corp:3128/"), plain("proxy.corp", 3128));
        assert_eq!(
            parsed("http://[2001:db8::1]:3128"),
            plain("2001:db8::1", 3128)
        );
        assert_eq!(parsed("[2001:db8::1]"), plain("2001:db8::1", 80));
        let auth = Some(format!(
            "Basic {}",
            base64(format!("{USER}:{PASSWORD}").as_bytes())
        ));
        assert_eq!(
            parsed(&with_credentials(ENCODED, "p:1")),
            Ok(("p".into(), 1, auth))
        );
        let user_only = Some(format!("Basic {}", base64(b"jo:")));
        assert_eq!(parsed("jo@p:1"), Ok(("p".into(), 1, user_only)));
    }

    #[test]
    fn values_that_cannot_be_used() {
        for bad in [
            "https://p:1",
            "socks5://p:1",
            "http://",
            "http://p:",
            "http://p:0",
            "http://p:+80",
            "http://p:65536",
            "http://p:x",
            "http://2001:db8::1",
            "http://[2001:db8::1",
            "http://[nope]:1",
            "http://p:1/path",
            "http://p q:1",
            "http://p\r\nX: y",
            "http://pröxy:1",
        ] {
            assert!(parsed(bad).is_err(), "{bad:?}");
        }
        for password in ["%", "%4", "%zz", "%+1", "a/b"] {
            let value = with_credentials(password, "p:1");
            assert!(parsed(&value).is_err(), "{password}");
        }
        assert!(parsed("a%3Ab@p:1").is_err());
    }

    #[test]
    fn the_first_variable_set_wins_and_blank_is_not_set() {
        let var = |pairs: &[(&str, &str)]| match settings_of(pairs).proxy {
            Setting::Use(p) => p.var,
            Setting::Ignored(var, _) => var,
            Setting::None => "none",
        };
        let all = [
            ("ALL_PROXY", "p"),
            ("all_proxy", "p"),
            ("HTTPS_PROXY", "p"),
            ("https_proxy", "p"),
        ];
        assert_eq!(var(&all), "https_proxy");
        assert_eq!(var(&all[..3]), "HTTPS_PROXY");
        assert_eq!(var(&all[..2]), "all_proxy");
        assert_eq!(var(&all[..1]), "ALL_PROXY");
        assert_eq!(
            var(&[("https_proxy", " "), ("HTTPS_PROXY", "p")]),
            "HTTPS_PROXY"
        );
        // One that can't be used is not skipped for the next.
        assert_eq!(
            var(&[("HTTPS_PROXY", "ftp://p"), ("ALL_PROXY", "p")]),
            "HTTPS_PROXY"
        );
        // Plain-HTTP proxies are for http:// URLs, which only loopback uses here.
        assert_eq!(var(&[("HTTP_PROXY", "p"), ("http_proxy", "p")]), "none");
        assert_eq!(
            settings_of(&[("no_proxy", " "), ("NO_PROXY", "b")]).no_proxy,
            "b"
        );
        assert_eq!(
            settings_of(&[("no_proxy", "a"), ("NO_PROXY", "b")]).no_proxy,
            "a"
        );
    }

    #[test]
    fn base64_matches_rfc_4648() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
    }

    #[test]
    fn no_proxy_lists() {
        for (list, host, port, want) in [
            ("*", "a.example", 443, true),
            ("a.example", "a.example", 443, true),
            ("a.example", "A.Example.", 443, true),
            ("a.example", "x.y.a.example", 443, true),
            (".a.example", "a.example", 443, true),
            ("*.a.example", "x.a.example", 443, true),
            ("a.example", "ba.example", 443, false),
            ("x.a.example", "a.example", 443, false),
            ("b.example, a.example", "a.example", 443, true),
            ("b.example a.example", "a.example", 443, true),
            ("a.example:443", "x.a.example", 443, true),
            ("a.example:8443", "a.example", 443, false),
            ("a.example:no", "a.example", 443, false),
            ("10.0.0.1", "10.0.0.1", 443, true),
            ("0.0.1", "10.0.0.1", 443, false),
            ("2001:db8::1", "[2001:db8::1]", 443, true),
            ("[2001:db8::1]:443", "[2001:db8::1]", 443, true),
            ("[2001:db8::1]:1", "[2001:db8::1]", 443, false),
            ("", "a.example", 443, false),
            (", . ,", "a.example", 443, false),
        ] {
            assert_eq!(excluded(list, host, port), want, "{list:?} {host} {port}");
        }
    }

    #[test]
    fn loopback() {
        for host in [
            "localhost",
            "LOCALHOST.",
            "127.0.0.1",
            "127.9.9.9",
            "[::1]",
            "::1",
            "[::ffff:127.0.0.1]",
        ] {
            assert!(is_loopback(host), "{host}");
        }
        for host in ["localhost.example", "10.0.0.1", "[2001:db8::1]"] {
            assert!(!is_loopback(host), "{host}");
        }
    }

    /// Ask for `a.example:443` through a proxy that answers `answer`: what it received, and the outcome.
    fn ask(credentials: bool, answer: &'static [u8]) -> (String, io::Result<TcpStream>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap().to_string();
        let proxy = std::thread::spawn(move || {
            let mut sock = listener.accept().unwrap().0;
            let got = read_answer(&mut sock, Instant::now() + Duration::from_secs(5)).unwrap();
            sock.write_all(answer).unwrap();
            got
        });
        let value = if credentials {
            with_credentials(ENCODED, &at)
        } else {
            at
        };
        let settings = settings_of(&[("HTTPS_PROXY", &value)]);
        assert!(settings.warning().is_none());
        let result = settings.open("a.example", 443, Duration::from_secs(5), &|h, p| {
            TcpStream::connect((h, p))
        });
        (proxy.join().unwrap(), result)
    }

    fn refused(credentials: bool, answer: &'static [u8]) -> String {
        let e = ask(credentials, answer).1.expect_err("refused").to_string();
        assert!(e.starts_with("the proxy 127.0.0.1:"), "{e}");
        assert!(e.contains("HTTPS_PROXY"), "{e}");
        let secret = base64(format!("{USER}:{PASSWORD}").as_bytes());
        for hidden in [PASSWORD, ENCODED, &secret] {
            assert!(!e.contains(hidden), "{e}");
        }
        e
    }

    #[test]
    fn asks_for_a_tunnel_and_leaves_what_follows_unread() {
        let (request, sock) = ask(true, b"HTTP/1.1 201 Fine\r\nVia: x\r\n\r\nhello");
        let auth = base64(format!("{USER}:{PASSWORD}").as_bytes());
        assert_eq!(
            request,
            format!(
                "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\nUser-Agent: {}\r\n\
                 Proxy-Authorization: Basic {auth}\r\n\r\n",
                config::product_token()
            )
        );
        let mut rest = String::new();
        sock.unwrap().read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "hello");
        let (request, sock) = ask(false, b"HTTP/1.0 200 OK\n\n");
        assert!(sock.is_ok());
        assert!(!request.contains("Authorization"));
    }

    #[test]
    fn a_407_says_which_of_three_things_is_wrong() {
        let basic = b"HTTP/1.1 407 No\r\nProxy-Authenticate: Negotiate\r\nProxy-Authenticate: Basic realm=\"a, b\"\r\n\r\n";
        let e = refused(false, basic);
        assert!(
            e.contains("asks for a password. Set HTTPS_PROXY=http://user:"),
            "{e}"
        );
        let e = refused(true, basic);
        assert!(
            e.contains("refused the user name or password in HTTPS_PROXY"),
            "{e}"
        );
        for credentials in [false, true] {
            let e = refused(
                credentials,
                b"HTTP/1.1 407 No\r\nproxy-authenticate: NT\x1b[31m\xe2\x80\xaeLM\r\n\r\n",
            );
            assert!(
                e.contains("doesn't support (NT31mLM; only Basic is)"),
                "{e}"
            );
        }
    }

    #[test]
    fn a_long_list_of_schemes_is_cut() {
        let e = refused(
            false,
            b"HTTP/1.1 407 No\r\nProxy-Authenticate: A, B, C, D, E\r\n\r\n",
        );
        assert!(e.contains("(A, B, C, …; only Basic is)"), "{e}");
    }

    #[test]
    fn who_needs_no_proxy_is_told_the_way_around() {
        let around =
            "unset HTTPS_PROXY, or add authproxy.app,github.com,githubusercontent.com to NO_PROXY";
        for (answer, told) in [
            (&b"HTTP/1.1 403 No\r\n\r\n"[..], true),
            (b"HTTP/1.1 400 No\r\n\r\n", true),
            (b"hello\r\n\r\n", true),
            (b"", true),
            // The proxy works. Its password is the problem, or the host behind it.
            (b"HTTP/1.1 407 No\r\n\r\n", false),
            (b"HTTP/1.1 502 No\r\n\r\n", false),
        ] {
            let e = refused(false, answer);
            assert_eq!(e.contains(around), told, "{e}");
        }
        let settings = settings_of(&[("HTTPS_PROXY", "p:1")]);
        let e = settings
            .open("a.example", 443, Duration::from_secs(1), &|_, _| {
                Err(io::Error::other("timed out"))
            })
            .unwrap_err();
        assert!(is_proxy_failure(&e));
        assert!(
            e.to_string()
                .contains("can't be reached: timed out. If this computer"),
            "{e}"
        );
        // The hosts named there are enough.
        for host in [
            "dash.authproxy.app",
            "github.com",
            "release-assets.githubusercontent.com",
        ] {
            assert!(excluded(OUR_HOSTS, host, 443), "{host}");
        }
    }

    #[test]
    fn only_a_failure_of_the_proxy_itself_is_one() {
        for (status, proxy) in [
            (403, true),
            (407, true),
            (500, true),
            (502, false),
            (503, false),
            (504, false),
        ] {
            let settings = settings_of(&[("HTTPS_PROXY", "p:1")]);
            let Setting::Use(p) = &settings.proxy else {
                panic!()
            };
            assert_eq!(
                is_proxy_failure(&p.refusal(Some(status), "", "a:443")),
                proxy,
                "{status}"
            );
        }
        assert!(!is_proxy_failure(&io::Error::other("x")));
    }

    #[test]
    fn other_answers() {
        let e = refused(true, b"HTTP/1.1 403 No\r\n\r\n");
        assert!(
            e.contains("ask your network team to allow it") && e.contains("a.example:443"),
            "{e}"
        );
        let e = refused(false, b"HTTP/1.1 503 \x1b[31m\r\n\r\n");
        assert!(e.contains("HTTP 503") && !e.contains('\x1b'), "{e}");
        assert!(refused(false, b"SSH-2.0-x\r\n\r\n").contains("not answer like an HTTP proxy"));
        assert!(refused(false, b"HTTP/1.1 200 OK\r\n").contains("closed the connection"));
    }

    #[test]
    fn an_endless_or_slow_answer_is_given_up() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut endless = listener.accept().unwrap().0;
            while endless.write_all(&[b'x'; 1024]).is_ok() {}
            // One byte now and then: each read succeeds, the whole answer never comes.
            let mut slow = listener.accept().unwrap().0;
            while slow.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let settings = settings_of(&[("ALL_PROXY", &at)]);
        let ask = |timeout| {
            settings
                .open("a.example", 443, timeout, &|h, p| {
                    TcpStream::connect((h, p))
                })
                .unwrap_err()
                .to_string()
        };
        assert!(ask(Duration::from_secs(10)).contains("too long"));
        let start = Instant::now();
        assert!(ask(Duration::from_secs(1)).contains("did not answer within 1 seconds"));
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_host_that_could_add_headers_is_never_sent() {
        let settings = settings_of(&[("HTTPS_PROXY", "p:1")]);
        for host in ["a\r\nX: y", "a b", "é.example", "a\u{7f}"] {
            let r = settings.open(host, 443, Duration::from_secs(1), &|_, _| {
                panic!("connected")
            });
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn an_ignored_setting_is_named_at_start_and_in_the_error() {
        let secret = with_credentials(PASSWORD, "p:1/x");
        let settings = settings_of(&[("ALL_PROXY", &secret)]);
        let down = |_: &str, _: u16| Err(io::Error::from(io::ErrorKind::TimedOut));
        let e = settings
            .open("a.example", 443, Duration::from_secs(1), &down)
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        for text in [settings.warning().unwrap(), e.to_string()] {
            assert!(
                text.contains("ALL_PROXY") && text.contains("ignored"),
                "{text}"
            );
            assert!(!text.contains("p@ss") && !text.contains(USER), "{text}");
        }
        // The proxy would not have been used for these: nothing to repeat.
        let e = settings
            .open("localhost", 443, Duration::from_secs(1), &down)
            .unwrap_err();
        assert!(!e.to_string().contains("ALL_PROXY"));
    }

    /// The app of `authproxy share` is on this machine; only the connector opens it, but this rule holds for both.
    #[test]
    fn loopback_never_uses_the_proxy_with_every_variable_set() {
        let mut env: Vec<(&str, &str)> =
            PROXY_VARS.iter().map(|v| (*v, "proxy.example:1")).collect();
        env.extend([("NO_PROXY", ""), ("no_proxy", "")]);
        let settings = settings_of(&env);
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let asked = std::cell::RefCell::new(Vec::new());
            let _ = settings.open(host, 3000, Duration::from_secs(1), &|h, p| {
                asked.borrow_mut().push((h.to_string(), p));
                Err(io::ErrorKind::ConnectionRefused.into())
            });
            assert_eq!(asked.into_inner(), [(host.to_string(), 3000)]);
        }
    }
}
