//! The production network transport: a hand-written HTTP/1.1 client over a
//! pure-Rust TLS stream (rustls + ring). Mozilla's CA roots are compiled into the
//! binary; the system's trust store is read only when they are not enough (see
//! `trust.rs`). No `curl`, no system OpenSSL — so a static musl build depends on no
//! system packages. Plain `http` is also supported for the loopback dev override.
//!
//! Security posture mirrors the TS `fetch` config:
//!   - the bearer travels only in the `Authorization` header (set by the caller),
//!   - redirects are NOT followed (`Connection: close`, no `Location` handling),
//!   - a per-request connect/read timeout bounds a hung connection,
//!   - behind an HTTP proxy (`proxy.rs`), TLS still runs end to end.

use crate::httpcore::{HttpRequest, HttpResponse};
use crate::proxy;
use crate::trust;
use crate::urlenc;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Once, OnceLock};
use std::time::{Duration, Instant};

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(20);

fn ioerr(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// Which certificate authorities a request accepts (see `trust.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Roots {
    /// The built-in roots, then the system's trust store or `SSL_CERT_FILE` / `SSL_CERT_DIR`.
    BuiltinThenSystem,
    /// The built-in roots, whatever the environment says.
    BuiltinOnly,
}

/// The real transport passed into `Http`.
pub fn transport(req: &HttpRequest) -> io::Result<HttpResponse> {
    text_request(req, Roots::BuiltinThenSystem)
}

/// [`transport`] for `authproxy update`. A program and its checksums come over the same connection, so a proxy trusted
/// through the system's store could replace both: updates accept the built-in roots only, like [`fetch_bytes`].
pub fn update_transport(req: &HttpRequest) -> io::Result<HttpResponse> {
    text_request(req, Roots::BuiltinOnly)
}

fn text_request(req: &HttpRequest, roots: Roots) -> io::Result<HttpResponse> {
    let bytes = roundtrip(req, usize::MAX, roots)?;
    let raw = parse_raw(&bytes)?;
    Ok(HttpResponse {
        status: raw.status,
        body: String::from_utf8_lossy(&raw.body).into_owned(),
        headers: raw.headers,
    })
}

/// A response with its body as bytes (`authproxy update` downloads binaries).
#[derive(Debug, Clone)]
pub struct BytesResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// One request, the body kept as bytes, at most `max_body` bytes of it (a longer answer is an error, never a
/// silently cut file). Redirects are not followed: the caller reads `Location` and decides. Built-in roots only (see
/// [`update_transport`]).
pub fn fetch_bytes(req: &HttpRequest, max_body: usize) -> io::Result<BytesResponse> {
    // Headers fit in far less than 64 KiB; the cap bounds what a hostile or broken server can make us buffer.
    let bytes = roundtrip(req, max_body.saturating_add(64 * 1024), Roots::BuiltinOnly)?;
    let raw = parse_raw(&bytes)?;
    if raw.truncated {
        return Err(ioerr("truncated response body"));
    }
    if raw.body.len() > max_body {
        return Err(ioerr(format!("response larger than {max_body} bytes")));
    }
    Ok(BytesResponse {
        status: raw.status,
        headers: raw.headers,
        body: raw.body,
    })
}

/// Send `req` and read the raw answer, at most `max` bytes (more is an error).
fn roundtrip(req: &HttpRequest, max: usize, roots: Roots) -> io::Result<Vec<u8>> {
    let (host, port) =
        urlenc::host_port_of(&req.url).ok_or_else(|| ioerr("invalid request URL"))?;
    let is_https = req.url.to_ascii_lowercase().starts_with("https://");
    let path = urlenc::path_query_of(&req.url);

    // Build the raw HTTP/1.1 request bytes.
    let mut raw: Vec<u8> = Vec::new();
    write!(raw, "{} {} HTTP/1.1\r\n", req.method, path)?;
    let default_port = if is_https { 443 } else { 80 };
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    write!(raw, "Host: {host_header}\r\n")?;
    for (k, v) in &req.headers {
        write!(raw, "{k}: {v}\r\n")?;
    }
    // Identity encoding so we never need a decompressor; close so read ends at EOF.
    write!(raw, "Accept-Encoding: identity\r\n")?;
    write!(raw, "Connection: close\r\n")?;
    if let Some(body) = &req.body {
        write!(raw, "Content-Length: {}\r\n", body.len())?;
    }
    write!(raw, "\r\n")?;
    if let Some(body) = &req.body {
        raw.extend_from_slice(body.as_bytes());
    }

    if is_https {
        https_roundtrip(&host, port, &raw, max, roots)
    } else {
        http_roundtrip(&host, port, &raw, max)
    }
}

/// Read to EOF, refusing more than `max` bytes.
fn read_bounded(r: &mut dyn Read, max: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    r.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max {
        return Err(ioerr(format!("response larger than {max} bytes")));
    }
    Ok(buf)
}

/// Try each address in turn (a host often has IPv6 addresses first, on networks where IPv6 doesn't work) until one
/// answers, all within `timeout`: each gets an equal share of the time left, so one that never answers can't use it all.
/// The last error when none answers; `None` when there is no address.
fn connect_any<T>(
    addrs: &[SocketAddr],
    timeout: Duration,
    connect: &dyn Fn(&SocketAddr, Duration) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let deadline = Instant::now() + timeout;
    let mut last = None;
    for (addr, left) in addrs.iter().zip((1..=addrs.len() as u32).rev()) {
        let share = deadline.saturating_duration_since(Instant::now()) / left;
        // `connect_timeout` refuses a zero duration.
        match connect(addr, share.max(Duration::from_millis(1))) {
            Ok(sock) => return Ok(Some(sock)),
            Err(e) => last = Some(e),
        }
    }
    last.map_or(Ok(None), Err)
}

/// A connection to `host:port`, through the proxy the environment names, if any (see `proxy.rs`).
fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let sock = proxy::settings().open(host, port, IO_TIMEOUT, &connect_directly)?;
    sock.set_read_timeout(Some(IO_TIMEOUT))?;
    Ok(sock)
}

fn connect_directly(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    let sock = connect_any(&addrs, CONNECT_TIMEOUT, &TcpStream::connect_timeout)?
        .ok_or_else(|| ioerr(format!("could not resolve {host}")))?;
    sock.set_read_timeout(Some(IO_TIMEOUT))?;
    sock.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok(sock)
}

fn http_roundtrip(host: &str, port: u16, raw: &[u8], max: usize) -> io::Result<Vec<u8>> {
    let mut sock = connect(host, port)?;
    sock.write_all(raw)?;
    sock.flush()?;
    read_bounded(&mut sock, max)
}

fn ensure_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // Install ring as the process-default crypto provider (aws-lc-rs is off).
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// One request over TLS. The built-in roots are tried first; when they refuse the certificate, the other roots are
/// loaded (once per process) and the connection is made again with both. A refusal ends the TLS handshake, and rustls
/// sends no request bytes before the handshake is done, so nothing (no token) reached the refused server.
fn https_roundtrip(
    host: &str,
    port: u16,
    raw: &[u8],
    max: usize,
    roots: Roots,
) -> io::Result<Vec<u8>> {
    static EXTRA: OnceLock<trust::Extra> = OnceLock::new();
    ensure_crypto_provider();
    let explain = |e: io::Error, extra: Option<&trust::Extra>| match trust::certificate_error(&e) {
        Some(c) => trust::explain(host, c, extra),
        None => e,
    };

    if roots == Roots::BuiltinOnly {
        return https_attempt(&trust::builtin_config(), host, port, raw, max).map_err(|e| {
            match trust::certificate_error(&e) {
                Some(c) => trust::explain_update(host, c),
                None => e,
            }
        });
    }
    // This network needed the other roots before: start with them.
    if let Some(extra) = EXTRA.get() {
        if let Some(config) = &extra.config {
            return https_attempt(config, host, port, raw, max)
                .map_err(|e| explain(e, Some(extra)));
        }
    }
    let refused = match https_attempt(&trust::builtin_config(), host, port, raw, max) {
        Err(e) if trust::certificate_error(&e).is_some_and(trust::more_roots_may_help) => e,
        other => return other.map_err(|e| explain(e, None)),
    };
    if trust::builtin_only() {
        return Err(explain(refused, None));
    }
    let extra = EXTRA.get_or_init(trust::load_extra);
    match &extra.config {
        Some(config) => https_attempt(config, host, port, raw, max),
        None => Err(refused),
    }
    .map_err(|e| explain(e, Some(extra)))
}

fn https_attempt(
    config: &Arc<rustls::ClientConfig>,
    host: &str,
    port: u16,
    raw: &[u8],
    max: usize,
) -> io::Result<Vec<u8>> {
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| ioerr(format!("invalid TLS server name: {host}")))?;
    let mut conn = rustls::ClientConnection::new(Arc::clone(config), server_name)
        .map_err(|e| ioerr(format!("TLS setup failed: {e}")))?;

    let mut sock = connect(host, port)?;
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    tls.write_all(raw)?;
    tls.flush()?;

    let mut buf = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let read = (&mut tls).take(limit).read_to_end(&mut buf);
    if buf.len() > max {
        return Err(ioerr(format!("response larger than {max} bytes")));
    }
    match read {
        Ok(_) => Ok(buf),
        // Many servers close the TCP connection without sending TLS close_notify;
        // that surfaces as UnexpectedEof. If we already read a full response, the
        // data is good — accept it. Otherwise, the error is real.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !buf.is_empty() => Ok(buf),
        Err(e) => Err(e),
    }
}

struct RawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// Fewer body bytes than `Content-Length` said (the text transport tolerates it; downloads don't).
    truncated: bool,
}

/// Parse a raw HTTP/1.1 response into status, headers and the decoded body bytes.
fn parse_raw(bytes: &[u8]) -> io::Result<RawResponse> {
    let split = find_subslice(bytes, b"\r\n\r\n")
        .ok_or_else(|| ioerr("malformed HTTP response (no header terminator)"))?;
    let head = &bytes[..split];
    let body_raw = &bytes[split + 4..];

    let head_str = String::from_utf8_lossy(head);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| ioerr("empty HTTP response"))?;
    let status = parse_status(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    let mut truncated = false;
    let body: Vec<u8> = if chunked {
        dechunk(body_raw)?
    } else if let Some(len) = content_length {
        truncated = body_raw.len() < len;
        body_raw.iter().take(len).copied().collect()
    } else {
        body_raw.to_vec()
    };

    Ok(RawResponse {
        status,
        headers,
        body,
        truncated,
    })
}

fn parse_status(line: &str) -> io::Result<u16> {
    // "HTTP/1.1 200 OK"
    let mut parts = line.split_whitespace();
    let _version = parts.next();
    let code = parts.next().ok_or_else(|| ioerr("no status code"))?;
    code.parse::<u16>()
        .map_err(|_| ioerr(format!("bad status code: {code}")))
}

fn dechunk(mut data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = find_subslice(data, b"\r\n").ok_or_else(|| ioerr("malformed chunk header"))?;
        let size_line = String::from_utf8_lossy(&data[..nl]);
        // Ignore any chunk extensions after ';'.
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| ioerr("bad chunk size"))?;
        data = &data[nl + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size {
            return Err(ioerr("truncated chunk body"));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        // Skip the trailing CRLF after the chunk data.
        if data.len() >= 2 && &data[..2] == b"\r\n" {
            data = &data[2..];
        }
    }
    Ok(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_text(raw: RawResponse) -> HttpResponse {
        HttpResponse {
            status: raw.status,
            body: String::from_utf8_lossy(&raw.body).into_owned(),
            headers: raw.headers,
        }
    }

    #[test]
    fn parses_headers_and_flags_a_short_body() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: https://example.com/x\r\nX-AuthProxy-CLI-Latest: 0.6.0\r\nContent-Length: 5\r\n\r\nab";
        let r = parse_raw(raw).unwrap();
        assert_eq!(r.status, 302);
        assert!(r.truncated);
        let t = to_text(r);
        assert_eq!(t.header("location"), Some("https://example.com/x"));
        assert_eq!(t.header("x-authproxy-cli-latest"), Some("0.6.0"));
        assert_eq!(t.body, "ab");
    }

    fn addrs(ports: &[u16]) -> Vec<SocketAddr> {
        ports
            .iter()
            .map(|p| SocketAddr::from(([127, 0, 0, 1], *p)))
            .collect()
    }

    #[test]
    fn a_dead_first_address_does_not_stop_the_connection() {
        let live = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // A connection's own end: its port is taken while `dead` lives, so nobody else gets it, and nothing listens there.
        let dead = TcpStream::connect(live.local_addr().unwrap()).unwrap();
        let (live_port, dead_port) = (
            live.local_addr().unwrap().port(),
            dead.local_addr().unwrap().port(),
        );
        let sock = connect_any(
            &addrs(&[dead_port, live_port]),
            CONNECT_TIMEOUT,
            &TcpStream::connect_timeout,
        )
        .unwrap()
        .unwrap();
        assert_eq!(sock.peer_addr().unwrap().port(), live_port);
        drop(dead);
    }

    #[test]
    fn a_silent_address_leaves_time_for_the_others() {
        let given = std::cell::RefCell::new(Vec::new());
        let silent = |_: &SocketAddr, share: Duration| -> io::Result<()> {
            given.borrow_mut().push(share);
            std::thread::sleep(share);
            Err(io::ErrorKind::TimedOut.into())
        };
        let total = Duration::from_millis(300);
        connect_any(&addrs(&[1, 2, 3]), total, &silent).unwrap_err();
        let given = given.into_inner();
        assert_eq!(given.len(), 3);
        assert!(given[0] <= total / 3, "{given:?}");
        assert!(given.iter().sum::<Duration>() <= total + Duration::from_millis(2));
    }

    #[test]
    fn the_last_error_is_reported_and_no_address_is_no_error() {
        let fail = |a: &SocketAddr, _: Duration| -> io::Result<()> {
            Err(ioerr(format!("port {}", a.port())))
        };
        let e = connect_any(&addrs(&[1, 2]), CONNECT_TIMEOUT, &fail).unwrap_err();
        assert_eq!(e.to_string(), "port 2");
        assert!(connect_any(&[], CONNECT_TIMEOUT, &fail).unwrap().is_none());
    }

    #[test]
    fn read_bounded_refuses_more_than_max() {
        let mut r: &[u8] = b"0123456789";
        assert!(read_bounded(&mut r, 9).is_err());
        let mut r: &[u8] = b"0123456789";
        assert_eq!(read_bounded(&mut r, 10).unwrap().len(), 10);
    }

    #[test]
    fn parses_content_length_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"ok\":true}\r\n";
        let res = to_text(parse_raw(raw).unwrap());
        assert_eq!(res.status, 200);
        // Only the declared 13 bytes are taken (the trailing CRLF is excess).
        assert_eq!(res.body, "{\"ok\":true}\r\n");
    }

    #[test]
    fn parses_chunked_response() {
        let raw = b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let res = to_text(parse_raw(raw).unwrap());
        assert_eq!(res.status, 201);
        assert_eq!(res.body, "hello world");
    }

    /// Live end-to-end check of the rustls + hand-written HTTP/1.1 stack against
    /// the real production dashboard. Unauthenticated → expects a 401 bearer
    /// challenge (no side effects). Network-dependent, so ignored by default:
    ///   cargo test --release -- --ignored live_tls_smoke
    #[test]
    #[ignore]
    fn live_tls_smoke() {
        let req = HttpRequest {
            url: "https://dash.authproxy.app/api/_manifest".into(),
            method: "GET".into(),
            headers: vec![
                ("Accept".into(), "application/json".into()),
                ("User-Agent".into(), "authproxy-cli/0.1.0".into()),
            ],
            body: None,
        };
        let res = transport(&req).expect("TLS round-trip should succeed");
        eprintln!("live status = {}", res.status);
        assert_eq!(
            res.status, 401,
            "unauthenticated manifest fetch should be 401"
        );
    }

    #[test]
    fn parses_connection_close_body() {
        let raw =
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"nope\"}";
        let res = to_text(parse_raw(raw).unwrap());
        assert_eq!(res.status, 403);
        assert_eq!(res.body, "{\"error\":\"nope\"}");
    }
}
