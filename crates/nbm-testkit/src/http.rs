//! A raw HTTP/1.1 client over `TcpStream`: headers are sent exactly as given (raw bytes
//! allowed, repeats allowed), so tests can send what a real client or proxy never would.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(10);
const DEADLINE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct Req {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
    /// Send `Host: 127.0.0.1` when no `Host` header was given (off after [`Req::no_host`]).
    pub default_host: bool,
}

impl Req {
    #[must_use]
    pub fn new(method: &str, path: &str) -> Self {
        Self {
            method: method.to_owned(),
            path: path.to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
            default_host: true,
        }
    }

    /// Sends no `Host` header at all.
    #[must_use]
    pub fn no_host(mut self) -> Self {
        self.default_host = false;
        self
    }

    #[must_use]
    pub fn get(path: &str) -> Self {
        Self::new("GET", path)
    }

    /// Adds a header; call again to repeat a name.
    #[must_use]
    pub fn header(mut self, k: &str, v: impl AsRef<[u8]>) -> Self {
        self.headers.push((k.to_owned(), v.as_ref().to_vec()));
        self
    }

    #[must_use]
    pub fn body(mut self, body: impl AsRef<[u8]>) -> Self {
        self.body = body.as_ref().to_vec();
        self
    }

    /// The headers a trusted reverse proxy adds: `Host`, the proxy token, one forwarded
    /// client address and the forwarded scheme.
    #[must_use]
    pub fn proxied(self, host: &str, token: &str) -> Self {
        self.header("Host", host)
            .header("X-Idp-Proxy", token)
            .header("X-Forwarded-For", "192.0.2.10")
            .header("X-Forwarded-Proto", "https")
    }
}

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    /// The first header named `name` (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.all(name).into_iter().next()
    }

    /// Every header named `name` (case-insensitive), in order.
    #[must_use]
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    #[must_use]
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Sends `req` to `127.0.0.1:port` with `Connection: close` and reads the whole reply, within
/// one overall deadline. A `Host` header is added only when the request has none and
/// [`Req::no_host`] was not called.
///
/// A server may answer early and close while the request is still being written (an
/// oversized body, say): a failed write does not stop the read, and a reset after reply bytes
/// arrived returns what was read.
#[must_use]
pub fn send(port: u16, req: &Req) -> Resp {
    let deadline = Instant::now() + DEADLINE;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, TIMEOUT).expect("connect to front");
    s.set_write_timeout(Some(TIMEOUT)).expect("write timeout");
    let write_err = s.write_all(&encode(req)).err();
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "reply not complete within {DEADLINE:?}");
        // The OS refuses a timeout on a socket the peer already reset; the read below then
        // reports that reset.
        let _ = s.set_read_timeout(Some(left.min(TIMEOUT)));
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(buf.get(..n).unwrap_or_default()),
            Err(e) if !raw.is_empty() && e.kind() != std::io::ErrorKind::TimedOut => break,
            Err(e) => panic!(
                "read reply: {e} (request write: {write_err:?}, read so far {} bytes)",
                raw.len()
            ),
        }
    }
    assert!(
        !raw.is_empty(),
        "empty reply (request write: {write_err:?})"
    );
    parse(&raw)
}

fn encode(req: &Req) -> Vec<u8> {
    let mut out = format!("{} {} HTTP/1.1\r\n", req.method, req.path).into_bytes();
    let mut line = |k: &str, v: &[u8]| {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    };
    let has_host = req
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host && req.default_host {
        line("Host", b"127.0.0.1");
    }
    for (k, v) in &req.headers {
        line(k, v);
    }
    if !req.body.is_empty() {
        line("Content-Length", req.body.len().to_string().as_bytes());
    }
    line("Connection", b"close");
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&req.body);
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse(raw: &[u8]) -> Resp {
    let split = find(raw, b"\r\n\r\n").unwrap_or_else(|| {
        panic!(
            "no header terminator in reply: {:?}",
            String::from_utf8_lossy(raw)
        )
    });
    let head = String::from_utf8_lossy(raw.get(..split).unwrap_or_default()).into_owned();
    let body = raw.get(split + 4..).unwrap_or_default();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or_else(|| panic!("bad status line in {head:?}"));
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked")
    });
    let body = if chunked {
        dechunk(body)
    } else {
        body.to_vec()
    };
    Resp {
        status,
        headers,
        body,
    }
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let eol = find(b, b"\r\n").expect("chunk size line");
        let size_text = String::from_utf8_lossy(b.get(..eol).unwrap_or_default()).into_owned();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .unwrap_or_else(|_| panic!("bad chunk size {size_text:?}"));
        b = b.get(eol + 2..).unwrap_or_default();
        if size == 0 {
            return out;
        }
        out.extend_from_slice(b.get(..size).expect("chunk data"));
        b = b.get(size + 2..).unwrap_or_default();
    }
}
