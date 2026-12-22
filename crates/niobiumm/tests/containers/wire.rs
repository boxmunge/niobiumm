//! Seeding and wire helpers shared by the measured container tests: copying a
//! seeded tree into a stack root, the member rows, and one keep-alive HTTP connection.
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub use crate::containment_flow::AUTH;

/// A distinct 43-character gate cookie value per session.
pub fn cookie_value(i: usize) -> String {
    format!("{i:043}")
}

/// The SQL rows of member `i` (credential row `row`): the user, one passkey and the `member`
/// role. With a gate cookie, also a session and a gate session on `site` for that cookie.
#[allow(clippy::arithmetic_side_effects)]
pub fn member_rows(
    i: usize,
    row: usize,
    now: i64,
    site: &str,
    gate_cookie: Option<&str>,
) -> String {
    let u = format!("01jf{i:022}");
    let mut sql = format!(
        "INSERT INTO users VALUES ('{u}', randomblob(16), 'n', 'active', 0, {now}, {now});\n\
         INSERT INTO credentials (id, user_id, credential_id, passkey, name, backup_eligible, \
         backup_state, counter, created_at, flagged_counter_regression) \
         VALUES ({row}, '{u}', randomblob(16), x'00', 'key', 0, 0, 0, {now}, 0);\n\
         INSERT INTO user_roles VALUES ('{u}', 'member');\n"
    );
    if let Some(cookie) = gate_cookie {
        let cookie_hash: String = Sha256::digest(cookie.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        sql.push_str(&format!(
            "INSERT INTO sessions VALUES (x'{i:064x}', '01jf55{i:020}', '{u}', {now}, {now}, \
             {exp}, {exp}, {now}, {row}, '[\"hwk\",\"user\"]', NULL, NULL);\n\
             INSERT INTO gate_sessions VALUES (x'{cookie_hash}', '{site}', x'{i:064x}', {now});\n",
            exp = now + 86_400,
        ));
    }
    sql
}

/// Copies the seeded tree into the stack root with the contract's owners and modes (contract
/// §2.3; `deploy/prepare-mounts.sh` is the reference). The stack keeps its own proxy token.
pub fn install(from: &Path, to: &Path) {
    const SCRIPT: &str = r#"set -eu
src=$1/var/lib/niobiumm; dst=$2/var/lib/niobiumm
put() { # dir owner dirmode filemode
    cp -r --no-preserve=all "$src/$1/." "$dst/$1/"
    chown -R "$2" "$dst/$1"
    find "$dst/$1" -type d -exec chmod "$3" {} +
    find "$dst/$1" -type f -exec chmod "$4" {} +
}
put data 64103:64100 2770 660
put config 64103:64100 2750 640
put witness 64103:64100 2750 640
put journal 64103:64103 700 600
put keys 64102:64102 700 600
"#;
    let out = Command::new("sudo")
        .args(["-n", "sh", "-c", SCRIPT, "sh"])
        .arg(from)
        .arg(to)
        .output()
        .expect("run sudo");
    assert!(
        out.status.success(),
        "installing the seeded tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The request the proxy's `forward_auth` sends for a navigation on `site` with `cookie`.
pub fn gate_request(site: &str, cookie: &str, token: &str) -> Vec<u8> {
    format!(
        "GET /gate/check?route=web HTTP/1.1\r\nHost: {AUTH}\r\nX-Idp-Proxy: {token}\r\n\
         X-Forwarded-For: 192.0.2.10\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: {site}\r\n\
         X-Forwarded-Method: GET\r\nX-Forwarded-Uri: /docs\r\nSec-Fetch-Mode: navigate\r\n\
         Cookie: __Host-bm-gate={cookie}\r\n\r\n"
    )
    .into_bytes()
}

/// One HTTP/1.1 keep-alive connection; every reply must carry a `Content-Length`.
pub struct Conn {
    s: TcpStream,
    buf: Vec<u8>,
}

#[allow(clippy::arithmetic_side_effects)]
impl Conn {
    pub fn open(addr: &str) -> Self {
        let sock: SocketAddr = addr.parse().expect("front address");
        let s = TcpStream::connect_timeout(&sock, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("connect to front {addr} over the host bridge: {e}"));
        s.set_nodelay(true).expect("nodelay");
        s.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        Self { s, buf: Vec::new() }
    }

    /// Sends `req` and returns the status and head once the whole reply is read.
    pub fn exchange(&mut self, req: &[u8]) -> (u16, String) {
        let (status, head, _) = self.exchange_body(req);
        (status, head)
    }

    /// As [`Conn::exchange`], with the body.
    pub fn exchange_body(&mut self, req: &[u8]) -> (u16, String, Vec<u8>) {
        self.s.write_all(req).expect("write request");
        self.buf.clear();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(p) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            let n = self.s.read(&mut chunk).expect("read reply");
            assert!(n > 0, "front closed the connection");
            self.buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&self.buf[..head_end]).into_owned();
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("bad status line in {head:?}"));
        let len: usize = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse().expect("numeric Content-Length"))
            })
            .unwrap_or_else(|| panic!("reply without Content-Length: {head:?}"));
        while self.buf.len() < head_end + len {
            let n = self.s.read(&mut chunk).expect("read body");
            assert!(n > 0, "front closed the connection mid-body");
            self.buf.extend_from_slice(&chunk[..n]);
        }
        let body = self.buf[head_end..head_end + len].to_vec();
        (status, head, body)
    }
}

#[test]
fn member_rows_without_cookie_has_no_session() {
    let rows = member_rows(0, 1, 0, "g00.example.com", None);
    assert!(!rows.contains("sessions"), "{rows}");
    assert!(rows.contains("INSERT INTO users"));
}

#[test]
fn member_rows_with_cookie_has_both_sessions() {
    let rows = member_rows(3, 4, 0, "g00.example.com", Some(&cookie_value(3)));
    assert!(rows.contains("INSERT INTO sessions"));
    assert!(rows.contains("'g00.example.com'"));
}
