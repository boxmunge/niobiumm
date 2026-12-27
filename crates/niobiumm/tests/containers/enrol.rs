//! A real passkey enrolment through `front` in the built image, on the reference compose stack
//! with its read-only root filesystem. The invite finish writes well over SQLite's
//! 64 KiB in-memory sub-journal limit inside its `effects` savepoint; with nowhere to spill, that
//! once failed with an I/O error and answered `503` (`no such savepoint: effects`). The process
//! harness runs with a writable `/tmp`, so only a container can catch it.
//!
//! It also has admin write the store after `front` has opened it under its own user: in the
//! sticky store directory, with `fs.protected_regular=2`, admin could not open for writing a
//! `-wal` or `-shm` that `front` had made, and SQLite fell back to read-only.
use crate::containment_flow::AUTH;
use crate::stack::Stack;
use crate::wire::Conn;
use nbm_testkit::assert_success_envelope;
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const ORIGIN: &str = "https://auth.example.com";
const SLUG: &str = "acme";

/// A cookie jar and one connection to `front`, with the headers the proxy adds.
struct Client {
    conn: Conn,
    token: String,
    jar: BTreeMap<String, String>,
}

impl Client {
    /// Sends one request; returns the status and the body, keeping any cookies set.
    fn send(&mut self, method: &str, path: &str, body: Option<&Value>) -> (u16, String) {
        let cookies: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let body = body.map(Value::to_string).unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {AUTH}\r\nX-Idp-Proxy: {}\r\n\
             X-Forwarded-For: 192.0.2.10\r\nX-Forwarded-Proto: https\r\n\
             Content-Length: {}\r\n",
            self.token,
            body.len()
        );
        if !cookies.is_empty() {
            req.push_str(&format!("Cookie: {}\r\n", cookies.join("; ")));
        }
        if method == "POST" {
            req.push_str(&format!(
                "Origin: {ORIGIN}\r\nContent-Type: application/json\r\n"
            ));
        }
        req.push_str("\r\n");
        req.push_str(&body);
        let (status, head, bytes) = self.conn.exchange_body(req.as_bytes());
        for line in head.lines() {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            if !k.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let pair = v.trim().split(';').next().unwrap_or_default();
            if let Some((name, value)) = pair.split_once('=') {
                self.jar.insert(name.to_owned(), value.to_owned());
            }
        }
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// The value of attribute `name` in `html`.
fn attr(html: &str, name: &str) -> String {
    let rest = html
        .split(&format!(" {name}=\""))
        .nth(1)
        .unwrap_or_else(|| panic!("no {name} on the invite page"));
    rest.split('"').next().unwrap_or_default().to_owned()
}

fn admin(s: &Stack, op: &str, args: Value) -> Value {
    let reply = s.admin_call(op, args);
    assert_success_envelope(op, &reply);
    reply["result"].clone()
}

/// Invites `name` and enrols them through `front` with a passkey, in a browser of their own;
/// returns the finish reply.
fn enrol(s: &Stack, name: &str, realm_admin: bool) -> Value {
    let invite = admin(
        s,
        "invite.create",
        json!({"realm": SLUG, "roles": ["member"], "name_hint": name, "realm_admin": realm_admin}),
    );
    let url = invite["url"].as_str().expect("invite url");
    let (head, token) = url.split_once('#').expect("invite url has a fragment");
    let path = head
        .strip_prefix(ORIGIN)
        .expect("invite url on the auth host");

    let mut c = Client {
        conn: Conn::open(&s.front_addr()),
        token: s.proxy_token(),
        jar: BTreeMap::new(),
    };
    let (status, page) = c.send("GET", path, None);
    assert_eq!(status, 200, "GET {path}: {page}");
    let start = json!({"form_token": attr(&page, "data-start-token"), "token": token});
    let (status, text) = c.send("POST", &format!("{path}/start"), Some(&start));
    assert_eq!(status, 200, "invite start: {text}");
    let started: Value = serde_json::from_str(&text).expect("start reply is JSON");
    let credential =
        TestAuthenticator::new().register(&started["options"], ORIGIN, &Knobs::default());
    let finish = json!({"form_token": attr(&page, "data-finish-token"),
        "ceremony": started["ceremony"], "credential": credential, "display_name": name});
    let (status, text) = c.send("POST", &format!("{path}/finish"), Some(&finish));
    assert_eq!(
        status,
        200,
        "invite finish: {text}\nfront's log:\n{}",
        s.logs("front")
    );
    let done: Value = serde_json::from_str(&text).expect("finish reply is JSON");
    done
}

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn passkey_enrolment_through_read_only_front() {
    let regular = std::fs::read_to_string("/proc/sys/fs/protected_regular")
        .expect("read fs.protected_regular");
    assert_eq!(
        regular.trim(),
        "2",
        "fs.protected_regular must be 2 here, or the admin write below proves nothing"
    );
    let s = Stack::prepare("enrol");
    s.up_wait();
    let spec = json!({"auth_host": AUTH, "display_name": SLUG, "roles": ["member"],
        "clients": []});
    admin(
        &s,
        "realm.apply",
        json!({"realm": SLUG, "expected_revision": 0, "spec": spec}),
    );
    let done = enrol(&s, "Ann", true);
    assert_eq!(done["next"], format!("/r/{SLUG}/account"));
    let members = admin(&s, "member.list", json!({"realm": SLUG}));
    assert_eq!(
        members["members"].as_array().map(Vec::len),
        Some(1),
        "the enrolled member is not listed: {members}"
    );
    // Front still holds the store open from the finish; admin writes it again: an invite, a
    // member change, the flush of what the finish staged, and a snapshot.
    // (an invite and an enrolment of an ordinary member Bob)
    enrol(&s, "Bob", false);
    let members = admin(&s, "member.list", json!({"realm": SLUG}));
    let bob = members["members"]
        .as_array()
        .and_then(|m| m.iter().find(|m| m["realm_admin"] == false));
    let user = bob.map(|m| m["user_id"].clone()).expect("Bob is listed");
    admin(
        &s,
        "member.disable",
        json!({"realm": SLUG, "user_id": user}),
    );
    let flushed = (0..30).any(|_| {
        let h = admin(&s, "health", json!({}));
        let pending = h["realms"]
            .as_array()
            .and_then(|r| r.iter().find(|r| r["realm"] == SLUG))
            .map(|r| r["journal_pending"].clone());
        if pending == Some(json!(0)) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        false
    });
    assert!(
        flushed,
        "the staged events were not flushed:\n{}",
        s.logs("admin")
    );
    admin(&s, "export.snapshot", json!({"realm": SLUG}));
    let realms = s.root().join("var/lib/niobiumm/data/realms");
    let mut stat = std::process::Command::new("sudo");
    stat.args([
        "-n",
        "sh",
        "-c",
        r#"stat -c '%u' "$1"/*.sqlite-wal "$1"/*.sqlite-shm"#,
        "sh",
    ])
    .arg(&realms);
    let out = stat.output().expect("run sudo stat");
    let owners = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "stat the store's side files: {out:?}");
    assert_eq!(
        owners.lines().collect::<Vec<_>>(),
        ["64103", "64103"],
        "the store's -wal and -shm are admin's"
    );
}
