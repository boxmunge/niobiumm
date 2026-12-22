#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! The box the OpenID conformance job (`conformance/`, `.github/workflows/conformance.yml`)
//! points the suite at: the real binary with the realm `conf` on `auth.example.com`, two app
//! clients for the suite, one seeded member, and `front` started with the conformance-suite shims
//! (`--conformance-autologin`, `--conformance-pkce-waiver` for both clients). It is not a test
//! of its own and is ignored in normal runs; the job starts it with `--ignored --nocapture`.
//!
//! `front` listens on a random loopback port; a relay on `0.0.0.0:7441` (front's own port,
//! contract §2.2) lets the proxy container reach it. Once everything is up, the box writes
//! `target/conformance/config.json` (renamed into place, so its presence means ready) and
//! serves until killed.
mod support;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use support::browser::PROXY_TOKEN;
use support::{apply_args, client, sql, BIN, USER};

const REALM: &str = "conf";
const AUTH_HOST: &str = "auth.example.com";
/// Where the suite's browser is sent back (its alias is `niobiumm`) and where it is sent
/// after a logout. A registered redirect URI has no port (contract schema), so the suite is
/// served on 443.
const CALLBACK: &str = "https://localhost.emobix.co.uk/test/a/niobiumm/callback";
const POST_LOGOUT: &str = "https://localhost.emobix.co.uk/test/a/niobiumm/post_logout_redirect";
const RELAY_PORT: u16 = 7441;

/// The realm spec holding the first `labels.len()` suite clients.
fn realm_spec(labels: &[&str]) -> Value {
    let clients: Vec<Value> = labels
        .iter()
        .map(|l| {
            let mut c = client(l, "unused.example.com", &["member"], json!([]));
            c["redirect_uris"] = json!([CALLBACK]);
            c["post_logout_redirect_uris"] = json!([POST_LOGOUT]);
            c
        })
        .collect();
    json!({"auth_host": AUTH_HOST, "display_name": REALM, "roles": ["member"], "clients": clients})
}

/// Forwards every connection on the relay port to `front`.
fn relay(front: u16) {
    let listener = TcpListener::bind(("0.0.0.0", RELAY_PORT))
        .unwrap_or_else(|e| panic!("cannot listen on port {RELAY_PORT}: {e}"));
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            std::thread::spawn(move || pipe(&conn, front));
        }
    });
}

fn pipe(conn: &TcpStream, front: u16) {
    let up = TcpStream::connect(("127.0.0.1", front)).expect("front accepts the relay");
    let (mut from, mut to) = (conn.try_clone().unwrap(), up.try_clone().unwrap());
    let forward = std::thread::spawn(move || {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
    let (mut up, mut conn) = (up, conn.try_clone().unwrap());
    let _ = std::io::copy(&mut up, &mut conn);
    let _ = conn.shutdown(Shutdown::Write);
    let _ = forward.join();
}

#[test]
#[ignore = "started by the conformance job; serves until killed"]
fn conformance_box() {
    let mut h = Harness::new(BIN);
    h.spawn(Role::Signer, &[]);
    h.spawn(Role::Admin, &[]);
    let mut minted = Vec::new();
    let mut realm_id = String::new();
    for labels in [&["suite-one"][..], &["suite-one", "suite-two"][..]] {
        let revision = if minted.is_empty() {
            0
        } else {
            h.admin("realm.status", json!({"realm": REALM}))["revision"]
                .as_u64()
                .unwrap()
        };
        let mint = labels[labels.len() - 1];
        let args = apply_args(REALM, revision, realm_spec(labels), Some(mint));
        let r = h.admin("realm.apply", args);
        realm_id = r["realm_id"].as_str().unwrap().to_owned();
        let (id, secret) = (
            r["secret"]["client_id"].clone(),
            r["secret"]["client_secret"].clone(),
        );
        h.note_secret(secret.as_str().unwrap());
        minted.push(json!({"client_id": id, "client_secret": secret}));
    }
    sql(
        &h,
        &realm_id,
        &nbm_testkit::seed::member_sql(USER, "Conformance User", false, 1, 1),
    );
    let mut flags = vec!["--conformance-autologin", USER];
    let ids: Vec<String> = minted
        .iter()
        .map(|c| c["client_id"].as_str().unwrap().to_owned())
        .collect();
    for id in &ids {
        flags.extend(["--conformance-pkce-waiver", id.as_str()]);
    }
    h.spawn_with(Role::Front, &[], &flags);
    h.wait_ready(Role::Front);
    relay(h.front_port.expect("front runs"));

    let out = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/conformance");
    std::fs::create_dir_all(&out).unwrap();
    let logs: Vec<Value> = [Role::Signer, Role::Admin, Role::Front]
        .iter()
        .map(|r| json!(h.log_path(*r)))
        .collect();
    let ready = json!({
        "issuer": format!("https://{AUTH_HOST}/r/{REALM}"),
        "proxy_token": PROXY_TOKEN,
        "user": USER,
        "clients": minted,
        "logs": logs,
    });
    let tmp = out.join("config.json.tmp");
    std::fs::write(&tmp, ready.to_string()).unwrap();
    std::fs::rename(&tmp, out.join("config.json")).unwrap();
    println!(
        "conformance box ready: {}",
        out.join("config.json").display()
    );
    loop {
        std::thread::park();
    }
}
