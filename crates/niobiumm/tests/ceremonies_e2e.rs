#![allow(
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! The ceremonies end to end against the real binary: a member is invited, enrols, signs out
//! and in, re-authenticates, adds and renames a passkey and removes the first, all through
//! the pages' own endpoints with a software authenticator. Faults, disablement and timing
//! are in `ceremonies_faults_e2e.rs`.
mod support;
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::snapshot::StoreSnapshot;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use support::browser::{invite, up, Browser, SLUG};

fn member(h: &Harness) -> Value {
    let r = h.admin("member.list", json!({"realm": SLUG}));
    assert_eq!(r["members"].as_array().unwrap().len(), 1, "{r}");
    r["members"][0].clone()
}

#[test]
fn invite_enrol_sign_in_add_remove_end_to_end() {
    let (h, _) = up();
    let mut auth = TestAuthenticator::new();
    let mut b = Browser::new(&h, "192.0.2.21");
    let (status, v) = b.enrol(&invite(&h, SLUG), &mut auth, "Ann");
    assert_eq!(status, 200, "{v}");
    assert_eq!(v, json!({"next": "/r/acme/account"}));
    assert_eq!(member(&h)["passkeys"], 1);

    let (status, v) = b.account_action(SLUG, "sign-out", json!({}));
    assert_eq!(status, 200, "{v}");
    assert!(!b.jar.keys().any(|k| k.starts_with("__Host-nbm-s-")));
    assert_eq!(b.get_resp("/r/acme/account").status, 303);

    let (status, v) = b.sign_in(SLUG, &mut auth);
    assert_eq!(status, 200, "{v}");
    let m = member(&h);
    assert_eq!(
        (m["passkeys"].clone(), m["state"].clone()),
        (json!(1), json!("active"))
    );
    assert!(m["last_sign_in_at"].is_string(), "{m}");

    let (status, v) = b.reauth(SLUG, &mut auth);
    assert_eq!((status, &v["ok"]), (200, &json!(true)), "{v}");
    assert!(v["recent_until"].is_i64(), "{v}");

    let add = b.start_add(SLUG, &mut auth).expect("add start");
    let (status, v) = b.finish(&add);
    assert_eq!(status, 200, "{v}");
    assert_eq!(member(&h)["passkeys"], 2);

    let rows = b.account(SLUG).passkeys();
    assert_eq!(rows.len(), 2, "{rows:?}");
    let (status, v) = b.account_action(
        SLUG,
        "passkeys/rename",
        json!({"passkey": rows[1].0, "name": "Laptop"}),
    );
    assert_eq!(status, 200, "{v}");
    let (status, v) = b.account_action(SLUG, "passkeys/remove", json!({"passkey": rows[0].0}));
    assert_eq!(status, 200, "{v}");
    // The first passkey made this session, so removing it ended the session.
    assert_eq!(b.get_resp("/r/acme/account").status, 303);
    let (status, v) = b.sign_in(SLUG, &mut auth);
    assert_eq!(status, 200, "{v}");
    let after = b.account(SLUG).passkeys();
    assert_eq!(after, [(rows[1].0, "Laptop".to_owned())]);
    assert_eq!(member(&h)["passkeys"], 1);

    support::wait_flushed(&h);
    assert!(h.scan_all().is_empty());
}

#[test]
fn r24_invite_url_fragment_only() {
    let (h, _) = up();
    let url = invite(&h, SLUG);
    let token = url.split_once('#').unwrap().1;
    let body = token.strip_prefix("nbmiv_").expect("nbmiv_ prefix");
    assert_eq!(body.len(), 43, "{url}");
    assert!(body
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    assert!(
        url.starts_with("https://auth.example.com/r/acme/invite#"),
        "{url}"
    );
    let mut b = Browser::new(&h, "192.0.2.22");
    let (status, v) = b.enrol(&url, &mut TestAuthenticator::new(), "Ann");
    assert_eq!(status, 200, "{v}");
    // A request in the log means everything before it is there too.
    let _ = b.get_resp("/r/acme/sign-in");
    let log = h.log(Role::Front);
    // Front's stdout is JSON lines; its stderr (the other lines) is plain text.
    let lines: Vec<Value> = log
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| serde_json::from_str(l).expect("a JSON log line"))
        .collect();
    assert!(lines.iter().any(|v| v["event"] == "request"));
    for v in &lines {
        let line = v.to_string();
        for field in ["route", "msg"] {
            let text = v[field].as_str().unwrap_or_default();
            assert!(!text.contains("nbmiv_"), "{field} in {line}");
        }
    }
    assert!(h.scan_all().is_empty());
}

#[test]
fn anonymous_ceremony_paths_write_only_ceremonies_and_buckets() {
    let (h, id) = up();
    let mut auth = TestAuthenticator::new();
    let (status, v) = Browser::new(&h, "192.0.2.23").enrol(&invite(&h, SLUG), &mut auth, "Ann");
    assert_eq!(status, 200, "{v}");
    let store = h.lib(&format!("data/realms/{id}.sqlite"));
    let mut b = Browser::new(&h, "192.0.2.24");
    // Each step may add one ceremony row and move buckets, and nothing else.
    let mut last = StoreSnapshot::take(&store);
    let mut step = |name: &str| {
        let now = StoreSnapshot::take(&store);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            last.assert_anonymous_writes_only(&now);
        }))
        .unwrap_or_else(|_| panic!("{name} wrote outside ceremonies and rate_buckets"));
        last = now;
    };
    let sign_in = b.get("/r/acme/sign-in");
    step("GET sign-in");
    let invite_page = b.get("/r/acme/invite");
    step("GET invite");
    let (status, started) = b.post(
        "/r/acme/sign-in/start",
        &json!({"form_token": sign_in.attr("data-start-token")}),
    );
    assert_eq!(status, 200, "{started}");
    step("sign-in start");
    let bad_token = format!("nbmiv_{}", "A".repeat(43));
    let (status, v) = b.post(
        "/r/acme/invite/start",
        &json!({"form_token": invite_page.attr("data-start-token"), "token": bad_token}),
    );
    assert_ne!(status, 200, "{v}");
    step("invalid invite start");
    let cred = auth.authenticate(
        &started["options"],
        support::browser::ORIGIN,
        &Default::default(),
    );
    let unknown: String = started["ceremony"]
        .as_str()
        .unwrap()
        .chars()
        .rev()
        .collect();
    let (status, v) = b.post(
        "/r/acme/sign-in/finish",
        &json!({"form_token": sign_in.attr("data-finish-token"), "ceremony": unknown,
                "credential": cred, "txn": null}),
    );
    assert_ne!(status, 200, "{v}");
    step("finish with an unknown ceremony");
    assert!(h.scan_all().is_empty());
}
