#![allow(
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! R23: sessions, gate sessions and refresh families ended after a snapshot stay ended after
//! it is restored. The reset deletes them (finalise step 6); and rows copied back from the
//! snapshot afterwards still fail, because every validity check also requires
//! `created_at >= restore_epoch` and the epoch is strictly later than the newest copied row.
mod support;
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::Harness;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use support::browser::{invite, Browser, SITE};
use support::oidc::{
    assert_error, authorize_path, events, grant, journal, realm_with_routes, refresh, revoke, App,
};
use support::restore::{
    epoch_of, finalise_ok, restore_same_box, signin_page, snapshot, store_path, tick_past, ALL,
};

const REALM: &str = "acme";
const GATE: &str = "__Host-bm-gate";
const ANN: &str = "192.0.2.83";
const BOB: &str = "192.0.2.84";
/// The runtime tables a copy-back puts back.
const TABLES: [&str; 4] = ["sessions", "gate_sessions", "families", "refresh_tokens"];

/// Realm `acme` whose app client `shop` gates route `web` on [`SITE`]; its realm id.
fn gated(h: &Harness) -> (App, String) {
    let app = realm_with_routes(
        h,
        REALM,
        json!([{"host": SITE, "route_id": "web", "roles": []}]),
    );
    let s = h.admin("realm.status", json!({"realm": REALM}));
    (app, s["realm_id"].as_str().unwrap().to_owned())
}

/// A member at `ip` with a grant and a gate session: their jar and refresh token.
fn member(
    h: &Harness,
    app: &App,
    ip: &str,
    name: &str,
    auth: &mut TestAuthenticator,
) -> (BTreeMap<String, String>, String) {
    let mut br = Browser::new(h, ip);
    let (status, v) = br.enrol(&invite(h, REALM), auth, name);
    assert_eq!(status, 200, "{v}");
    let g = grant(h, &mut br, app);
    let r = br.follow_gate("web", "/docs");
    assert_eq!(r.status, 303, "{}", r.text());
    br.note_cookies();
    (br.jar, g["refresh_token"].as_str().unwrap().to_owned())
}

/// The sessions live in `snap` and the newest `created_at` of its runtime rows.
fn snapshot_counts(snap: &Path) -> (i64, i64) {
    // Immutable: a read-only open of a WAL-mode file would leave -wal and -shm beside it.
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let c = rusqlite::Connection::open_with_flags(
        format!("file:{}?immutable=1", snap.display()),
        flags,
    )
    .unwrap();
    let live: i64 = c
        .query_row(
            "SELECT count(*) FROM sessions WHERE ended_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let max = TABLES
        .map(|t| format!("SELECT max(created_at) AS c FROM {t}"))
        .join(" UNION ALL ");
    let newest: i64 = c
        .query_row(&format!("SELECT max(c) FROM ({max})"), [], |r| r.get(0))
        .unwrap();
    (live, newest)
}

/// Puts the snapshot's runtime rows back into the live store under the running roles. A
/// conflict would mean the reset left a row behind, so plain `INSERT` is used.
fn copy_back(h: &Harness, id: &str, snap: &Path) {
    let c = rusqlite::Connection::open(store_path(h, id)).unwrap();
    c.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    c.execute("ATTACH ?1 AS s", [snap.to_str().unwrap()])
        .unwrap();
    for t in TABLES {
        let n = c
            .execute(&format!("INSERT INTO {t} SELECT * FROM s.{t}"), [])
            .unwrap();
        assert!(n > 0, "{t}: no rows copied back");
    }
    c.execute("DETACH s", []).unwrap();
}

/// Neither pre-restore jar signs in silently or passes the gate, and both refresh tokens
/// (RT_a, and RT_b which was revoked after the snapshot) are refused.
fn assert_ended(
    h: &Harness,
    app: &App,
    jars: [(&str, &BTreeMap<String, String>); 2],
    rts: [&str; 2],
) {
    for (ip, jar) in jars {
        let mut br = Browser::with_jar(h, ip, jar.clone());
        assert!(signin_page(&br.follow(&authorize_path(app))), "{ip}");
        let mut br = Browser::with_jar(h, ip, jar.clone());
        let r = br.gate_check("web", "/docs", true);
        assert_eq!(r.status, 302, "{ip}: {}", r.text());
        assert!(
            !br.jar.contains_key(GATE),
            "{ip}: the gate cookie is cleared"
        );
    }
    for rt in rts {
        assert_error(&refresh(h, REALM, app, rt), 400, "invalid_grant");
    }
}

#[test]
fn r23_ended_sessions_stay_ended_even_copied_back() {
    let mut h = Harness::start(support::BIN, &ALL);
    let (app, id) = gated(&h);
    let mut auth_a = TestAuthenticator::new();
    let (jar_a, rt_a) = member(&h, &app, ANN, "Ann", &mut auth_a);
    let (jar_b, rt_b) = member(&h, &app, BOB, "Bob", &mut TestAuthenticator::new());

    let at_snap = journal(&h).len();
    let snap = snapshot(&h, REALM);
    let mut ann = Browser::with_jar(&h, ANN, jar_a.clone());
    let (status, v) = ann.account_action(REALM, "sign-out", json!({}));
    assert_eq!(status, 200, "{v}");
    assert_eq!(revoke(&h, REALM, &app, &rt_b, None).status, 200);
    let lines = journal(&h);
    let after: Vec<Value> = lines[at_snap..].to_vec();
    let ended = events(&after, "session.ended");
    assert!(ended.iter().any(|l| l["origin"] == "front"), "{after:#?}");
    ann.note_cookies();
    drop(ann);

    let (live_at_snap, max_created) = snapshot_counts(&snap);
    let head = restore_same_box(&mut h, REALM, &id, &snap);
    tick_past(max_created);
    let r = finalise_ok(&h, json!({"realm": REALM, "expected_journal_head": head}));
    assert_eq!(r["sessions_ended"], live_at_snap, "{r}");
    assert!(epoch_of(&h, &id) > max_created);

    let rotated = h.admin("client.rotate", json!({"realm": REALM, "label": "shop"}));
    let secret = rotated["client_secret"].as_str().unwrap().to_owned();
    h.note_secret(&secret);
    let app2 = App {
        realm: app.realm.clone(),
        id: app.id.clone(),
        secret,
    };

    // The reset half: the rows are gone.
    assert_ended(&h, &app2, [(ANN, &jar_a), (BOB, &jar_b)], [&rt_a, &rt_b]);
    // The epoch half: the snapshot's rows are back, and still refused.
    copy_back(&h, &id, &snap);
    assert_ended(&h, &app2, [(ANN, &jar_a), (BOB, &jar_b)], [&rt_a, &rt_b]);

    // Positive control: Ann signs in again, then a grant and the gate succeed.
    let mut ann = Browser::with_jar(&h, ANN, jar_a);
    let (status, v) = ann.sign_in(REALM, &mut auth_a);
    assert_eq!(status, 200, "{v}");
    grant(&h, &mut ann, &app2);
    assert_eq!(ann.follow_gate("web", "/docs").status, 303);
    assert_eq!(ann.gate_check("web", "/docs", true).status, 200);
    ann.note_cookies();
    assert!(h.scan_all().is_empty(), "{:?}", h.scan_all());
}
