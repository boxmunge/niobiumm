#![allow(
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! R10 at the protocol level (spec §11 tests 3, 4, 5, 6 and 13): after a restore, no refresh
//! token, access token, code, gate cookie, client secret, realm session, ceremony or invite
//! from before it works again, against the `front` that served the awaiting realm (never
//! restarted). Every refusal has a positive control of the same kind in the same realm.
mod support;
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::Harness;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use support::browser::{invite, Browser, SITE};
use support::oidc::{
    assert_error, assert_no_key, authorize_path, claims, code, exchange, grant, jwks, kids,
    realm_with_routes, refresh, revoke, userinfo, verify_with, App,
};
use support::restore::{
    assert_awaiting, assert_paused, finalise_ok, put_store, raw_copy, restore_same_box,
    signin_page, snapshot, start_all, stop_all, ALL,
};

const REALM: &str = "acme";
const GATE: &str = "__Host-bm-gate";
const ANN: &str = "192.0.2.81";

/// Realm `acme` whose app client `shop` gates route `web` on [`SITE`] for any member; its
/// issuer and realm id.
fn gated(h: &Harness) -> (App, String, String) {
    let routes = json!([{"host": SITE, "route_id": "web", "roles": []}]);
    let app = realm_with_routes(h, REALM, routes);
    let s = h.admin("realm.status", json!({"realm": REALM}));
    let iss = s["issuer"].as_str().unwrap().to_owned();
    (app, iss, s["realm_id"].as_str().unwrap().to_owned())
}

fn tok(v: &Value, name: &str) -> String {
    v[name]
        .as_str()
        .unwrap_or_else(|| panic!("no {name}"))
        .to_owned()
}

/// Userinfo refuses `bearer` with the contract's challenge.
fn assert_invalid_token(h: &Harness, bearer: &str) {
    let r = userinfo(h, REALM, Some(bearer));
    assert_eq!(r.status, 401, "{}", r.text());
    let challenge = r.header("www-authenticate").expect("a challenge");
    assert!(
        challenge.ends_with("error=\"invalid_token\""),
        "{challenge}"
    );
}

fn clears_gate_cookie(r: &nbm_testkit::http::Resp) -> bool {
    (r.all("set-cookie").iter())
        .any(|c| c.starts_with(&format!("{GATE}=;")) && c.contains("Max-Age=0"))
}

/// The gate refuses the old gate cookie in `jar`: a navigation is sent to sign in again with
/// the cookie cleared, and a fetch gets `401`.
fn assert_gate_cookie_dead(h: &Harness, jar: &BTreeMap<String, String>) {
    let mut nav = Browser::with_jar(h, ANN, jar.clone());
    let r = nav.gate_check("web", "/docs", true);
    assert_eq!(r.status, 302, "{}", r.text());
    assert!(clears_gate_cookie(&r), "{:?}", r.headers);
    let mut fetch = Browser::with_jar(h, ANN, jar.clone());
    assert_eq!(fetch.gate_check("web", "/docs", false).status, 401);
}

/// The pre-restore invite's start is refused with the uniform `invite_invalid`.
fn assert_invite_invalid(r: Result<support::browser::Pending, (u16, Value)>) {
    let (status, v) = r.err().expect("a pre-restore invite started a ceremony");
    assert_eq!(
        (status, &v["error"]["code"]),
        (400, &json!("invite_invalid")),
        "{v}"
    );
}

/// How many audit records of `event` the realm's store holds.
fn audit_count(h: &Harness, id: &str, event: &str) -> i64 {
    let c = rusqlite::Connection::open_with_flags(
        support::restore::store_path(h, id),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let sql = "SELECT count(*) FROM audit WHERE event = ?1";
    c.query_row(sql, [event], |r| r.get(0)).unwrap()
}

/// `client.rotate` for `shop`: the app with its new secret, noted.
fn rotated(h: &Harness, app: &App) -> App {
    let r = h.admin("client.rotate", json!({"realm": REALM, "label": "shop"}));
    let secret = tok(&r, "client_secret");
    h.note_secret(&secret);
    App {
        realm: app.realm.clone(),
        id: app.id.clone(),
        secret,
    }
}

/// What a member's browsers held before the snapshot.
struct Before {
    ann: BTreeMap<String, String>,
    other: BTreeMap<String, String>,
    p1: support::browser::Pending,
    rt1: String,
    at1: String,
    g1: String,
    c1: String,
    /// When C1 was minted: its 60 s TTL must not be what refuses it.
    c1_at: std::time::Instant,
    i1: String,
}

fn before_snapshot(h: &Harness, app: &App, auth: &mut TestAuthenticator) -> Before {
    let mut ann = Browser::new(h, ANN);
    let (status, v) = ann.enrol(&invite(h, REALM), auth, "Ann");
    assert_eq!(status, 200, "{v}");
    let g = grant(h, &mut ann, app);
    let r = ann.follow_gate("web", "/docs");
    assert_eq!(r.status, 303, "{}", r.text());
    let g1 = ann.jar[GATE].clone();
    let c1 = code(&mut ann, app);
    let c1_at = std::time::Instant::now();
    let i1 = invite(h, REALM);
    h.note_secret(&i1);
    h.note_secret(&Browser::invite_parts(&i1).1);
    let mut other = Browser::new(h, "192.0.2.82");
    let p1 = other.start_sign_in(REALM, auth).expect("sign-in start");
    ann.note_cookies();
    other.note_cookies();
    Before {
        ann: ann.jar,
        other: other.jar,
        p1,
        rt1: tok(&g, "refresh_token"),
        at1: tok(&g, "access_token"),
        g1,
        c1,
        c1_at,
        i1,
    }
}

/// While the realm awaits finalise, every pre-restore credential gets `503`,
/// never `200` and never a `401` that tells an app to drop it.
fn assert_all_paused(h: &Harness, app: &App, b: &Before) {
    assert_eq!(refresh(h, REALM, app, &b.rt1).0, 503);
    assert_eq!(userinfo(h, REALM, Some(&b.at1)).status, 503);
    assert_eq!(revoke(h, REALM, app, &b.rt1, None).status, 503);
    let mut br = Browser::with_jar(h, ANN, b.ann.clone());
    assert_eq!(br.get_resp(&authorize_path(app)).status, 503);
    assert_paused(&br.gate_check("web", "/docs", true));
    assert_eq!(br.gate_check("web", "/docs", false).status, 503);
    let e = h.admin_refused("client.rotate", json!({"realm": REALM, "label": "shop"}));
    assert_eq!(e["code"], "realm_not_ready", "{e}");
}

#[test]
fn r10_restored_credentials_never_work_again() {
    let mut h = Harness::start(support::BIN, &ALL);
    let (app, iss, id) = gated(&h);
    let mut auth = TestAuthenticator::new();
    let b = before_snapshot(&h, &app, &mut auth);
    let j_before = jwks(&h, REALM);

    let snap = snapshot(&h, REALM);
    let head = restore_same_box(&mut h, REALM, &id, &snap);
    assert_all_paused(&h, &app, &b);

    let r = finalise_ok(&h, json!({"realm": REALM, "expected_journal_head": head}));
    assert_eq!(r["journal"], "complete", "{r}");
    assert_eq!(r["configuration"], "journal", "{r}");
    assert_eq!(r["secrets_invalidated"], 1, "{r}");
    assert!(r["sessions_ended"].as_u64().unwrap() >= 1, "{r}");
    let held_before = j_before["keys"].as_array().unwrap().len();
    assert_eq!(r["keys_retired"], held_before, "{r}");

    // The secret is gone until client.rotate; S1 is refused with a fresh code.
    let s = h.admin("realm.status", json!({"realm": REALM}));
    let shop = (s["clients"].as_array().unwrap().iter())
        .find(|c| c["label"] == "shop")
        .unwrap();
    assert_eq!(shop["has_secret"], false, "{shop}");
    // The ceremony started before the snapshot, presented before Ann signs in again: its
    // answer then carries a counter above the snapshot's, so a surviving ceremony would succeed.
    let mut other = Browser::with_jar(&h, "192.0.2.82", b.other.clone());
    // Front restarted with the restore, so the old form token is refused first; a fresh one
    // carries the old ceremony and answer to the ceremony check itself.
    let (status, v) = other.finish(&b.p1);
    assert_eq!(v["error"]["code"], "forbidden", "{status} {v}");
    let mut p1 = support::browser::Pending {
        path: b.p1.path.clone(),
        body: b.p1.body.clone(),
    };
    p1.body["form_token"] = json!(other
        .get(&format!("/r/{REALM}/sign-in"))
        .attr("data-finish-token"));
    let (status, v) = other.finish(&p1);
    assert_eq!(v["error"]["code"], "passkey_failed", "{status} {v}");
    // A missing or expired ceremony is refused before it is taken, so it leaves no audit
    // record; a surviving one that failed (a counter regression, say) would leave one.
    for event in ["signin.failed", "credential.counter_regression"] {
        assert_eq!(audit_count(&h, &id, event), 0, "{event}");
    }

    let mut ann = Browser::with_jar(&h, ANN, b.ann.clone());
    let (status, v) = ann.sign_in(REALM, &mut auth);
    assert_eq!(status, 200, "{v}");
    let fresh = code(&mut ann, &app);
    assert_error(&exchange(&h, &app, &fresh), 401, "invalid_client");
    let app2 = rotated(&h, &app);

    // The old refresh token and the old code, presented with S2.
    assert_error(&refresh(&h, REALM, &app2, &b.rt1), 400, "invalid_grant");
    assert!(
        b.c1_at.elapsed() < std::time::Duration::from_secs(60),
        "C1 outlived its TTL"
    );
    assert_error(&exchange(&h, &app2, &b.c1), 400, "invalid_grant");

    // The old access token, at userinfo and against the new key set.
    assert_invalid_token(&h, &b.at1);
    let j_after = jwks(&h, REALM);
    let (k_before, k_after) = (kids(&j_before), kids(&j_after));
    assert!(k_before.is_disjoint(&k_after), "{k_before:?} {k_after:?}");
    assert_eq!(k_after.len(), 2, "{k_after:?}");
    assert!(k_after.contains(r["active_kid"].as_str().unwrap()));
    assert_no_key(verify_with(&j_after, &b.at1, &iss, &app.id));

    // The old gate cookie and the old realm session, in a browser holding the pre-restore jar.
    assert_gate_cookie_dead(&h, &b.ann);
    let mut old = Browser::with_jar(&h, ANN, b.ann.clone());
    assert!(signin_page(&old.follow(&authorize_path(&app))));

    // The pre-restore invite, and a fresh one as its positive control.
    let mut late = Browser::new(&h, "192.0.2.83");
    let refused = late.start_enrol(&b.i1, &mut TestAuthenticator::new(), "Eve");
    assert_invite_invalid(refused);
    let fresh_invite = invite(&h, REALM);
    let (status, v) = late.enrol(&fresh_invite, &mut TestAuthenticator::new(), "Eve");
    assert_eq!(status, 200, "a post-finalise invite enrols: {v}");

    // Positive controls, on the same front.
    let g2 = grant(&h, &mut ann, &app2);
    let at2 = tok(&g2, "access_token");
    verify_with(&j_after, &at2, &iss, &app.id).expect("the new access token verifies");
    let u = userinfo(&h, REALM, Some(&at2));
    assert_eq!(u.status, 200, "{}", u.text());
    let u: Value = serde_json::from_str(&u.text()).unwrap();
    assert_eq!(u["sub"], claims(&b.at1)["sub"]);
    let (status, v) = refresh(&h, REALM, &app2, &tok(&g2, "refresh_token"));
    assert_eq!(status, 200, "{v}");
    // G1 sits next to the fresh realm session; the gate issues a new cookie.
    assert_eq!(ann.jar[GATE], b.g1);
    let r = ann.follow_gate("web", "/docs");
    assert_eq!(r.status, 303, "{}", r.text());
    assert_ne!(ann.jar[GATE], b.g1);
    assert_eq!(ann.gate_check("web", "/docs", true).status, 200);

    for br in [&ann, &old, &other, &late] {
        br.note_cookies();
    }
    nbm_testkit::view::assert_consistent(&h.root, &id);
    assert!(h.scan_all().is_empty(), "{:?}", h.scan_all());
}

/// A raw copy finalised as a gap resets the runtime and refuses the old tokens the
/// same way; the current journal starts afresh.
#[test]
fn r10_gap_restore_resets_the_same_way() {
    let mut h = Harness::start(support::BIN, &ALL);
    let (app, _, id) = gated(&h);
    let mut auth = TestAuthenticator::new();
    let (jar, rt1, at1, g1) = {
        let mut ann = Browser::new(&h, ANN);
        let (status, v) = ann.enrol(&invite(&h, REALM), &mut auth, "Ann");
        assert_eq!(status, 200, "{v}");
        let g = grant(&h, &mut ann, &app);
        assert_eq!(ann.follow_gate("web", "/docs").status, 303);
        ann.note_cookies();
        let g1 = ann.jar[GATE].clone();
        (
            ann.jar,
            tok(&g, "refresh_token"),
            tok(&g, "access_token"),
            g1,
        )
    };
    let raw = raw_copy(&mut h, &id, "raw");
    h.admin("keys.rotate", json!({"realm": REALM}));
    support::wait_flushed(&h);
    stop_all(&mut h);
    put_store(&h, &id, &raw);
    start_all(&mut h);
    assert_awaiting(&h, REALM);

    let e = h.admin_refused("restore.finalise", json!({"realm": REALM}));
    assert_eq!(e["code"], "conflict", "{e}");
    assert_eq!(e["field"], "/args/accept_journal_gap", "{e}");
    let r = finalise_ok(&h, json!({"realm": REALM, "accept_journal_gap": true}));
    assert_eq!(r["journal"], "gap", "{r}");

    let journal = std::fs::read_to_string(h.lib(&format!("journal/{id}.jsonl"))).unwrap();
    let first: Value = serde_json::from_str(journal.lines().next().unwrap()).unwrap();
    assert_eq!(first["event"], "journal.started", "{first}");
    assert!(first["subject"]["superseded_file"].is_string(), "{first}");
    let superseded = std::fs::read_dir(h.lib("journal")).unwrap();
    let prefix = format!("{id}.jsonl.superseded-");
    let n = (superseded.map(|e| e.unwrap().file_name()))
        .filter(|n| n.to_string_lossy().starts_with(&prefix))
        .count();
    assert_eq!(n, 1);

    let app2 = rotated(&h, &app);
    assert_error(&refresh(&h, REALM, &app2, &rt1), 400, "invalid_grant");
    assert_invalid_token(&h, &at1);
    assert_gate_cookie_dead(&h, &jar);

    let mut ann = Browser::with_jar(&h, ANN, jar);
    assert_eq!(ann.jar[GATE], g1);
    let (status, v) = ann.sign_in(REALM, &mut auth);
    assert_eq!(status, 200, "{v}");
    grant(&h, &mut ann, &app2);
    assert_eq!(ann.follow_gate("web", "/docs").status, 303);
    assert_eq!(ann.gate_check("web", "/docs", true).status, 200);
    ann.note_cookies();
    assert!(h.scan_all().is_empty(), "{:?}", h.scan_all());
}
