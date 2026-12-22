#![allow(
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! Spec §18, a replacement host with issuer continuity: box B is built from nothing but box
//! A's snapshot and its `journal.export` files (no witness, configuration, keys or registry).
//! Before finalise it is `awaiting_finalise` everywhere; after, it serves the same issuer and
//! the same `sub` for the same member, while box A's tokens fail there.
mod support;
use nbm_testkit::http::{Req, Resp};
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use std::path::PathBuf;
use support::browser::{invite, Browser, AUTH, PROXY_TOKEN, SITE};
use support::oidc::{
    assert_no_key, claims, grant, jwks, kids, realm_with_routes, userinfo, verify_with, App,
};
use support::restore::{assert_awaiting, assert_paused, finalise_ok, snapshot, ALL};

const REALM: &str = "acme";

fn get(h: &Harness, path: &str) -> Resp {
    h.send(&Req::get(path).proxied(AUTH, PROXY_TOKEN))
}

fn discovery(h: &Harness) -> Resp {
    get(h, &format!("/r/{REALM}/.well-known/openid-configuration"))
}

/// What box B is built from, and what box A served.
struct FromA {
    id: String,
    iss: String,
    sub: String,
    at: String,
    snap: PathBuf,
    realm_journal: PathBuf,
    instance_journal: PathBuf,
    head: Value,
    jwks: Value,
}

fn box_a(a: &Harness, auth: &mut TestAuthenticator) -> FromA {
    let routes = json!([{"host": SITE, "route_id": "web", "roles": []}]);
    let app = realm_with_routes(a, REALM, routes);
    let s = a.admin("realm.status", json!({"realm": REALM}));
    let id = s["realm_id"].as_str().unwrap().to_owned();
    let mut ann = Browser::new(a, "192.0.2.90");
    let (status, v) = ann.enrol(&invite(a, REALM), auth, "Ann");
    assert_eq!(status, 200, "{v}");
    let g = grant(a, &mut ann, &app);
    ann.note_cookies();
    let snap = snapshot(a, REALM);
    support::wait_flushed(a);
    let r = a.admin("journal.export", json!({}));
    let files = r["files"].as_array().unwrap();
    let file = |journal: &str| {
        let f = files
            .iter()
            .find(|f| f["journal"] == journal)
            .expect("exported");
        (a.lib(&format!("export/{}", f["file"].as_str().unwrap())), f)
    };
    let (realm_journal, f) = file(&id);
    let head = json!({"seq": f["last_seq"], "hash": f["last_hash"]});
    let (instance_journal, _) = file("instance");
    FromA {
        iss: s["issuer"].as_str().unwrap().to_owned(),
        sub: claims(g["id_token"].as_str().unwrap())["sub"]
            .as_str()
            .unwrap()
            .to_owned(),
        at: g["access_token"].as_str().unwrap().to_owned(),
        jwks: jwks(a, REALM),
        id,
        snap,
        realm_journal,
        instance_journal,
        head,
    }
}

/// Box B: a fresh root with only the three files placed, then the three roles.
fn box_b(from: &FromA) -> Harness {
    let mut b = Harness::new(support::BIN);
    std::fs::copy(
        &from.snap,
        b.lib(&format!("data/realms/{}.sqlite", from.id)),
    )
    .unwrap();
    std::fs::copy(&from.instance_journal, b.lib("journal/instance.jsonl")).unwrap();
    std::fs::copy(
        &from.realm_journal,
        b.lib(&format!("journal/{}.jsonl", from.id)),
    )
    .unwrap();
    for r in ALL {
        b.spawn(r, &[]);
    }
    b
}

#[test]
fn issuer_continuity_on_a_rebuilt_box() {
    let a = Harness::start(support::BIN, &ALL);
    let mut auth = TestAuthenticator::new();
    let from = box_a(&a, &mut auth);
    let b = box_b(&from);
    b.note_secret(&from.at);

    // No configuration, witness or keys yet, and still row 4 everywhere.
    assert_awaiting(&b, REALM);
    let s = b.admin("realm.status", json!({"realm": REALM}));
    assert_eq!(s["issuer"], from.iss.as_str(), "{s}");
    assert_eq!(s["realm_id"], from.id.as_str(), "{s}");
    assert_eq!(s["realm"], REALM, "{s}");
    assert_paused(&Browser::new(&b, "192.0.2.92").gate_check("web", "/docs", true));
    assert_eq!(discovery(&b).status, 503);
    // Awaiting finalise with no configuration yet is an expected state, not a fault.
    assert!(!b.log(Role::Front).contains("config_missing"));

    let r = finalise_ok(
        &b,
        json!({"realm": REALM, "expected_journal_head": from.head}),
    );
    assert_eq!(r["journal"], "complete", "{r}");
    assert_eq!(r["configuration"], "journal", "{r}");

    let d = discovery(&b);
    assert_eq!(d.status, 200, "{}", d.text());
    let d: Value = serde_json::from_str(&d.text()).unwrap();
    assert_eq!(d["issuer"], from.iss.as_str());
    let realms = b.admin("realm.list", json!({}))["realms"].clone();
    let realms = realms.as_array().unwrap();
    assert_eq!(realms.len(), 1, "{realms:?}");
    assert_eq!(realms[0]["realm"], REALM);
    assert_eq!(realms[0]["realm_id"], from.id.as_str());

    let rotated = b.admin("client.rotate", json!({"realm": REALM, "label": "shop"}));
    let secret = rotated["client_secret"].as_str().unwrap().to_owned();
    b.note_secret(&secret);
    let app = App {
        realm: REALM.to_owned(),
        id: rotated["client_id"].as_str().unwrap().to_owned(),
        secret,
    };
    let mut ann = Browser::new(&b, "192.0.2.91");
    let (status, v) = ann.sign_in(REALM, &mut auth);
    assert_eq!(status, 200, "{v}");
    let g = grant(&b, &mut ann, &app);
    let at_b = g["access_token"].as_str().unwrap();
    verify_with(&jwks(&b, REALM), at_b, &from.iss, &app.id).expect("box B's token verifies");
    let id_token = claims(g["id_token"].as_str().unwrap());
    assert_eq!(id_token["iss"], from.iss.as_str());
    assert_eq!(id_token["sub"], from.sub.as_str());
    let u = userinfo(&b, REALM, Some(g["access_token"].as_str().unwrap()));
    assert_eq!(u.status, 200, "{}", u.text());
    let u: Value = serde_json::from_str(&u.text()).unwrap();
    assert_eq!(u["sub"], from.sub.as_str());

    // Box A's access token: the issuer string is the same, the keys are not.
    assert_eq!(userinfo(&b, REALM, Some(&from.at)).status, 401);
    let j_b = jwks(&b, REALM);
    assert!(kids(&from.jwks).is_disjoint(&kids(&j_b)));
    assert_no_key(verify_with(&j_b, &from.at, &from.iss, &app.id));

    let r = ann.follow_gate("web", "/docs");
    assert_eq!(r.status, 303, "{}", r.text());
    assert_eq!(ann.gate_check("web", "/docs", true).status, 200);
    ann.note_cookies();

    nbm_testkit::view::assert_consistent(&b.root, &from.id);
    assert!(a.scan_all().is_empty(), "{:?}", a.scan_all());
    assert!(b.scan_all().is_empty(), "{:?}", b.scan_all());
}
