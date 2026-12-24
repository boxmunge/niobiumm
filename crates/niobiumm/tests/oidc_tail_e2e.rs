#![allow(
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! The OIDC tail end to end against the real binary: refresh rotation, userinfo, `/revoke`
//! and end-session, their refusals and their journal lines (R01, R02, R19, R26, R40 front
//! half). Every refresh token, access token, ID token, hint and cookie is noted, and each test
//! ends with the secret scan; the first test's journal is checked against contract v2's line
//! schema.
mod support;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use support::browser::Browser;
use support::oidc::{
    assert_error, claims, enrolled, events, grant, journal, refresh, revoke, userinfo, SIGNED_OUT,
};

const SESSION: &str = "__Host-nbm-s-acme";

fn start() -> Harness {
    Harness::start(support::BIN, &[Role::Signer, Role::Admin, Role::Front])
}

fn tok<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name]
        .as_str()
        .unwrap_or_else(|| panic!("no {name} in {v}"))
}

fn assert_clean(h: &Harness, br: &Browser<'_>) {
    br.note_cookies();
    assert!(h.scan_all().is_empty());
}

/// Userinfo answers `401` with the contract's challenge.
fn assert_refused(h: &Harness, realm: &str, bearer: Option<&str>) {
    let r = userinfo(h, realm, bearer);
    assert_eq!(r.status, 401, "{}", r.text());
    let challenge = r.header("www-authenticate").expect("a challenge");
    assert!(
        challenge.ends_with("error=\"invalid_token\""),
        "{challenge}"
    );
}

#[test]
fn oidc_tail_end_to_end() {
    let h = start();
    let mut br = Browser::new(&h, "192.0.2.51");
    let (app, _auth) = enrolled(&h, &mut br, "acme", "Ann");
    let g = grant(&h, &mut br, &app);
    let sid = claims(tok(&g, "id_token"))["sid"].clone();

    // Refresh twice: each answer rotates the token and keeps the session's sid.
    let r1 = refresh(&h, "acme", &app, tok(&g, "refresh_token"));
    assert_eq!(r1.0, 200, "{}", r1.1);
    assert_ne!(r1.1["refresh_token"], g["refresh_token"]);
    let r2 = refresh(&h, "acme", &app, tok(&r1.1, "refresh_token"));
    assert_eq!(r2.0, 200, "{}", r2.1);
    assert_eq!(claims(tok(&r2.1, "id_token"))["sid"], sid);

    // Userinfo, then revoke the access token: userinfo refuses it at once.
    let at = tok(&r2.1, "access_token");
    let ui = userinfo(&h, "acme", Some(at));
    assert_eq!(ui.status, 200, "{}", ui.text());
    let body: Value = serde_json::from_str(&ui.text()).unwrap();
    assert_eq!(body["name"], "Ann");
    assert_eq!(body["sub"], claims(at)["sub"]);
    let r = revoke(&h, "acme", &app, at, Some("access_token"));
    assert_eq!((r.status, r.text().as_str()), (200, ""));
    assert_refused(&h, "acme", Some(at));

    // Revoke the refresh token: the family is gone.
    let rt = tok(&r2.1, "refresh_token");
    assert_eq!(revoke(&h, "acme", &app, rt, None).status, 200);
    assert_error(&refresh(&h, "acme", &app, rt), 400, "invalid_grant");

    // A new grant, then end-session with the hint and a registered redirect.
    let g2 = grant(&h, &mut br, &app);
    let hint = tok(&g2, "id_token");
    let pairs = [
        ("id_token_hint", hint),
        ("client_id", app.id.as_str()),
        ("post_logout_redirect_uri", SIGNED_OUT),
        ("state", "bye"),
    ];
    let resp = br.end_session("acme", &pairs);
    assert_eq!(resp.status, 303, "{}", resp.text());
    assert_eq!(
        resp.header("location"),
        Some(&*format!("{SIGNED_OUT}?state=bye"))
    );
    assert!(!br.jar.contains_key(SESSION), "the cookie is cleared");
    assert_error(
        &refresh(&h, "acme", &app, tok(&g2, "refresh_token")),
        400,
        "invalid_grant",
    );
    assert_refused(&h, "acme", Some(tok(&g2, "access_token")));

    let lines = journal(&h);
    let reasons: Vec<&Value> = events(&lines, "family.revoked")
        .iter()
        .map(|l| &l["subject"]["reason"])
        .collect();
    assert!(reasons.contains(&&json!("revoked")), "{reasons:?}");
    assert_eq!(events(&lines, "jti.denied").len(), 1);
    assert_eq!(events(&lines, "session.ended").len(), 1);
    assert!(events(&lines, "journal.refused").is_empty());
    support::journal_lines_match_contract_schema(&h);
    assert_clean(&h, &br);
}

#[test]
fn r26_reuse_end_to_end() {
    let h = start();
    let mut br = Browser::new(&h, "192.0.2.52");
    let (app, _auth) = enrolled(&h, &mut br, "acme", "Ann");
    let g = grant(&h, &mut br, &app);
    let second = refresh(&h, "acme", &app, tok(&g, "refresh_token"));
    assert_eq!(second.0, 200, "{}", second.1);
    let first = refresh(&h, "acme", &app, tok(&second.1, "refresh_token"));
    assert_eq!(first.0, 200, "{}", first.1);

    // A token two generations old is reuse: it revokes the family, the newest token included.
    assert_error(
        &refresh(&h, "acme", &app, tok(&g, "refresh_token")),
        400,
        "invalid_grant",
    );
    assert_error(
        &refresh(&h, "acme", &app, tok(&first.1, "refresh_token")),
        400,
        "invalid_grant",
    );
    assert_refused(&h, "acme", Some(tok(&first.1, "access_token")));

    // The realm session is untouched: the browser still signs on silently.
    assert!(br.jar.contains_key(SESSION));
    grant(&h, &mut br, &app);
    let lines = journal(&h);
    let reasons: Vec<&Value> = events(&lines, "family.revoked")
        .iter()
        .map(|l| &l["subject"]["reason"])
        .collect();
    assert_eq!(reasons, [&json!("reuse")]);
    assert!(events(&lines, "session.ended").is_empty());
    assert_clean(&h, &br);
}

/// Spec §18.2, "a second, unrelated app": realm A's tokens and hint mean nothing to realm B.
#[test]
fn r19_refresh_and_userinfo_never_cross_realms() {
    let h = start();
    let mut br = Browser::new(&h, "192.0.2.53");
    let (a, _auth_a) = enrolled(&h, &mut br, "a", "Ann");
    let (b, _auth_b) = enrolled(&h, &mut br, "b", "Bob");
    let ga = grant(&h, &mut br, &a);

    // A's refresh token at B's `/token`, with B's own secret.
    assert_error(
        &refresh(&h, "b", &b, tok(&ga, "refresh_token")),
        400,
        "invalid_grant",
    );
    // A's access token at B's userinfo.
    assert_refused(&h, "b", Some(tok(&ga, "access_token")));
    // A's hint at B's end-session, by a browser holding B's session: B's keys do not verify
    // it, so it is no hint, and the confirmation page ends nothing.
    let resp = br.end_session("b", &[("id_token_hint", tok(&ga, "id_token"))]);
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert!(
        resp.text().contains("end-session-confirm"),
        "{}",
        resp.text()
    );
    assert!(br.jar.contains_key("__Host-nbm-s-b"));
    grant(&h, &mut br, &b);

    // None of that touched A: its token still refreshes, once.
    let r = refresh(&h, "a", &a, tok(&ga, "refresh_token"));
    assert_eq!(r.0, 200, "{}", r.1);
    assert_clean(&h, &br);
}

#[test]
fn r40_revoke_families_refresh_fails_at_once() {
    let h = start();
    let mut br = Browser::new(&h, "192.0.2.54");
    let (app, _auth) = enrolled(&h, &mut br, "acme", "Ann");
    let g = grant(&h, &mut br, &app);
    let at = tok(&g, "access_token");
    assert_eq!(userinfo(&h, "acme", Some(at)).status, 200);

    let r = h.admin(
        "client.rotate",
        json!({"realm": "acme", "label": "shop", "revoke_previous": false, "revoke_families": true}),
    );
    h.note_secret(r["client_secret"].as_str().unwrap());
    assert_eq!(r["families_revoked"], 1, "{r}");
    // The old secret still authenticates (it is valid for its grace period), so this is the
    // family's refusal, not the client's.
    assert_error(
        &refresh(&h, "acme", &app, tok(&g, "refresh_token")),
        400,
        "invalid_grant",
    );
    assert_refused(&h, "acme", Some(at));
    assert_clean(&h, &br);
}

#[test]
fn r40_retire_previous_now_userinfo_refuses() {
    let h = start();
    let mut br = Browser::new(&h, "192.0.2.55");
    let (app, _auth) = enrolled(&h, &mut br, "acme", "Ann");
    let g = grant(&h, &mut br, &app);
    let at = tok(&g, "access_token");
    assert_eq!(userinfo(&h, "acme", Some(at)).status, 200);

    h.admin(
        "keys.rotate",
        json!({"realm": "acme", "retire_previous_now": true}),
    );
    // Front reloads the configuration on its own schedule; once it has, the old key is gone.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while userinfo(&h, "acme", Some(at)).status != 401 {
        assert!(
            std::time::Instant::now() < until,
            "front never dropped the key"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    // The family itself is fine: it refreshes, signed by the new key.
    let r = refresh(&h, "acme", &app, tok(&g, "refresh_token"));
    assert_eq!(r.0, 200, "{}", r.1);
    assert_eq!(
        userinfo(&h, "acme", Some(tok(&r.1, "access_token"))).status,
        200
    );
    assert_clean(&h, &br);
}
