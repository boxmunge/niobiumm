//! The invite actions: the link shown once, redemption of it, roles and
//! hint validation, revoking and malformed bodies.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use super::members_tests::{act, code, cookie_of, outbox_events, user, written};
use crate::ceremony::harness::{form_token, signed_in_as, Front};
use crate::ceremony::invite::tests::redeem;
use crate::cookies::FormPurpose;
use crate::http::test_env::{body, proxied, AUTH};
use crate::pages::format;
use axum::body::Body;
use axum::http::StatusCode;
use nbm_store::config::{RoleEntry, RoleState};
use nbm_store::write_config;
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_types::{Clock, RoleName};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const INVITES: &str = "/r/shop/admin/invites";
const REVOKE: &str = "/r/shop/admin/invites/revoke";

fn token_of(url: &str) -> &str {
    let token = url
        .strip_prefix(&format!("https://{AUTH}/r/shop/invite#"))
        .unwrap();
    assert!(token.starts_with("nbmiv_") && token.len() == 49, "{token}");
    let body = token.strip_prefix("nbmiv_").unwrap();
    assert!(body
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    token
}

fn audits(front: &Front) -> String {
    front.sql_text(
        "SELECT COALESCE(group_concat(event || ' ' || COALESCE(target, '') || ' ' || details \
         || ' ' || COALESCE(actor_id, ''), ' | '), '') FROM (SELECT * FROM audit ORDER BY seq)",
    )
}

/// An invite made through the page: its reply.
async fn make(front: &Front, b: &mut crate::ceremony::harness::Browser, req: Value) -> Value {
    let (status, v, _) = act(front, b, INVITES, req).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v
}

#[tokio::test]
async fn page_invite_link_shown_once() {
    let front = Front::new();
    let a = user(1);
    let mut b = signed_in_as(&front, &a, true, 0).await;
    let now = front.clock.now();
    let v = make(
        &front,
        &mut b,
        json!({"roles": ["staff"], "realm_admin": true, "name_hint": "Cy"}),
    )
    .await;
    let token = token_of(v["url"].as_str().unwrap());
    assert_eq!(v["expires"], format::date_time(now + 259_200).unwrap());
    assert_eq!(v["next"], "/r/shop/admin");
    let hash = front.sql_blobs("SELECT token_hash FROM invites");
    assert_eq!(hash, [Sha256::digest(token.as_bytes()).to_vec()]);
    let row = front.sql_text(
        "SELECT created_by || ' ' || (expires_at - created_at) || ' ' || realm_admin || ' ' \
         || roles || ' ' || name_hint || ' ' || COALESCE(for_user_id, '-') FROM invites",
    );
    assert_eq!(row, format!("admin_page:{a} 259200 1 [\"staff\"] Cy -"));
    // The audit has the socket's details shape, and the token nowhere.
    let id = front.sql_text("SELECT invite_id FROM invites");
    let want = format!(
        "invite.created {} {{\"expires_at\":\"{}\",\"for_user_id\":null,\"invite_id\":\"{id}\",\
         \"realm_admin\":true,\"roles\":[\"staff\"]}} {a}",
        front.env.id,
        crate::log::rfc3339(now + 259_200).unwrap()
    );
    assert_eq!(audits(&front), want);
    assert!(!audits(&front).contains("nbmiv_"));
    assert!(outbox_events(&front).is_empty());
    assert_eq!(written(&front), (0, 1));
    assert!(front
        .cap
        .lines()
        .iter()
        .all(|l| !l.to_string().contains("nbmiv_")));
    let (status, html, _) = b.get("/r/shop/admin").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!html.contains("nbmiv_"));
}

#[tokio::test]
async fn page_invite_redeemable_by_f3_enrolment() {
    let front = Front::new();
    let mut admin = signed_in_as(&front, &user(1), true, 0).await;
    let v = make(
        &front,
        &mut admin,
        json!({"roles": ["staff"], "realm_admin": true, "name_hint": null}),
    )
    .await;
    let tok = token_of(v["url"].as_str().unwrap()).to_owned();
    let mut b = front.browser();
    let mut auth = TestAuthenticator::new();
    let knobs = Knobs {
        be: true,
        cred_props_rk: Some(true),
        ..Knobs::default()
    };
    let (status, r, _) = redeem(&mut b, &mut auth, &tok, "Cy Doe", &knobs).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let new = front.sql_text(
        "SELECT u.realm_admin || ' ' || (SELECT group_concat(role) FROM user_roles r \
         WHERE r.user_id = u.user_id) FROM users u WHERE display_name = 'Cy Doe'",
    );
    assert_eq!(new, "1 staff");
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM invites WHERE consumed_at IS NOT NULL"),
        1
    );
}

#[tokio::test]
async fn page_invite_roles_validated() {
    let front = Front::new();
    let mut cfg = front.env.config.clone();
    cfg.roles.push(RoleEntry {
        name: RoleName::parse("gone").unwrap(),
        state: RoleState::Disabled,
        disabled_at: Some(1_700_000_001),
        created_at: 1_700_000_000,
    });
    cfg.realm.revision = 2;
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    front.sql("UPDATE config_copy SET revision = 2");
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    for roles in [json!(["gone"]), json!(["staff", "staff"]), json!(["nope"])] {
        let (status, v, _) = act(
            &front,
            &mut b,
            INVITES,
            json!({"roles": roles, "realm_admin": false, "name_hint": null}),
        )
        .await;
        assert_eq!(
            (status, code(&v)),
            (StatusCode::BAD_REQUEST, "role_invalid"),
            "{roles}"
        );
        assert_eq!(v["error"]["field"], "roles");
    }
    for hint in ["x".repeat(65), String::new()] {
        let (status, v, _) = act(
            &front,
            &mut b,
            INVITES,
            json!({"roles": [], "realm_admin": false, "name_hint": hint}),
        )
        .await;
        assert_eq!(
            (status, code(&v)),
            (StatusCode::BAD_REQUEST, "name_invalid")
        );
        assert_eq!(v["error"]["field"], "name_hint");
    }
    assert_eq!(front.query_i64("SELECT COUNT(*) FROM invites"), 0);
    assert_eq!(written(&front), (0, 0));
}

#[tokio::test]
async fn revoke_pending_invite_stages_voided() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    make(
        &front,
        &mut b,
        json!({"roles": [], "realm_admin": false, "name_hint": null}),
    )
    .await;
    let id = front.sql_text("SELECT invite_id FROM invites");
    let (status, v, _) = act(&front, &mut b, REVOKE, json!({"invite_id": id})).await;
    assert_eq!(
        (status, v),
        (StatusCode::OK, json!({"next": "/r/shop/admin"}))
    );
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM invites WHERE voided_at IS NOT NULL"),
        1
    );
    let events = outbox_events(&front);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"], "invite.voided");
    assert_eq!(events[0]["subject"]["invite_id"], id);
    let last = front.sql_text("SELECT event || ' ' || target FROM audit ORDER BY seq DESC LIMIT 1");
    assert_eq!(last, format!("invite.revoked {id}"));
    // Again: it is gone now, and nothing more is written.
    let before = written(&front);
    let (status, v, _) = act(&front, &mut b, REVOKE, json!({"invite_id": id})).await;
    assert_eq!((status, code(&v)), (StatusCode::CONFLICT, "invite_gone"));
    assert_eq!(written(&front), before);
}

#[tokio::test]
async fn revoke_consumed_invite_is_invite_gone() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    make(
        &front,
        &mut b,
        json!({"roles": [], "realm_admin": false, "name_hint": null}),
    )
    .await;
    let id = front.sql_text("SELECT invite_id FROM invites");
    front.sql("UPDATE invites SET consumed_at = created_at");
    let before = written(&front);
    let (status, v, _) = act(&front, &mut b, REVOKE, json!({"invite_id": id})).await;
    assert_eq!((status, code(&v)), (StatusCode::CONFLICT, "invite_gone"));
    assert_eq!(written(&front), before);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM invites WHERE voided_at IS NOT NULL"),
        0
    );
    // An id that never existed is the same answer.
    let nobody = "inv_01jf77000000000000000000zz";
    let (status, v, _) = act(&front, &mut b, REVOKE, json!({"invite_id": nobody})).await;
    assert_eq!((status, code(&v)), (StatusCode::CONFLICT, "invite_gone"));
    assert_eq!(written(&front), before);
}

/// on the invite routes.
#[tokio::test]
async fn admin_malformed_bodies_refused_cleanly() {
    let front = Front::new();
    let b = signed_in_as(&front, &user(1), true, 0).await;
    let token = form_token(&front, FormPurpose::Admin, &cookie_of(&b));
    let many: Vec<&str> = vec!["a"; 1_000];
    let cases = [
        (INVITES, json!({"roles": [], "realm_admin": false, "x": 1})),
        (INVITES, json!({"roles": "staff", "realm_admin": false})),
        (INVITES, json!({"roles": [], "realm_admin": "yes"})),
        (
            INVITES,
            json!({"roles": [], "realm_admin": false, "name_hint": 5}),
        ),
        (
            INVITES,
            json!({"roles": [], "realm_admin": false, "name_hint": ["a"]}),
        ),
        (INVITES, json!({"roles": [1], "realm_admin": false})),
        (INVITES, json!({"realm_admin": false})),
        (REVOKE, json!({"invite_id": "x"})),
        (REVOKE, json!({"invite_id": 5})),
        (REVOKE, json!({})),
        (
            REVOKE,
            json!({"invite_id": "inv_01jf77000000000000000000zz", "x": 1}),
        ),
    ];
    for (path, mut req) in cases {
        req["form_token"] = json!(token);
        let resp = send(&b, path, &req).await;
        let (got, v) = resp;
        assert_eq!((got, code(&v)), (400, "bad_request"), "{path} {req}");
    }
    // Many roles is role_invalid, not a crash.
    let (got, v) = send(
        &b,
        INVITES,
        &json!({"form_token": token, "roles": many, "realm_admin": false}),
    )
    .await;
    assert_eq!((got, code(&v)), (400, "role_invalid"));
    for path in [INVITES, REVOKE] {
        let mut get = b.fork();
        let (status, _, _) = get.get(path).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
    }
    assert_eq!(written(&front), (0, 0));
    assert!(front
        .cap
        .lines()
        .iter()
        .all(|l| l["event"] != "request_rejected"));
}

async fn send(b: &crate::ceremony::harness::Browser, path: &str, req: &Value) -> (u16, Value) {
    let resp = b
        .app_for_test()
        .oneshot(
            proxied("POST", path, AUTH)
                .header("cookie", format!("__Host-nbm-s-shop={}", cookie_of(b)))
                .header("origin", format!("https://{AUTH}"))
                .header("content-type", "application/json")
                .body(Body::from(req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let got = resp.status().as_u16();
    (got, serde_json::from_str(&body(resp).await).unwrap())
}

/// Adds `n` pending invites made by `by` at `created`, expiring at `expires`, with ids from
/// `first`.
fn invites_by(front: &Front, by: &str, n: u32, first: u32, created: i64, expires: i64) {
    front.sql(&format!(
        "WITH RECURSIVE k(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM k WHERE i + 1 < {n}) \
         INSERT INTO invites (invite_id, token_hash, roles, realm_admin, name_hint, \
         for_user_id, created_by, created_at, expires_at) \
         SELECT printf('inv_01jf7%021d', i + {first}), randomblob(32), '[]', 0, NULL, NULL, \
         '{by}', {created}, {expires} FROM k"
    ));
}

fn invite_req() -> Value {
    json!({"roles": [], "realm_admin": false, "name_hint": null})
}

#[tokio::test]
async fn page_invites_are_paced_per_admin() {
    let front = Front::new();
    let a = user(1);
    let mut b = signed_in_as(&front, &a, true, 0).await;
    let now = front.clock.now();
    let by = format!("admin_page:{a}");
    // One just outside the window and 59 inside it: one more is allowed, then none.
    invites_by(&front, &by, 1, 0, now - 600, now + 1_000);
    invites_by(&front, &by, 59, 1, now - 10, now + 1_000);
    make(&front, &mut b, invite_req()).await;
    let before = written(&front);
    let (status, v, headers) = act(&front, &mut b, INVITES, invite_req()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(v["error"]["code"], "throttled");
    assert_eq!(headers["retry-after"], "590");
    assert_eq!(written(&front), before);
    // Another admin is not held back by the first one's pace.
    let other = user(2);
    let mut c = signed_in_as(&front, &other, true, 0).await;
    make(&front, &mut c, invite_req()).await;
}

#[tokio::test]
async fn pending_page_invites_are_capped_per_admin_and_per_realm() {
    let front = Front::new();
    let a = user(1);
    let mut b = signed_in_as(&front, &a, true, 0).await;
    let now = front.clock.now();
    let old = now - 10_000;
    // Expired, used or socket-made invites do not count.
    invites_by(&front, &format!("admin_page:{a}"), 300, 0, old, now);
    invites_by(&front, "socket", 1_000, 1_000, old, now + 1_000);
    invites_by(
        &front,
        &format!("admin_page:{a}"),
        249,
        3_000,
        old,
        now + 1_000,
    );
    make(&front, &mut b, invite_req()).await;
    let (status, v, _) = act(&front, &mut b, INVITES, invite_req()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "invites_full");
    // A revoked one frees a place.
    front.sql("UPDATE invites SET voided_at = 1 WHERE invite_id = printf('inv_01jf7%021d', 3000)");
    make(&front, &mut b, invite_req()).await;
    // The realm's cap counts every admin's page invites.
    let other = user(2);
    let mut c = signed_in_as(&front, &other, true, 0).await;
    invites_by(
        &front,
        &format!("admin_page:{}", user(3)),
        750,
        5_000,
        old,
        now + 1_000,
    );
    let (status, v, _) = act(&front, &mut c, INVITES, invite_req()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "invites_full");
}

/// A page reinvite's new invitation is paced and capped with the admin's other page
/// invitations. Past them, another member's passkeys and sessions still go, with no new
/// invitation and the reply says so; an admin reinviting themself is refused and keeps them.
#[tokio::test]
async fn page_reinvites_past_the_pace_remove_access_without_an_invitation() {
    let front = Front::new();
    let a = user(1);
    let mut b = signed_in_as(&front, &a, true, 0).await;
    let bob = user(2);
    super::members_tests::seed(&front, &bob, "Bob", false, 1);
    let now = front.clock.now();
    invites_by(
        &front,
        &format!("admin_page:{a}"),
        60,
        0,
        now - 10,
        now + 1_000,
    );
    let pending = |front: &Front| front.query_i64("SELECT count(*) FROM invites");
    let before = pending(&front);
    let reinvite = "/r/shop/admin/members/reinvite";
    let (status, v, _) = act(&front, &mut b, reinvite, json!({"user_id": bob})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["withheld"], true, "{v}");
    assert!(v.get("url").is_none(), "{v}");
    assert_eq!(pending(&front), before);
    assert_eq!(
        front.query_i64(&format!(
            "SELECT count(*) FROM credentials WHERE user_id = '{bob}'"
        )),
        0
    );
    let (status, v, _) = act(&front, &mut b, reinvite, json!({"user_id": a})).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(v["error"]["code"], "throttled");
    assert!(
        front.query_i64(&format!(
            "SELECT count(*) FROM credentials WHERE user_id = '{a}'"
        )) > 0
    );
}
