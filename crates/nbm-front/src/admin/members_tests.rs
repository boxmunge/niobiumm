//! The member actions: the R27 page half, races, intents and malformed bodies. The staged
//! events and the reinvite link are in `members_effects_tests.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use crate::ceremony::harness::{form_token, signed_in_as, Browser, Front};
use crate::cookies::FormPurpose;
use crate::http::test_env::{body, proxied, AUTH};
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use nbm_store::witness::witness_intent_path;
use nbm_types::{Clock, Ulid};
use serde_json::{json, Value};
use tower::ServiceExt;

pub(super) const ROLES: &str = "/r/shop/admin/members/roles";
pub(super) const ADMIN: &str = "/r/shop/admin/members/admin";
pub(super) const STATE: &str = "/r/shop/admin/members/state";
pub(super) const EVERYWHERE: &str = "/r/shop/admin/members/sign-out-everywhere";
pub(super) const REINVITE: &str = "/r/shop/admin/members/reinvite";

pub(super) fn user(n: u8) -> Ulid {
    Ulid::from_bytes([n; 16])
}

pub(super) fn cookie_of(b: &Browser) -> String {
    b.jar.get("__Host-nbm-s-shop").unwrap().clone()
}

pub(super) fn code(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap()
}

/// Seeds a member who isn't signed in.
pub(super) fn seed(front: &Front, u: &Ulid, name: &str, admin: bool, passkeys: u8) {
    front.sql(&nbm_testkit::seed::member_sql(
        &u.to_string(),
        name,
        admin,
        passkeys,
        front.clock.now(),
    ));
}

/// Outbox and audit row counts.
pub(super) fn written(front: &Front) -> (i64, i64) {
    (
        front.query_i64("SELECT COUNT(*) FROM journal_outbox"),
        front.query_i64("SELECT COUNT(*) FROM audit"),
    )
}

/// The staged event names, oldest first.
pub(super) fn outbox_events(front: &Front) -> Vec<Value> {
    front
        .sql_blobs("SELECT event_json FROM journal_outbox ORDER BY rowid")
        .into_iter()
        .map(|b| serde_json::from_slice(&b).unwrap())
        .collect()
}

/// `POST path` with `fields` and an admin form token for `b`'s session.
pub(super) async fn act(
    front: &Front,
    b: &mut Browser,
    path: &str,
    mut fields: Value,
) -> (StatusCode, Value, HeaderMap) {
    let token = form_token(front, FormPurpose::Admin, &cookie_of(b));
    fields["form_token"] = json!(token);
    b.post_json(path, fields).await
}

pub(super) fn member_page(u: &Ulid) -> Value {
    json!({ "next": format!("/r/shop/admin/members/{u}") })
}

pub(super) fn state_of(front: &Front, u: &Ulid) -> String {
    front.sql_text(&format!(
        "SELECT state || ' ' || realm_admin FROM users WHERE user_id = '{u}'"
    ))
}

#[tokio::test]
async fn r27_page_disable_last_active_admin_refused() {
    let front = Front::new();
    let a = user(1);
    let mut b = signed_in_as(&front, &a, true, 0).await;
    // A disabled admin doesn't count.
    seed(&front, &user(2), "Bob", true, 1);
    front.sql(&format!(
        "UPDATE users SET state = 'disabled' WHERE user_id = '{}'",
        user(2)
    ));
    let (status, v, _) = act(
        &front,
        &mut b,
        STATE,
        json!({"user_id": a, "state": "disabled"}),
    )
    .await;
    assert_eq!((status, code(&v)), (StatusCode::CONFLICT, "last_admin"));
    assert_eq!(
        v["error"]["message"],
        "Ann is the only active admin of Shop. Make someone else an admin first."
    );
    assert_eq!(state_of(&front, &a), "active 1");
    assert_eq!(written(&front), (0, 0));
}

#[tokio::test]
async fn r27_page_revoke_last_active_admin_refused() {
    let front = Front::new();
    let a = user(1);
    let mut b = signed_in_as(&front, &a, true, 0).await;
    let body = json!({"user_id": a, "realm_admin": false});
    let (status, v, _) = act(&front, &mut b, ADMIN, body).await;
    assert_eq!((status, code(&v)), (StatusCode::CONFLICT, "last_admin"));
    assert_eq!(state_of(&front, &a), "active 1");
    assert_eq!(written(&front), (0, 0));
}

#[tokio::test]
async fn r27_page_reinvite_last_signable_admin_refused() {
    let front = Front::new();
    let a = user(1);
    let mut b = signed_in_as(&front, &a, true, 0).await;
    // Another active admin, but one with no passkey, can't sign in to take over.
    seed(&front, &user(2), "Bob", true, 0);
    let (status, v, _) = act(&front, &mut b, REINVITE, json!({"user_id": a})).await;
    assert_eq!(
        (status, code(&v)),
        (StatusCode::CONFLICT, "last_signable_admin")
    );
    assert_eq!(
        v["error"]["message"],
        "Ann is the only admin of Shop who can sign in, and a new invitation would remove \
         their passkeys. Invite another admin first."
    );
    assert_eq!(front.query_i64("SELECT COUNT(*) FROM credentials"), 1);
    assert_eq!(front.query_i64("SELECT COUNT(*) FROM invites"), 0);
    assert_eq!(written(&front), (0, 0));
}

#[tokio::test]
async fn r27_page_reinvite_admin_without_passkeys_allowed() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let bob = user(2);
    seed(&front, &bob, "Bob", true, 0);
    let (status, v, _) = act(&front, &mut b, REINVITE, json!({"user_id": bob})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["next"], member_page(&bob)["next"]);
    let bound = format!("SELECT COUNT(*) FROM invites WHERE for_user_id = '{bob}'");
    assert_eq!(front.query_i64(&bound), 1);
}

#[tokio::test]
async fn r27_page_disable_with_another_admin_ok() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let bob = user(2);
    seed(&front, &bob, "Bob", true, 1);
    let body = json!({"user_id": bob, "state": "disabled"});
    let (status, v, _) = act(&front, &mut b, STATE, body).await;
    assert_eq!((status, v), (StatusCode::OK, member_page(&bob)));
    assert_eq!(state_of(&front, &bob), "disabled 1");
    assert_eq!(written(&front), (1, 1));
}

/// Whichever write takes the lock first demotes the other admin, so the
/// second is re-judged in its own transaction: its actor is no longer an admin, and it is
/// refused before its R27 guard is reached. Either way one admin remains.
#[tokio::test]
async fn two_admins_revoke_each_other_one_refused() {
    let front = Front::new();
    let (a, z) = (user(1), user(2));
    let mut ba = signed_in_as(&front, &a, true, 0).await;
    let mut bz = signed_in_as(&front, &z, true, 0).await;
    let ta = form_token(&front, FormPurpose::Admin, &cookie_of(&ba));
    let tz = form_token(&front, FormPurpose::Admin, &cookie_of(&bz));
    let ((sa, va, _), (sz, vz, _)) = tokio::join!(
        ba.post_json(
            ADMIN,
            json!({"form_token": ta, "user_id": z, "realm_admin": false})
        ),
        bz.post_json(
            ADMIN,
            json!({"form_token": tz, "user_id": a, "realm_admin": false})
        ),
    );
    let mut outcomes = [
        (sa.as_u16(), va["error"]["code"].clone()),
        (sz.as_u16(), vz["error"]["code"].clone()),
    ];
    outcomes.sort_by_key(|o| o.0);
    assert_eq!(
        outcomes,
        [(200, Value::Null), (403, json!("forbidden"))],
        "{va} {vz}"
    );
    let admins =
        front.query_i64("SELECT COUNT(*) FROM users WHERE realm_admin = 1 AND state = 'active'");
    assert_eq!(admins, 1);
    assert_eq!(written(&front), (1, 1));
}

/// A page write while the admin socket holds a member op's intent is refused, then
/// goes through once the intent is gone.
#[tokio::test]
async fn member_write_refused_while_member_intent_open() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let bob = user(2);
    seed(&front, &bob, "Bob", false, 1);
    let path = witness_intent_path(&front.env.paths.witness_dir(), &front.env.id);
    std::fs::write(&path, br#"{"args_redacted":{"user_id":"01jf0000000000000000000099"},"op":"member.disable","step":"appended"}"#).unwrap();
    let body = json!({"user_id": bob, "state": "disabled"});
    let (status, v, headers) = act(&front, &mut b, STATE, body.clone()).await;
    assert_eq!(
        (status, code(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, "admin_busy")
    );
    assert_eq!(headers["retry-after"], "2");
    assert_eq!(state_of(&front, &bob), "active 0");
    assert_eq!(written(&front), (0, 0));
    std::fs::remove_file(&path).unwrap();
    let (status, v, _) = act(&front, &mut b, STATE, body).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(state_of(&front, &bob), "disabled 0");
}

/// on the member routes (the probe's cases are in `write_tests.rs`).
#[tokio::test]
async fn admin_malformed_bodies_refused_cleanly() {
    let front = Front::new();
    let b = signed_in_as(&front, &user(1), true, 0).await;
    let token = form_token(&front, FormPurpose::Admin, &cookie_of(&b));
    let bob = user(2).to_string();
    let valid = [
        (ROLES, json!({"user_id": bob, "roles": []})),
        (ADMIN, json!({"user_id": bob, "realm_admin": true})),
        (STATE, json!({"user_id": bob, "state": "active"})),
        (EVERYWHERE, json!({"user_id": bob})),
        (REINVITE, json!({"user_id": bob})),
    ];
    let many: Vec<&str> = vec!["a"; 1_000];
    for (path, ok) in valid {
        let with = |k: &str, v: Value| {
            let mut req = ok.clone();
            req["form_token"] = json!(token);
            req[k] = v;
            req
        };
        let roles_want = if path == ROLES {
            (400, "role_invalid", Some("roles"))
        } else {
            (400, "bad_request", None)
        };
        let cases = [
            (with("x", json!(1)), (400, "bad_request", None)),
            (with("roles", json!(many)), roles_want),
            (
                with("user_id", json!("x")),
                (400, "bad_request", Some("user_id")),
            ),
            (
                with("user_id", json!(5)),
                (400, "bad_request", Some("user_id")),
            ),
            (with("state", json!("gone")), (400, "bad_request", None)),
        ];
        for (req, (status, want, field)) in cases {
            // `state` is a known field only on its own route.
            let (status, want, field) = if path == STATE && req["state"] == "gone" {
                (400, "bad_request", Some("state"))
            } else {
                (status, want, field)
            };
            let resp = b
                .app_for_test()
                .oneshot(
                    proxied("POST", path, AUTH)
                        .header("cookie", format!("__Host-nbm-s-shop={}", cookie_of(&b)))
                        .header("origin", format!("https://{AUTH}"))
                        .header("content-type", "application/json")
                        .body(Body::from(req.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let got = resp.status().as_u16();
            let v: Value = serde_json::from_str(&body(resp).await).unwrap();
            assert_eq!((got, code(&v)), (status, want), "{path} {req}");
            assert_eq!(v["error"]["field"].as_str(), field, "{path} {req}");
        }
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

/// The R27 guard itself under concurrent page writes: two admins each revoke their own flag.
#[tokio::test]
async fn two_admins_revoke_themselves_one_refused() {
    let front = Front::new();
    let (a, z) = (user(1), user(2));
    let mut ba = signed_in_as(&front, &a, true, 0).await;
    let mut bz = signed_in_as(&front, &z, true, 0).await;
    let ta = form_token(&front, FormPurpose::Admin, &cookie_of(&ba));
    let tz = form_token(&front, FormPurpose::Admin, &cookie_of(&bz));
    let ((sa, va, _), (sz, vz, _)) = tokio::join!(
        ba.post_json(
            ADMIN,
            json!({"form_token": ta, "user_id": a, "realm_admin": false})
        ),
        bz.post_json(
            ADMIN,
            json!({"form_token": tz, "user_id": z, "realm_admin": false})
        ),
    );
    let mut outcomes = [
        (sa.as_u16(), va["error"]["code"].clone()),
        (sz.as_u16(), vz["error"]["code"].clone()),
    ];
    outcomes.sort_by_key(|o| o.0);
    assert_eq!(
        outcomes,
        [(200, Value::Null), (409, json!("last_admin"))],
        "{va} {vz}"
    );
    let admins =
        front.query_i64("SELECT COUNT(*) FROM users WHERE realm_admin = 1 AND state = 'active'");
    assert_eq!(admins, 1);
    assert_eq!(written(&front), (1, 1));
}

#[tokio::test]
async fn unknown_member_refused_on_every_route() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let nobody = user(9);
    for (path, body) in [
        (ROLES, json!({"user_id": nobody, "roles": []})),
        (ADMIN, json!({"user_id": nobody, "realm_admin": true})),
        (STATE, json!({"user_id": nobody, "state": "disabled"})),
        (STATE, json!({"user_id": nobody, "state": "active"})),
        (EVERYWHERE, json!({"user_id": nobody})),
        (REINVITE, json!({"user_id": nobody})),
    ] {
        let (status, v, _) = act(&front, &mut b, path, body).await;
        assert_eq!(
            (status, code(&v)),
            (StatusCode::NOT_FOUND, "no_such_member"),
            "{path}"
        );
    }
    // The reinvite's minted token was simply dropped.
    assert_eq!(front.query_i64("SELECT COUNT(*) FROM invites"), 0);
    assert_eq!(written(&front), (0, 0));
}
