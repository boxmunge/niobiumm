//! Userinfo (contract §4.6; R07). Tokens come from real
//! code exchanges on the `Shop` fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use crate::http::test_env::{body, proxied, AUTH};
use crate::oidc::harness::{app_client, forge, install_key, verify_jws};
use crate::oidc::shop::{log_text, shop, Shop};
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use nbm_store::sessions::{self, EndReason, EndScope};
use nbm_store::{deny, members, write_config, KeyState, RoleState};
use nbm_types::{Clock, RoleName, Ulid, UserId};
use rusqlite::types::Value as Sql;
use rusqlite::Connection;
use serde_json::{json, Value};
use tower::ServiceExt;

const CHALLENGE: &str = r#"Bearer realm="https://auth.example.com/r/shop", error="invalid_token""#;

type Got = (StatusCode, HeaderMap, String);

/// A code exchange for `scope` that must succeed.
async fn issued(s: &mut Shop, scope: &str) -> Value {
    let code = s.code(scope).await;
    let (status, v, _) = s.exchange(&code).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v
}

fn at(v: &Value) -> String {
    v["access_token"].as_str().unwrap().to_owned()
}

/// One request to userinfo with these `Authorization` header values.
async fn call(s: &Shop, method: &str, auth: &[&str]) -> Got {
    let mut b = proxied(method, "/r/shop/userinfo", AUTH);
    for a in auth {
        b = b.header("authorization", *a);
    }
    send(s, b.body(Body::empty()).unwrap()).await
}

async fn send(s: &Shop, req: axum::http::Request<Body>) -> Got {
    let resp = s.app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    (status, headers, body(resp).await)
}

async fn get(s: &Shop, token: &str) -> Got {
    call(s, "GET", &[&format!("Bearer {token}")]).await
}

fn json_of(got: &Got) -> Value {
    serde_json::from_str(&got.2).unwrap_or_else(|_| panic!("{got:?}"))
}

fn assert_challenge(got: &Got) {
    assert_eq!(got.0, StatusCode::UNAUTHORIZED, "{got:?}");
    assert_eq!(got.1["www-authenticate"], CHALLENGE);
    assert_eq!(got.1["cache-control"], "no-store");
}

fn give_staff(s: &Shop) {
    s.front.sql(&format!(
        "INSERT INTO user_roles VALUES ('{}', 'staff')",
        s.user
    ));
}

/// Runs `f` in a write transaction on the realm store.
async fn mutate(
    s: &Shop,
    f: impl FnOnce(&rusqlite::Transaction, i64) -> Result<(), nbm_store::StoreError> + Send + 'static,
) {
    let (now, realm) = (s.front.clock.now(), s.front.realm().await);
    realm.store.write(move |tx| f(tx, now)).await.unwrap();
}

fn session_hash(s: &Shop) -> [u8; 32] {
    let rows = s.front.sql_blobs("SELECT session_hash FROM sessions");
    assert_eq!(rows.len(), 1);
    rows[0].clone().try_into().unwrap()
}

/// Every row of every table, as text.
fn snapshot(s: &Shop) -> Vec<String> {
    let c = Connection::open(s.front.store_path()).unwrap();
    let mut names = c
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap();
    let names: Vec<String> = names
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut out = Vec::new();
    for t in names {
        let mut st = c.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let n = st.column_count();
        let rows = st
            .query_map([], |r| {
                (0..n)
                    .map(|i| r.get::<_, Sql>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap();
        for row in rows {
            out.push(format!("{t}: {:?}", row.unwrap()));
        }
    }
    out
}

#[tokio::test]
async fn userinfo_returns_sub_name_roles() {
    let mut s = shop().await;
    give_staff(&s);
    let v = issued(&mut s, "openid profile").await;
    let name = verify_jws(&s.front, v["id_token"].as_str().unwrap(), "JWT")["name"].clone();
    for method in ["GET", "POST"] {
        let got = call(&s, method, &[&format!("Bearer {}", at(&v))]).await;
        assert_eq!(got.0, StatusCode::OK, "{got:?}");
        assert_eq!(got.1["cache-control"], "no-store");
        assert_eq!(
            json_of(&got),
            json!({"sub": s.user, "name": name, "roles": ["staff"]})
        );
    }
    let v = issued(&mut s, "openid").await;
    let got = get(&s, &at(&v)).await;
    assert_eq!(json_of(&got), json!({"sub": s.user, "roles": ["staff"]}));
}

/// R07: a real ID token is never accepted as an access token.
#[tokio::test]
async fn r07_id_token_refused_at_userinfo() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid profile").await;
    let got = get(&s, v["id_token"].as_str().unwrap()).await;
    assert_challenge(&got);
    assert!(got.2.is_empty());
    assert!(log_text(&s.front).contains("jws_typ_mismatch"));
    assert!(!log_text(&s.front).contains("eyJ"));
}

#[tokio::test]
async fn userinfo_header_forms() {
    let mut s = shop().await;
    let t = at(&issued(&mut s, "openid").await);
    let bearer = format!("Bearer {t}");
    assert_challenge(&call(&s, "GET", &[]).await);
    assert_challenge(&call(&s, "GET", &[&format!("Basic {t}")]).await);
    assert_challenge(&call(&s, "GET", &[&t]).await);
    assert_challenge(&call(&s, "GET", &["Bearer "]).await);
    assert_challenge(&call(&s, "GET", &[&format!("Bearer  {t}")]).await);
    assert_challenge(&call(&s, "GET", &[&bearer, &bearer]).await);
    // Lower case is the same scheme (RFC 7235).
    let lower = call(&s, "GET", &[&format!("bearer {t}")]).await;
    assert_eq!(lower.0, StatusCode::OK, "{lower:?}");
    // A token in a form body or a query is not read.
    let form = format!("access_token={t}");
    let req = proxied("POST", "/r/shop/userinfo", AUTH)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    assert_challenge(&send(&s, req).await);
    let uri = format!("/r/shop/userinfo?access_token={t}");
    let req = proxied("GET", &uri, AUTH).body(Body::empty()).unwrap();
    assert_challenge(&send(&s, req).await);
    assert!(!log_text(&s.front).contains(&t));
}

/// One revocation, by name: `(what, scope of the token it is tested with)`.
const REVOCATIONS: [(&str, &str); 9] = [
    ("sign-out-everywhere", "openid"),
    ("disable and sign out", "openid"),
    ("disable only", "openid"),
    ("disable, offline family", "openid offline_access"),
    ("revoke family", "openid"),
    ("revoke family, offline", "openid offline_access"),
    ("deny jti", "openid"),
    ("session sign-out", "openid"),
    ("credential removed", "openid"),
];

async fn revoke(s: &Shop, what: &str, claims: &Value) {
    let user = UserId::parse(&s.user.to_string()).unwrap();
    let gid = claims["gid"].as_str().unwrap().to_owned();
    let jti = Ulid::parse(claims["jti"].as_str().unwrap()).unwrap();
    let (exp, hash) = (claims["exp"].as_i64().unwrap(), session_hash(s));
    if what.starts_with("disable") {
        s.front.sql("UPDATE users SET state = 'disabled'");
    }
    if what == "credential removed" {
        s.front.sql("DELETE FROM credentials");
    }
    let what = what.to_owned();
    mutate(s, move |tx, now| match what.as_str() {
        "sign-out-everywhere" | "disable and sign out" => {
            let end = EndScope::User(&user);
            sessions::end(tx, end, EndReason::SignoutEverywhere, now).map(drop)
        }
        "revoke family" | "revoke family, offline" => {
            members::revoke_family(tx, &gid, "client_rotated", now)
        }
        "deny jti" => deny::insert(tx, &jti, exp).map(drop),
        "session sign-out" => {
            sessions::end(tx, EndScope::Session(&hash), EndReason::SignedOut, now).map(drop)
        }
        _ => Ok(()),
    })
    .await;
}

/// The next call after each revocation is `401`, however much life is left.
#[tokio::test]
async fn userinfo_refuses_at_once_after_every_revocation() {
    for (what, scope) in REVOCATIONS {
        let mut s = shop().await;
        let token = at(&issued(&mut s, scope).await);
        let claims = verify_jws(&s.front, &token, "at+jwt");
        let before = get(&s, &token).await;
        assert_eq!(before.0, StatusCode::OK, "{what}: {before:?}");
        revoke(&s, what, &claims).await;
        assert_challenge(&get(&s, &token).await);
        assert!(
            claims["exp"].as_i64().unwrap() > s.front.clock.now(),
            "{what}"
        );
    }
}

/// Contract §4.8: signing out of the browser leaves offline grants alone.
#[tokio::test]
async fn offline_token_survives_sign_out_at_userinfo() {
    let mut s = shop().await;
    let t = at(&issued(&mut s, "openid offline_access").await);
    let h = session_hash(&s);
    mutate(&s, move |tx, now| {
        sessions::end(tx, EndScope::Session(&h), EndReason::SignedOut, now).map(drop)
    })
    .await;
    let got = get(&s, &t).await;
    assert_eq!(got.0, StatusCode::OK, "{got:?}");
}

#[tokio::test]
async fn userinfo_roles_are_live() {
    let mut s = shop().await;
    give_staff(&s);
    let t = at(&issued(&mut s, "openid").await);
    assert_eq!(json_of(&get(&s, &t).await)["roles"], json!(["staff"]));
    let mut cfg = (*s.front.config()).clone();
    let staff = RoleName::parse("staff").unwrap();
    let r = cfg.roles.iter_mut().find(|r| r.name == staff).unwrap();
    r.state = RoleState::Disabled;
    write_config(&s.front.env.paths.config_dir(), &cfg).unwrap();
    let got = get(&s, &t).await;
    assert_eq!(got.0, StatusCode::OK, "{got:?}");
    assert_eq!(json_of(&got)["roles"], json!([]));
    s.front.sql("DELETE FROM user_roles");
    assert_eq!(json_of(&get(&s, &t).await)["roles"], json!([]));
}

#[tokio::test]
async fn userinfo_throttled_per_ip() {
    let s = shop().await;
    for i in 0..600 {
        let got = call(&s, "GET", &[]).await;
        assert_eq!(got.0, StatusCode::UNAUTHORIZED, "request {i}");
    }
    let got = call(&s, "GET", &[]).await;
    assert_eq!(got.0, StatusCode::TOO_MANY_REQUESTS, "{got:?}");
    assert!(got.1.contains_key("retry-after"));
    assert_eq!(json_of(&got)["error"], "temporarily_unavailable");
    // The window is a minute.
    s.front.clock.advance(61);
    assert_eq!(call(&s, "GET", &[]).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn userinfo_writes_nothing() {
    let mut s = shop().await;
    let t = at(&issued(&mut s, "openid profile").await);
    let before = snapshot(&s);
    assert_eq!(get(&s, &t).await.0, StatusCode::OK);
    assert_eq!(snapshot(&s), before, "a success wrote");
    assert_challenge(&get(&s, "not-a-token").await);
    assert_challenge(&call(&s, "GET", &[]).await);
    s.front.clock.advance(400);
    assert_challenge(&get(&s, &t).await);
    assert_eq!(snapshot(&s), before, "a refusal wrote");
}

#[tokio::test]
async fn userinfo_405_and_413_are_json() {
    let s = shop().await;
    let req = proxied("PUT", "/r/shop/userinfo", AUTH)
        .body(Body::empty())
        .unwrap();
    let got = send(&s, req).await;
    assert_eq!(got.0, StatusCode::METHOD_NOT_ALLOWED, "{got:?}");
    assert!(got.1.contains_key("allow"));
    assert_eq!(json_of(&got)["error"], "invalid_request");
    assert_eq!(got.1["content-type"], "application/json");
    let req = proxied("POST", "/r/shop/userinfo", AUTH)
        .header("content-length", "70000")
        .body(Body::empty())
        .unwrap();
    let got = send(&s, req).await;
    assert_eq!(got.0, StatusCode::PAYLOAD_TOO_LARGE, "{got:?}");
    assert_eq!(json_of(&got)["error"], "invalid_request");
    assert_eq!(got.1["content-type"], "application/json");
}

/// Claims that verify but do not match the family: a `sid` on an offline family, no `sid` on
/// a session-bound one, and another client's `aud` over this client's family.
#[tokio::test]
async fn userinfo_refuses_claims_that_do_not_match_the_family() {
    let mut s = shop().await;
    let bound = at(&issued(&mut s, "openid").await);
    let offline = at(&issued(&mut s, "openid offline_access").await);
    let bound = verify_jws(&s.front, &bound, "at+jwt");
    let offline = verify_jws(&s.front, &offline, "at+jwt");
    let (blog, _) = app_client(&s.front, "blog", crate::oidc::shop::CB);
    let key = install_key(&s.front, KeyState::Next);
    let sid = bound["sid"].clone();
    let forged = [
        ("sid on offline", {
            let mut c = offline.clone();
            c["sid"] = sid;
            c
        }),
        ("no sid on bound", {
            let mut c = bound.clone();
            c.as_object_mut().unwrap().remove("sid");
            c
        }),
        ("other client", {
            let mut c = bound.clone();
            c["aud"] = json!(blog.to_string());
            c["client_id"] = json!(blog.to_string());
            c
        }),
    ];
    assert_eq!(
        get(&s, &forge(&key, "at+jwt", &bound)).await.0,
        StatusCode::OK
    );
    for (what, claims) in forged {
        let got = get(&s, &forge(&key, "at+jwt", &claims)).await;
        assert_eq!(got.0, StatusCode::UNAUTHORIZED, "{what}: {got:?}");
        assert_challenge(&got);
    }
    let log = log_text(&s.front);
    for reason in ["session_not_live", "family_mismatch"] {
        assert!(log.contains(reason), "{reason}");
    }
}

/// The client is gone from the configuration after the token was issued.
#[tokio::test]
async fn userinfo_refuses_a_removed_client() {
    let mut s = shop().await;
    let t = at(&issued(&mut s, "openid").await);
    let mut cfg = (*s.front.config()).clone();
    cfg.clients.retain(|c| c.client_id != s.client);
    write_config(&s.front.env.paths.config_dir(), &cfg).unwrap();
    assert_challenge(&get(&s, &t).await);
}
