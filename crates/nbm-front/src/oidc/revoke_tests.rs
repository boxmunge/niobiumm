//! Revocation (RFC 7009; contract §4.7; R01 revoke half). Tokens come from real code
//! exchanges on the shared `Shop` fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use crate::http::test_env::{body, proxied, AUTH};
use crate::oidc::harness::{app_client, verify_jws};
use crate::oidc::shop::{assert_invalid_grant, log_text, shop, Shop, CB};
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use nbm_store::{purge, ClientKind};
use rusqlite::types::Value as Sql;
use rusqlite::Connection;
use serde_json::Value;
use tower::ServiceExt;

type Raw = (StatusCode, HeaderMap, String);

async fn issued(s: &mut Shop, scope: &str) -> Value {
    let code = s.code(scope).await;
    let (status, v, _) = s.exchange(&code).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v
}

fn rt(v: &Value) -> String {
    v["refresh_token"].as_str().unwrap().to_owned()
}

fn at(v: &Value) -> String {
    v["access_token"].as_str().unwrap().to_owned()
}

fn enc(pairs: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// A raw form POST to `path`.
async fn post(s: &Shop, path: &str, form: String) -> Raw {
    let req = proxied("POST", path, AUTH)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let resp = s.app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    (status, headers, body(resp).await)
}

/// `token` revoked as the shop client, with `extra` form pairs.
async fn revoke_with(s: &Shop, token: &str, extra: &[(&str, &str)]) -> Raw {
    let (id, secret) = (s.client.to_string(), s.secret.clone());
    let mut pairs = vec![
        ("token", token),
        ("client_id", &id),
        ("client_secret", &secret),
    ];
    pairs.extend_from_slice(extra);
    post(s, "/r/shop/revoke", enc(&pairs)).await
}

async fn revoke(s: &Shop, token: &str) -> Raw {
    revoke_with(s, token, &[]).await
}

fn assert_empty_ok(got: &Raw) {
    assert_eq!(got.0, StatusCode::OK, "{got:?}");
    assert_eq!(got.2, "");
    assert_eq!(got.1["cache-control"], "no-store");
    assert!(got.1.get("content-type").is_none(), "{got:?}");
}

fn claims(s: &Shop, v: &Value) -> Value {
    verify_jws(&s.front, &at(v), "at+jwt")
}

async fn userinfo_status(s: &Shop, token: &str) -> StatusCode {
    let req = proxied("GET", "/r/shop/userinfo", AUTH)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    s.app.clone().oneshot(req).await.unwrap().status()
}

fn count(s: &Shop, table: &str, filter: &str) -> i64 {
    s.front
        .query_i64(&format!("SELECT count(*) FROM {table} WHERE {filter}"))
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
async fn revoke_refresh_token_revokes_family() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let gid = claims(&s, &v)["gid"].as_str().unwrap().to_owned();
    let (outbox, audit) = (
        count(&s, "journal_outbox", "1"),
        count(&s, "audit", "event = 'family.revoked'"),
    );
    let got = revoke(&s, &rt(&v)).await;
    assert_empty_ok(&got);
    let reason = s.front.sql_text(&format!(
        "SELECT revoke_reason FROM families WHERE public_gid = '{gid}'"
    ));
    assert_eq!(reason, "revoked");
    assert_eq!(count(&s, "journal_outbox", "1"), outbox + 1);
    assert_eq!(count(&s, "audit", "event = 'family.revoked'"), audit + 1);
    let row = s.front.sql_blobs("SELECT event_json FROM journal_outbox");
    let row: Value = serde_json::from_slice(row.last().unwrap()).unwrap();
    assert_eq!(row["event"], "family.revoked");
    assert_eq!(row["claimed_actor"]["id"], s.client.to_string());
    let actor = s
        .front
        .sql_text("SELECT actor_kind || ' ' || actor_id FROM audit WHERE event = 'family.revoked'");
    assert_eq!(actor, format!("client {}", s.client));
    assert_invalid_grant(&s.refresh(&rt(&v), None).await);
    // The browser session is untouched.
    assert_eq!(count(&s, "sessions", "ended_at IS NULL"), 1);
    // A second revoke is a quiet success.
    let before = snapshot(&s);
    assert_empty_ok(&revoke(&s, &rt(&v)).await);
    assert_eq!(snapshot(&s), before);
}

#[tokio::test]
async fn revoke_access_token_denies_jti() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let c = claims(&s, &v);
    let (jti, exp) = (c["jti"].as_str().unwrap(), c["exp"].as_i64().unwrap());
    assert_eq!(userinfo_status(&s, &at(&v)).await, StatusCode::OK);
    let outbox = count(&s, "journal_outbox", "1");
    assert_empty_ok(&revoke(&s, &at(&v)).await);
    let row = format!("SELECT expires_at FROM deny_jti WHERE jti = '{jti}'");
    assert_eq!(s.front.query_i64(&row), exp);
    let staged = |s: &Shop| count(s, "journal_outbox", "event_json LIKE '%jti.denied%'");
    assert_eq!(staged(&s), 1);
    assert_eq!(count(&s, "journal_outbox", "1"), outbox + 1);
    assert_eq!(userinfo_status(&s, &at(&v)).await, StatusCode::UNAUTHORIZED);
    // Revoking again is fine and stages nothing.
    assert_empty_ok(&revoke(&s, &at(&v)).await);
    assert_eq!(staged(&s), 1);
    assert_eq!(count(&s, "deny_jti", "1"), 1);
    // The refresh token and its family are untouched.
    assert_eq!(count(&s, "families", "revoked_at IS NULL"), 1);
}

/// While the journal is held, revoking a live access token revokes its family: one journal
/// line for the family, and no new token can be refreshed from it.
#[tokio::test]
async fn revoking_an_access_token_while_the_journal_is_held_revokes_its_family() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let gid = claims(&s, &v)["gid"].as_str().unwrap().to_owned();
    let marker = nbm_store::witness::witness_journal_full_path(
        &s.front.env.paths.witness_dir(),
        &s.front.env.id,
    );
    std::fs::write(&marker, b"").unwrap();
    let outbox = count(&s, "journal_outbox", "1");
    assert_empty_ok(&revoke(&s, &at(&v)).await);
    assert_eq!(count(&s, "journal_outbox", "1"), outbox + 1);
    let row = s.front.sql_blobs("SELECT event_json FROM journal_outbox");
    let row: Value = serde_json::from_slice(row.last().unwrap()).unwrap();
    assert_eq!(row["event"], "family.revoked");
    assert_eq!(count(&s, "deny_jti", "1"), 0);
    let reason = s.front.sql_text(&format!(
        "SELECT revoke_reason FROM families WHERE public_gid = '{gid}'"
    ));
    assert_eq!(reason, "revoked");
    assert_eq!(userinfo_status(&s, &at(&v)).await, StatusCode::UNAUTHORIZED);
    assert_invalid_grant(&s.refresh(&rt(&v), None).await);
    // The family is gone, so the same token again writes nothing.
    let before = snapshot(&s);
    assert_empty_ok(&revoke(&s, &at(&v)).await);
    assert_eq!(snapshot(&s), before);
}

/// An access token whose family is already revoked is no longer live: revoking it answers
/// `200` and writes nothing.
#[tokio::test]
async fn revoking_an_access_token_that_is_no_longer_live_writes_nothing() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    assert_empty_ok(&revoke(&s, &rt(&v)).await);
    assert_eq!(userinfo_status(&s, &at(&v)).await, StatusCode::UNAUTHORIZED);
    let before = snapshot(&s);
    assert_empty_ok(&revoke(&s, &at(&v)).await);
    assert_eq!(snapshot(&s), before);
    assert_eq!(count(&s, "deny_jti", "1"), 0);
}

/// The deny row lives exactly as long as the token would have.
#[tokio::test]
async fn revoked_access_tokens_deny_row_is_purged_after_exp() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let exp = claims(&s, &v)["exp"].as_i64().unwrap();
    assert_empty_ok(&revoke(&s, &at(&v)).await);
    let realm = s.front.realm().await;
    let run = |now: i64| {
        let realm = realm.clone();
        async move {
            let purged = realm
                .store
                .write(move |tx| purge::purge_expired(tx, now))
                .await
                .unwrap();
            purged.deny_jti
        }
    };
    assert_eq!(run(exp).await, 0, "still denied at exp");
    assert_eq!(count(&s, "deny_jti", "1"), 1);
    assert_eq!(run(exp + 1).await, 1);
    assert_eq!(count(&s, "deny_jti", "1"), 0);
}

#[tokio::test]
async fn revoke_other_clients_or_unknown_is_200_noop() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let id_token = v["id_token"].as_str().unwrap().to_owned();
    let (b, b_secret) = app_client(&s.front, "blog", CB);
    let unknown = format!("nbmrt_{}", "A".repeat(43));
    let before = snapshot(&s);
    let b_id = b.to_string();
    for token in [rt(&v), at(&v), unknown, "garbage".to_owned(), id_token] {
        let form = enc(&[
            ("token", &token),
            ("client_id", &b_id),
            ("client_secret", &b_secret),
        ]);
        assert_empty_ok(&post(&s, "/r/shop/revoke", form).await);
    }
    // An expired access token of the right client.
    s.front.clock.advance(301);
    assert_empty_ok(&revoke(&s, &at(&v)).await);
    // Only the clock moved: compare after undoing nothing, so the snapshot must be equal.
    assert_eq!(snapshot(&s), before);
    assert!(!log_text(&s.front).contains("nbmrt_"));
}

#[tokio::test]
async fn token_type_hint_is_only_a_hint() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    assert_empty_ok(&revoke_with(&s, &rt(&v), &[("token_type_hint", "access_token")]).await);
    assert_invalid_grant(&s.refresh(&rt(&v), None).await);
    let w = issued(&mut s, "openid").await;
    assert_empty_ok(&revoke_with(&s, &rt(&w), &[("token_type_hint", "foo")]).await);
    assert_invalid_grant(&s.refresh(&rt(&w), None).await);
    let x = issued(&mut s, "openid").await;
    assert_empty_ok(&revoke_with(&s, &at(&x), &[("token_type_hint", "refresh_token")]).await);
    assert_eq!(userinfo_status(&s, &at(&x)).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn r01_revoke_gate_client_and_empty_secret_refused() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let gate = s
        .front
        .config()
        .clients
        .iter()
        .find(|c| c.kind == ClientKind::Gate)
        .unwrap()
        .client_id
        .to_string();
    let id = s.client.to_string();
    let t = rt(&v);
    let forms = [
        enc(&[("token", &t), ("client_id", &gate), ("client_secret", "x")]),
        enc(&[("token", &t), ("client_id", &id), ("client_secret", "")]),
        enc(&[("token", &t), ("client_id", &id)]),
    ];
    for form in forms {
        let got = post(&s, "/r/shop/revoke", form).await;
        assert_eq!(got.0, StatusCode::UNAUTHORIZED, "{got:?}");
        assert!(got.1["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Basic realm="));
        let e: Value = serde_json::from_str(&got.2).unwrap();
        assert_eq!(e["error"], "invalid_client");
    }
    assert_eq!(count(&s, "families", "revoked_at IS NULL"), 1);
}

#[tokio::test]
async fn revoke_failures_share_token_buckets() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let id = s.client.to_string();
    let bad = format!("nbmcs_{}", "A".repeat(43));
    let token_form = enc(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", &rt(&v)),
        ("client_id", &id),
        ("client_secret", &bad),
    ]);
    let revoke_form = enc(&[
        ("token", &rt(&v)),
        ("client_id", &id),
        ("client_secret", &bad),
    ]);
    for _ in 0..3 {
        let got = post(&s, "/r/shop/token", token_form.clone()).await;
        assert_eq!(got.0, StatusCode::UNAUTHORIZED);
    }
    for _ in 0..2 {
        let got = post(&s, "/r/shop/revoke", revoke_form.clone()).await;
        assert_eq!(got.0, StatusCode::UNAUTHORIZED);
    }
    let sixth = post(&s, "/r/shop/revoke", revoke_form).await;
    assert_eq!(sixth.0, StatusCode::TOO_MANY_REQUESTS, "{sixth:?}");
    assert!(sixth.1.contains_key("retry-after"));
}

#[tokio::test]
async fn revoke_missing_token_invalid_request() {
    let s = shop().await;
    let (id, secret) = (s.client.to_string(), s.secret.clone());
    let form = enc(&[("client_id", &id), ("client_secret", &secret)]);
    let got = post(&s, "/r/shop/revoke", form).await;
    assert_eq!(got.0, StatusCode::BAD_REQUEST);
    let e: Value = serde_json::from_str(&got.2).unwrap();
    assert_eq!(e["error"], "invalid_request");
}

/// `/revoke` counts towards the client's `/token` request volume: once it is used up, a
/// revocation answers `429` with `Retry-After` and writes nothing.
#[tokio::test]
async fn revoke_counts_towards_the_client_request_volume() {
    let s = shop().await;
    let realm = s.front.env.id;
    let key = crate::rate::RateKey::Client(s.client);
    let now = s.front.realm().await.clock.now();
    let volume = &s.front.state.volume().token_per_client;
    for _ in 1..crate::rate::TOKEN_PER_CLIENT {
        volume.allow(&realm, &key, now, crate::rate::TOKEN_PER_CLIENT);
    }
    assert_empty_ok(&revoke(&s, "nbmrt_unknown").await);
    let before = snapshot(&s);
    let (status, headers, _) = revoke(&s, "nbmrt_unknown").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key("retry-after"));
    assert_eq!(snapshot(&s), before);
}
