//! The refresh grant (contract §4.4; R02 refresh half, R11, R26). Tokens come
//! from real code exchanges on the shared `Shop` fixture, and every signed token is verified
//! with `jsonwebtoken`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use crate::oidc::harness::{app_client, verify_jws};
use crate::oidc::shop::{assert_invalid_grant, keys, log_text, set, shop, Got, Shop, CB};
use axum::http::StatusCode;
use nbm_store::families::OFFLINE_IDLE;
use nbm_store::refresh::RETRY_WINDOW_SECS;
use nbm_store::sessions::{self, EndReason, EndScope};
use nbm_store::{purge, write_config, RoleState};
use nbm_types::{ClientId, Clock, RoleName};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// A code exchange for `scope` that must succeed.
async fn issued(s: &mut Shop, scope: &str) -> Value {
    let code = s.code(scope).await;
    let (status, v, _) = s.exchange(&code).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v
}

fn rt(v: &Value) -> String {
    v["refresh_token"].as_str().unwrap().to_owned()
}

fn ok(got: &Got) -> &Value {
    assert_eq!(got.0, StatusCode::OK, "{:?}", got.1);
    &got.1
}

/// The SQL blob literal of `token`'s stored hash.
fn blob(token: &str) -> String {
    let hex: String = Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("X'{hex}'")
}

fn used(s: &Shop, token: &str) -> bool {
    s.front.query_i64(&format!(
        "SELECT used_at IS NOT NULL FROM refresh_tokens WHERE token_hash = {}",
        blob(token)
    )) == 1
}

/// `(journal_outbox rows, audit rows)`.
fn written(s: &Shop) -> (i64, i64) {
    (
        s.front.query_i64("SELECT count(*) FROM journal_outbox"),
        s.front.query_i64("SELECT count(*) FROM audit"),
    )
}

fn revoke_reason(s: &Shop, gid: &str) -> String {
    s.front.sql_text(&format!(
        "SELECT coalesce(revoke_reason, '') FROM families WHERE public_gid = '{gid}'"
    ))
}

fn gid_of(s: &Shop, v: &Value) -> String {
    verify_jws(&s.front, v["access_token"].as_str().unwrap(), "at+jwt")["gid"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn refresh_rotates_and_returns_verified_tokens() {
    let mut s = shop().await;
    let first = issued(&mut s, "openid profile").await;
    let old = rt(&first);
    let f = &s.front;
    let id0 = verify_jws(f, first["id_token"].as_str().unwrap(), "JWT");
    let at0 = verify_jws(f, first["access_token"].as_str().unwrap(), "at+jwt");
    f.clock.advance(5);
    let got = s.refresh(&old, None).await;
    let v = ok(&got);
    assert_eq!(got.2["cache-control"], "no-store");
    let want = [
        "access_token",
        "token_type",
        "expires_in",
        "id_token",
        "refresh_token",
        "scope",
    ];
    assert_eq!(keys(v), set(&want));
    assert_eq!(
        (&v["token_type"], &v["expires_in"], &v["scope"]),
        (&json!("Bearer"), &json!(300), &json!("openid profile"))
    );
    let new = rt(v);
    assert_ne!(new, old);
    assert_eq!(new.strip_prefix("nbmrt_").unwrap().len(), 43);
    assert!(used(&s, &old) && !used(&s, &new));
    let id = verify_jws(f, v["id_token"].as_str().unwrap(), "JWT");
    assert_eq!(
        (&id["sid"], &id["auth_time"], &id["amr"]),
        (&id0["sid"], &id0["auth_time"], &id0["amr"])
    );
    assert!(id.get("nonce").is_none(), "{id}");
    assert_eq!(id["name"], "Ann");
    assert_eq!(id["iat"], f.clock.now());
    let at = verify_jws(f, v["access_token"].as_str().unwrap(), "at+jwt");
    assert_ne!(at["jti"], at0["jti"]);
    assert_eq!(at["gid"], at0["gid"]);
    assert_eq!(at["sid"], id0["sid"]);
    assert_eq!(at["scope"], "openid profile");
    let logged = log_text(f);
    assert!(!logged.contains("nbmrt_") && !logged.contains("eyJ"));
}

#[tokio::test]
async fn refresh_touches_session() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let f = &s.front;
    let seen = f.query_i64("SELECT last_seen_at FROM sessions");
    f.clock.set(seen + 61);
    ok(&s.refresh(&rt(&v), None).await);
    assert_eq!(
        f.query_i64("SELECT last_seen_at FROM sessions"),
        f.clock.now()
    );
}

/// R11 and the refresh half of R02: another client's valid secret cannot use A's token, and
/// presenting it revokes A's family.
#[tokio::test]
async fn r11_refresh_checks_family_client() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let (b, b_secret) = app_client(&s.front, "blog", CB);
    let before = s.front.query_i64("SELECT count(*) FROM journal_outbox");
    let b_id = b.to_string();
    let over = [
        ("client_id", Some(b_id.as_str())),
        ("client_secret", Some(b_secret.as_str())),
    ];
    assert_invalid_grant(&s.post(s.refresh_form(&token, None, &over), None).await);
    assert_eq!(revoke_reason(&s, &gid), "client_mismatch");
    let rows = s.front.sql_blobs("SELECT event_json FROM journal_outbox");
    assert_eq!(i64::try_from(rows.len()).unwrap(), before + 1);
    let row: Value = serde_json::from_slice(rows.last().unwrap()).unwrap();
    assert_eq!(row["event"], "family.revoked");
    assert_eq!(
        row["subject"],
        json!({"gid": gid, "reason": "client_mismatch"})
    );
    assert_eq!(row["claimed_actor"], json!({"kind": "client", "id": b_id}));
    let audit = s.front.sql_text(
        "SELECT actor_kind || ' ' || actor_id || ' ' || target || ' ' || details FROM audit \
         WHERE event = 'family.revoked'",
    );
    assert_eq!(
        audit,
        format!("client {b_id} {gid} {}", r#"{"reason":"client_mismatch"}"#)
    );
    assert_invalid_grant(&s.refresh(&token, None).await);
    assert!(!log_text(&s.front).contains("nbmrt_"));
}

/// Swaps the client `s` acts as with `other` (an id and its secret).
fn swap(s: &mut Shop, other: &mut (ClientId, String)) {
    std::mem::swap(&mut s.client, &mut other.0);
    std::mem::swap(&mut s.secret, &mut other.1);
}

fn session_hash(s: &Shop) -> [u8; 32] {
    let rows = s.front.sql_blobs("SELECT session_hash FROM sessions");
    assert_eq!(rows.len(), 1);
    rows[0].clone().try_into().unwrap()
}

async fn session_live(s: &Shop) -> bool {
    let (hash, now) = (session_hash(s), s.front.clock.now());
    let realm = s.front.realm().await;
    realm
        .store
        .write(move |tx| sessions::live(tx, &hash, now, None))
        .await
        .unwrap()
        .is_some()
}

/// Signs this browser's session out, as the account page and end-session do.
async fn sign_out(s: &Shop) {
    let (hash, now) = (session_hash(s), s.front.clock.now());
    let realm = s.front.realm().await;
    realm
        .store
        .write(move |tx| sessions::end(tx, EndScope::Session(&hash), EndReason::SignedOut, now))
        .await
        .unwrap();
}

/// R26: a used token presented again revokes its family, and nothing else.
#[tokio::test]
async fn r26_reuse_revokes_family_only() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let (first, gid) = (rt(&v), gid_of(&s, &v));
    let other_a = rt(&issued(&mut s, "openid").await);
    let mut b = app_client(&s.front, "blog", CB);
    swap(&mut s, &mut b);
    let other_b = rt(&issued(&mut s, "openid").await);
    swap(&mut s, &mut b);
    let second = rt(ok(&s.refresh(&first, None).await));
    s.front.clock.advance(RETRY_WINDOW_SECS);
    let audit_before = s.front.query_i64("SELECT coalesce(max(seq), 0) FROM audit");
    assert_invalid_grant(&s.refresh(&first, None).await);
    assert_eq!(revoke_reason(&s, &gid), "reuse");
    assert_invalid_grant(&s.refresh(&second, None).await);
    let events = s.front.sql_text(&format!(
        "SELECT group_concat(event, ' ') FROM (SELECT event FROM audit WHERE seq > \
         {audit_before} ORDER BY seq)"
    ));
    assert_eq!(events, "token.reuse_detected family.revoked");
    assert!(session_live(&s).await, "the realm session is not ended");
    ok(&s.refresh(&other_a, None).await);
    swap(&mut s, &mut b);
    ok(&s.refresh(&other_b, None).await);
    assert!(!log_text(&s.front).contains("nbmrt_"));
}

/// A wrong secret never touches the token.
#[tokio::test]
async fn wrong_secret_never_touches_token() {
    let mut s = shop().await;
    let token = rt(&issued(&mut s, "openid").await);
    let wrong = format!("nbmcs_{}", "A".repeat(43));
    let form = s.refresh_form(&token, None, &[("client_secret", Some(&wrong))]);
    let (status, v, _) = s.post(form, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{v}");
    assert_eq!(v["error"], "invalid_client");
    assert!(!used(&s, &token));
    ok(&s.refresh(&token, None).await);
}

#[tokio::test]
async fn refresh_refusals_write_nothing() {
    let mut s = shop().await;
    let refused = |s: &Shop, got: Got, what: &str, before: (i64, i64)| {
        assert_invalid_grant(&got);
        assert_eq!(written(s), before, "{what}");
    };
    let unknown = format!("nbmrt_{}", "A".repeat(43));
    for (what, token) in [
        ("malformed", "nbmrt_short"),
        ("not a token", "garbage"),
        ("unknown", unknown.as_str()),
    ] {
        let before = written(&s);
        refused(&s, s.refresh(token, None).await, what, before);
    }
    let token = rt(&issued(&mut s, "openid").await);
    s.front
        .sql("UPDATE families SET revoked_at = 1, revoke_reason = 'revoked'");
    let before = written(&s);
    refused(&s, s.refresh(&token, None).await, "revoked", before);
    let token = rt(&issued(&mut s, "openid offline_access").await);
    s.front.clock.advance(OFFLINE_IDLE + 1);
    let before = written(&s);
    refused(&s, s.refresh(&token, None).await, "offline idle", before);
    // The session row ends without its families being revoked (the live-session refusal alone).
    let token = rt(&issued(&mut s, "openid").await);
    s.front.sql(&format!(
        "UPDATE sessions SET ended_at = {}",
        s.front.clock.now()
    ));
    let before = written(&s);
    refused(&s, s.refresh(&token, None).await, "session ended", before);
    s.front.sql("UPDATE sessions SET ended_at = NULL");
    // A real sign-out between issue and refresh.
    let token = rt(&issued(&mut s, "openid").await);
    sign_out(&s).await;
    let before = written(&s);
    refused(&s, s.refresh(&token, None).await, "signed out", before);
}

/// A member disabled by a crash-window write (no family revocation yet).
#[tokio::test]
async fn refresh_after_disable_window_revokes() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    s.front.sql("UPDATE users SET state = 'disabled'");
    let before = written(&s);
    assert_invalid_grant(&s.refresh(&token, None).await);
    assert_eq!(revoke_reason(&s, &gid), "user_disabled");
    assert_eq!(written(&s), (before.0 + 1, before.1 + 1));
}

/// The passkey behind an offline family is gone.
#[tokio::test]
async fn refresh_after_credential_gone_revokes() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    s.front.sql("DELETE FROM credentials");
    assert_invalid_grant(&s.refresh(&token, None).await);
    assert_eq!(revoke_reason(&s, &gid), "credential_removed");
    let details = s
        .front
        .sql_text("SELECT details FROM audit WHERE event = 'family.revoked'");
    assert_eq!(details, r#"{"reason":"credential_removed"}"#);
}

/// A family whose origin session row is gone (a purge from before the session-row rule) is revoked, never a 503.
#[tokio::test]
async fn refresh_with_session_row_gone_revokes() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    s.front.sql("PRAGMA foreign_keys = OFF");
    s.front.sql("DELETE FROM sessions");
    assert_invalid_grant(&s.refresh(&token, None).await);
    assert_eq!(revoke_reason(&s, &gid), "credential_removed");
    assert!(!used(&s, &token));
}

/// Contract §4.8: signing out of the browser leaves offline grants alone.
#[tokio::test]
async fn offline_refresh_survives_sign_out() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let id0 = verify_jws(&s.front, v["id_token"].as_str().unwrap(), "JWT");
    sign_out(&s).await;
    let got = s.refresh(&rt(&v), None).await;
    let v = ok(&got);
    let id = verify_jws(&s.front, v["id_token"].as_str().unwrap(), "JWT");
    let at = verify_jws(&s.front, v["access_token"].as_str().unwrap(), "at+jwt");
    assert_eq!(id["sid"], id0["sid"]);
    assert!(at.get("sid").is_none(), "{at}");
    assert_eq!(v["scope"], "openid offline_access");
}

/// The ended session's row outlives the purge while the family lives.
#[tokio::test]
async fn offline_refresh_after_session_ended_and_purged() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let id0 = verify_jws(&s.front, v["id_token"].as_str().unwrap(), "JWT");
    sign_out(&s).await;
    s.front.clock.advance(2 * 86_400);
    let now = s.front.clock.now();
    let realm = s.front.realm().await;
    realm
        .store
        .write(move |tx| purge::purge_expired(tx, now))
        .await
        .unwrap();
    let got = s.refresh(&rt(&v), None).await;
    let id = verify_jws(&s.front, ok(&got)["id_token"].as_str().unwrap(), "JWT");
    assert_eq!(
        (&id["sid"], &id["auth_time"]),
        (&id0["sid"], &id0["auth_time"])
    );
}

#[tokio::test]
async fn offline_refresh_extends_idle_not_absolute() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let f = &s.front;
    let absolute = f.query_i64("SELECT absolute_expires_at FROM families");
    f.clock.advance(1_000);
    let token = rt(ok(&s.refresh(&rt(&v), None).await));
    let now = f.clock.now();
    assert_eq!(
        f.query_i64("SELECT idle_expires_at FROM families"),
        now + OFFLINE_IDLE
    );
    assert_eq!(
        f.query_i64("SELECT absolute_expires_at FROM families"),
        absolute
    );
    f.sql(&format!(
        "UPDATE families SET absolute_expires_at = {}",
        now + 500
    ));
    let token = rt(ok(&s.refresh(&token, None).await));
    assert_eq!(
        f.query_i64("SELECT idle_expires_at FROM families"),
        now + 500
    );
    f.clock.advance(500);
    assert_invalid_grant(&s.refresh(&token, None).await);
}

/// The scope check.
#[tokio::test]
async fn scope_narrowing() {
    let mut s = shop().await;
    let token = rt(&issued(&mut s, "openid profile").await);
    for bad in ["openid email", "profile"] {
        let (status, v, _) = s.refresh(&token, Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {v}");
        assert_eq!(v["error"], "invalid_scope");
        assert_eq!(
            v["error_description"],
            "The requested scope must include openid and may only narrow the original grant."
        );
        assert!(!used(&s, &token), "{bad}");
    }
    let got = s.refresh(&token, Some("openid")).await;
    let v = ok(&got);
    assert_eq!(v["scope"], "openid");
    let id = verify_jws(&s.front, v["id_token"].as_str().unwrap(), "JWT");
    assert!(id.get("name").is_none(), "{id}");
    let at = verify_jws(&s.front, v["access_token"].as_str().unwrap(), "at+jwt");
    assert_eq!(at["scope"], "openid");
    let got = s.refresh(&rt(v), None).await;
    let v = ok(&got);
    assert_eq!(v["scope"], "openid profile");
    let id = verify_jws(&s.front, v["id_token"].as_str().unwrap(), "JWT");
    assert_eq!(id["name"], "Ann");
}

/// The rotation is undone, so the same token works once the signer is
/// back.
#[tokio::test]
async fn signer_down_at_refresh_undoes_rotation() {
    let mut s = shop().await;
    let token = rt(&issued(&mut s, "openid").await);
    let sock = s.front.env.paths.signer_sock();
    let away = sock.with_extension("away");
    std::fs::rename(&sock, &away).unwrap();
    let before = written(&s);
    let (status, v, h) = s.refresh(&token, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["error"], "temporarily_unavailable");
    assert_eq!(h["cache-control"], "no-store");
    assert!(!used(&s, &token));
    assert_eq!(s.front.query_i64("SELECT count(*) FROM refresh_tokens"), 1);
    assert_eq!(written(&s), before);
    assert_eq!(
        s.front
            .sql_text("SELECT coalesce(revoke_reason, '') FROM families"),
        ""
    );
    std::fs::rename(&away, &sock).unwrap();
    ok(&s.refresh(&token, None).await);
    assert!(used(&s, &token));
    assert!(!log_text(&s.front).contains("nbmrt_"));
}

/// When the undo's own write fails, the family is still revoked `not_delivered` in a
/// transaction of its own, so it never stays rotated and unrevoked. A test-only trigger makes
/// the undo's delete fail; the store has no fault hook for an ordinary write.
#[tokio::test]
async fn signer_down_and_undo_failing_still_revokes() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let sock = s.front.env.paths.signer_sock();
    let away = sock.with_extension("away");
    std::fs::rename(&sock, &away).unwrap();
    s.front.sql(
        "CREATE TRIGGER undo_refused BEFORE DELETE ON refresh_tokens \
         BEGIN SELECT RAISE(ABORT, 'test: undo refused'); END;",
    );
    let (status, v, _) = s.refresh(&token, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["error"], "temporarily_unavailable");
    s.front.sql("DROP TRIGGER undo_refused;");
    assert_eq!(revoke_reason(&s, &gid), "not_delivered");
    std::fs::rename(&away, &sock).unwrap();
    assert_invalid_grant(&s.refresh(&token, None).await);
    assert!(!log_text(&s.front).contains("nbmrt_"));
}

#[tokio::test]
async fn refresh_roles_follow_current_config() {
    let mut s = shop().await;
    s.front.sql(&format!(
        "INSERT INTO user_roles VALUES ('{}', 'staff')",
        s.user
    ));
    let v = issued(&mut s, "openid").await;
    let roles = |v: &Value, kind: &str, typ: &str| {
        verify_jws(&s.front, v[kind].as_str().unwrap(), typ)["roles"].clone()
    };
    assert_eq!(roles(&v, "id_token", "JWT"), json!(["staff"]));
    let mut cfg = (*s.front.config()).clone();
    let staff = RoleName::parse("staff").unwrap();
    let r = cfg.roles.iter_mut().find(|r| r.name == staff).unwrap();
    r.state = RoleState::Disabled;
    write_config(&s.front.env.paths.config_dir(), &cfg).unwrap();
    let got = s.refresh(&rt(&v), None).await;
    let v = ok(&got);
    assert_eq!(roles(v, "id_token", "JWT"), json!([]));
    assert_eq!(roles(v, "access_token", "at+jwt"), json!([]));
}

#[tokio::test]
async fn missing_refresh_token_invalid_request() {
    let s = shop().await;
    let form = s.refresh_form("x", None, &[("refresh_token", None)]);
    let (status, v, _) = s.post(form, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "invalid_request");
    assert_eq!(
        v["error_description"],
        "A refresh_token grant needs refresh_token."
    );
}

#[tokio::test]
async fn unknown_grant_type_still_unsupported() {
    let s = shop().await;
    let form = s.refresh_form("x", None, &[("grant_type", Some("password"))]);
    let (status, v, _) = s.post(form, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"], "unsupported_grant_type");
}

/// Stands in for the signer at its socket: each connection is held for `delay`, then passed
/// through to the real signer, moved to `real`.
fn slow_signer(sock: &std::path::Path, real: std::path::PathBuf, delay: std::time::Duration) {
    let listener = tokio::net::UnixListener::bind(sock).unwrap();
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            let real = real.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let mut outbound = tokio::net::UnixStream::connect(&real).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            });
        }
    });
}

/// A refresh whose request stops waiting after the rotation committed (the handler deadline,
/// a client gone) is undone once its tokens are signed: the client's retry with the same token
/// is served, not taken for reuse.
#[tokio::test]
async fn refresh_dropped_after_commit_is_undone_and_retry_is_served() {
    use std::time::Duration;
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let sock = s.front.env.paths.signer_sock();
    let real = sock.with_extension("real");
    std::fs::rename(&sock, &real).unwrap();
    slow_signer(&sock, real.clone(), Duration::from_millis(400));
    let form = s.refresh_form(&token, None, &[]);
    let stopped = tokio::time::timeout(Duration::from_millis(150), s.post(form, None)).await;
    assert!(stopped.is_err(), "the request was still signing");
    for _ in 0..200 {
        if log_text(&s.front).contains("grant_not_delivered") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(log_text(&s.front).contains("grant_not_delivered"));
    assert!(!used(&s, &token));
    std::fs::remove_file(&sock).unwrap();
    std::fs::rename(&real, &sock).unwrap();
    ok(&s.refresh(&token, None).await);
    assert_eq!(revoke_reason(&s, &gid), "");
}

/// The rotation and its signing run by the request's deadline: a refresh whose deadline
/// passes while the signer is slow is answered `503` by then, with the rotation undone, so
/// the client's retry with the same token is served rather than taken for reuse.
#[tokio::test]
async fn refresh_signing_ends_by_the_request_deadline() {
    use std::time::{Duration, Instant};
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let sock = s.front.env.paths.signer_sock();
    let real = sock.with_extension("real");
    std::fs::rename(&sock, &real).unwrap();
    slow_signer(&sock, real.clone(), Duration::from_millis(1500));
    let realm = s.front.realm().await;
    let ip = crate::mw::request_id::ClientIp(std::net::IpAddr::from([127, 0, 0, 1]));
    let rid = crate::mw::request_id::RequestId(
        nbm_types::Ulid::parse("01jf0000000000000000000001").unwrap(),
    );
    let p = super::super::client_auth::Presented {
        client_id: s.client,
        secret: s.secret.clone(),
    };
    let form = super::super::Form(
        [
            ("grant_type", "refresh_token"),
            ("refresh_token", token.as_str()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect(),
    );
    let started = Instant::now();
    let deadline = started + Duration::from_millis(400);
    let resp = crate::deadline::at(
        deadline,
        super::exchange(&s.front.state, &realm, &ip, &rid, &p, &form),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        started.elapsed() < Duration::from_millis(1400),
        "it waited for the signer"
    );
    assert!(!used(&s, &token));
    std::fs::remove_file(&sock).unwrap();
    std::fs::rename(&real, &sock).unwrap();
    ok(&s.refresh(&token, None).await);
    assert_eq!(revoke_reason(&s, &gid), "");
}

/// A display name stored before today's text rule, with bidi and zero-width marks, does not
/// stop its member signing in, exchanging a code or refreshing; tokens carry the name with
/// those marks dropped.
#[tokio::test]
async fn older_stored_display_name_signs_in_and_refreshes() {
    let mut s = shop().await;
    s.front
        .sql("UPDATE users SET display_name = 'Ann\u{202E}\u{200B}'");
    let first = issued(&mut s, "openid profile").await;
    let id0 = verify_jws(&s.front, first["id_token"].as_str().unwrap(), "JWT");
    assert_eq!(id0["name"], "Ann");
    let got = s.refresh(&rt(&first), None).await;
    let v = ok(&got);
    let id = verify_jws(&s.front, v["id_token"].as_str().unwrap(), "JWT");
    assert_eq!(id["name"], "Ann");
}

#[cfg(test)]
#[path = "refresh_family_tests.rs"]
mod family;

/// While admin's removal of the member, or of the app's refresh families, is recorded and not
/// finished, the refresh is refused with `invalid_grant` and writes nothing; another app's
/// rotation leaves it alone; a record that can't be read answers `503`.
#[tokio::test]
async fn refresh_refused_while_a_removal_is_pending() {
    use crate::admin_busy::put_record;
    let mut s = shop().await;
    let token = rt(&issued(&mut s, "openid").await);
    let realm = s.front.realm().await;
    let families = |label: &str| json!({"label": label, "revoke_families": true});
    let user = s.user.to_string();
    for (op, args) in [
        ("member.disable", json!({"user_id": user})),
        ("member.reinvite", json!({"user_id": user})),
        ("client.rotate", families("shop-app")),
    ] {
        put_record(&realm, Some((op, args)));
        let before = written(&s);
        let got = s.refresh(&token, None).await;
        assert_invalid_grant(&got);
        assert!(
            got.1["error_description"]
                .as_str()
                .unwrap()
                .contains("being removed"),
            "{op}"
        );
        assert!(!used(&s, &token) && written(&s) == before, "{op}");
    }
    put_record(&realm, None);
    assert_eq!(
        s.refresh(&token, None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    put_record(&realm, Some(("client.rotate", families("other-app"))));
    ok(&s.refresh(&token, None).await);
}
