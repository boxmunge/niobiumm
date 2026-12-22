#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::harness::{enrol_member, session_tokens, signed_in, Browser, Front};
use crate::cookies::FormPurpose;
use crate::session::RECENT_AUTH;
use axum::http::StatusCode;
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_types::Clock;
use serde_json::{json, Value};

pub(crate) const PURPOSES: (FormPurpose, FormPurpose) =
    (FormPurpose::ReauthStart, FormPurpose::ReauthFinish);
const ORIGIN: &str = "https://auth.example.com";

pub(crate) async fn start(b: &mut Browser, front: &Front) -> (StatusCode, Value) {
    let (token, _) = session_tokens(front, b, PURPOSES);
    let (s, v, _) = b
        .post_json("/r/shop/account/reauth/start", json!({"form_token": token}))
        .await;
    (s, v)
}

pub(crate) async fn finish(
    b: &mut Browser,
    front: &Front,
    ceremony: &Value,
    credential: Value,
) -> (StatusCode, Value) {
    let (_, token) = session_tokens(front, b, PURPOSES);
    let (s, v, _) = b
        .post_json(
            "/r/shop/account/reauth/finish",
            json!({"form_token": token, "ceremony": ceremony, "credential": credential}),
        )
        .await;
    (s, v)
}

/// One whole recent-authentication round with the member's own authenticator.
pub(crate) async fn reauth(
    b: &mut Browser,
    front: &Front,
    auth: &mut TestAuthenticator,
) -> (StatusCode, Value) {
    let (status, v) = start(b, front).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    finish(b, front, &v["ceremony"], cred).await
}

fn auth_times(front: &Front) -> i64 {
    front.query_i64(
        "SELECT auth_time FROM sessions WHERE ended_at IS NULL ORDER BY rowid DESC LIMIT 1",
    )
}

fn failed(v: &Value) {
    assert_eq!(v["error"]["code"], "passkey_failed", "{v}");
}

#[tokio::test]
async fn reauth_bumps_auth_time_and_audits_without_events() {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    let mut b = signed_in(&front, &mut auth).await;
    front.clock.advance(1000);
    let before = auth_times(&front);
    let events_before = front.query_i64("SELECT COUNT(*) FROM journal_outbox");
    let (status, v) = reauth(&mut b, &front, &mut auth).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // The page learns until when the new authentication counts.
    assert_eq!(
        v,
        json!({"ok": true, "recent_until": front.clock.now() + RECENT_AUTH})
    );
    assert_eq!(auth_times(&front), front.clock.now());
    assert!(auth_times(&front) > before);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM journal_outbox"),
        events_before
    );
    let details: String = rusqlite::Connection::open(front.store_path())
        .unwrap()
        .query_row(
            "SELECT details FROM audit WHERE event = 'signin.succeeded' ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(details, r#"{"reauth":true}"#);
    assert_eq!(front.query_i64("SELECT COUNT(*) FROM ceremonies"), 0);
}

#[tokio::test]
async fn reauth_restricted_to_own_credentials() {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    let mine = enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    let mut other = TestAuthenticator::new();
    let theirs = enrol_member(&front, &mut other, 2, &Knobs::default()).await;
    let mut b = signed_in(&front, &mut auth).await;
    front.clock.advance(1000);
    let before = auth_times(&front);
    let (status, v) = start(&mut b, &front).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(v["options"].get("mediation").is_none(), "{v}");
    let allowed: Vec<&str> = v["options"]["publicKey"]["allowCredentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(allowed, [mine.as_str()]);
    let knobs = Knobs {
        pick: Some(theirs),
        ..Knobs::default()
    };
    let cred = other.authenticate(&v["options"], ORIGIN, &knobs);
    let (status, body) = finish(&mut b, &front, &v["ceremony"], cred).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    failed(&body);
    assert_eq!(auth_times(&front), before);
    let reason: String = rusqlite::Connection::open(front.store_path())
        .unwrap()
        .query_row(
            "SELECT details FROM audit WHERE event = 'signin.failed' ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(reason, r#"{"reason":"wrong_user"}"#);
}

#[tokio::test]
async fn reauth_state_fits_with_ten_passkeys() {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    let mut b = signed_in(&front, &mut auth).await;
    for _ in 0..9 {
        front.sql(
            "INSERT INTO credentials (user_id, credential_id, passkey, name, backup_eligible, \
             backup_state, counter, created_at, flagged_counter_regression) \
             SELECT user_id, randomblob(64), x'00', 'key', 0, 0, 0, 1, 0 FROM users LIMIT 1;",
        );
    }
    let (status, v) = start(&mut b, &front).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        v["options"]["publicKey"]["allowCredentials"]
            .as_array()
            .unwrap()
            .len(),
        10
    );
    assert!(front.query_i64("SELECT length(state_blob) FROM ceremonies") <= 2048);
}

#[tokio::test]
async fn reauth_finish_after_sign_out_refused() {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    let mut b = signed_in(&front, &mut auth).await;
    let (_, v) = start(&mut b, &front).await;
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    front.sql("UPDATE sessions SET ended_at = 1, end_reason = 'sign_out'");
    let snapshot = |f: &Front| {
        f.query_i64("SELECT SUM(auth_time) FROM sessions") * 1_000_000
            + f.query_i64("SELECT SUM(counter) FROM credentials") * 1_000
            + f.query_i64("SELECT SUM(COALESCE(last_used_at, 0)) FROM credentials") % 1_000
    };
    let used = front.query_i64("SELECT last_used_at FROM credentials");
    let before = (
        snapshot(&front),
        front.query_i64("SELECT SUM(auth_time) FROM sessions"),
    );
    front.clock.advance(1000);
    let (status, body) = finish(&mut b, &front, &v["ceremony"], cred).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    failed(&body);
    let after = (
        snapshot(&front),
        front.query_i64("SELECT SUM(auth_time) FROM sessions"),
    );
    assert_eq!(before, after);
    assert_eq!(
        front.query_i64("SELECT last_used_at FROM credentials"),
        used
    );
}

#[tokio::test]
async fn reauth_finish_from_another_session_is_refused() {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    let mut a = signed_in(&front, &mut auth).await;
    let mut b = signed_in(&front, &mut auth).await;
    let (_, v) = start(&mut a, &front).await;
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    front.clock.advance(1000);
    let sum = front.query_i64("SELECT SUM(auth_time) FROM sessions");
    let (status, body) = finish(&mut b, &front, &v["ceremony"], cred).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    failed(&body);
    assert_eq!(front.query_i64("SELECT SUM(auth_time) FROM sessions"), sum);
}
