#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::string_slice
)]
use super::MAX_LIVE_SESSIONS_PER_MEMBER;
use crate::ceremony::harness::{enrol_member, Front};
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use serde_json::json;

const ORIGIN: &str = "https://auth.example.com";

/// Signs in once on a fresh browser (no session cookie to supersede).
async fn sign_in(front: &Front, auth: &mut TestAuthenticator) {
    let mut b = front.browser();
    let (status, html, _) = b.get("/r/shop/sign-in").await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let token = |name: &str| {
        let at = html.find(&format!("{name}=\"")).unwrap() + name.len() + 2;
        html[at..].split('"').next().unwrap().to_owned()
    };
    let (start, finish) = (token("data-start-token"), token("data-finish-token"));
    let (_, v, _) = b
        .post_json("/r/shop/sign-in/start", json!({"form_token": start}))
        .await;
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let (status, body, _) = b
        .post_json(
            "/r/shop/sign-in/finish",
            json!({"form_token": finish, "ceremony": v["ceremony"], "credential": cred,
                   "txn": null}),
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_member_holds_at_most_the_session_limit() {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    let user: String = rusqlite::Connection::open(front.store_path())
        .unwrap()
        .query_row("SELECT user_id FROM users", [], |r| r.get(0))
        .unwrap();
    let max = i64::try_from(MAX_LIVE_SESSIONS_PER_MEMBER).unwrap();
    let live =
        format!("SELECT COUNT(*) FROM sessions WHERE user_id = '{user}' AND ended_at IS NULL");
    let have = front.query_i64(&live);
    // Fill up to the limit with older sessions, created before any the member holds.
    let c = rusqlite::Connection::open(front.store_path()).unwrap();
    for i in 0..(max - have) {
        c.execute(
            "INSERT INTO sessions (session_hash, public_sid, user_id, created_at, last_seen_at, \
             idle_expires_at, absolute_expires_at, auth_time, credential_id, amr) \
             VALUES (randomblob(32), ?1, ?2, ?3, ?3, 99999999999, 99999999999, ?3, NULL, '[\"hwk\"]')",
            rusqlite::params![format!("01jf77{i:020}"), user, i],
        )
        .expect("seed a session");
    }
    drop(c);
    assert_eq!(front.query_i64(&live), max);
    sign_in(&front, &mut auth).await;
    assert_eq!(front.query_i64(&live), max, "the oldest made room");
    let oldest = "SELECT end_reason FROM sessions WHERE public_sid = '01jf7700000000000000000000'";
    let c = rusqlite::Connection::open(front.store_path()).unwrap();
    let reason: String = c.query_row(oldest, [], |r| r.get(0)).unwrap();
    assert_eq!(reason, "superseded");
}
