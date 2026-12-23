#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::harness::{enrol_member, session_tokens, signed_in, Browser, Front};
use crate::ceremony::reauth::tests::reauth;
use crate::cookies::FormPurpose;
use axum::http::StatusCode;
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use serde_json::{json, Value};

pub(crate) const PURPOSES: (FormPurpose, FormPurpose) =
    (FormPurpose::AddStart, FormPurpose::AddFinish);
const ORIGIN: &str = "https://auth.example.com";

fn count(front: &Front, table: &str) -> i64 {
    front.query_i64(&format!("SELECT COUNT(*) FROM {table}"))
}

fn events(front: &Front) -> Vec<String> {
    let c = rusqlite::Connection::open(front.store_path()).unwrap();
    let mut s = c
        .prepare("SELECT event_json FROM journal_outbox ORDER BY staging_id")
        .unwrap();
    let rows: Vec<Vec<u8>> = s
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    rows.iter()
        .map(|j| {
            let v: Value = serde_json::from_slice(j).unwrap();
            v["event"].as_str().unwrap().to_owned()
        })
        .collect()
}

async fn start(b: &mut Browser, front: &Front) -> (StatusCode, Value) {
    let (token, _) = session_tokens(front, b, PURPOSES);
    let (s, v, _) = b
        .post_json(
            "/r/shop/account/passkeys/add/start",
            json!({"form_token": token}),
        )
        .await;
    (s, v)
}

async fn finish(
    b: &mut Browser,
    front: &Front,
    ceremony: &Value,
    credential: Value,
) -> (StatusCode, Value) {
    let (_, token) = session_tokens(front, b, PURPOSES);
    let (s, v, _) = b
        .post_json(
            "/r/shop/account/passkeys/add/finish",
            json!({"form_token": token, "ceremony": ceremony, "credential": credential}),
        )
        .await;
    (s, v)
}

/// A realm with one enrolled member, signed in on `b`, whose last sign-in was `age` seconds ago.
async fn member(age: i64) -> (Front, TestAuthenticator, Browser, String) {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    let id = enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    let b = signed_in(&front, &mut auth).await;
    front.sql(&format!(
        "UPDATE sessions SET auth_time = auth_time - {age}"
    ));
    (front, auth, b, id)
}

#[tokio::test]
async fn add_requires_recent_auth() {
    let (front, _auth, mut b, _) = member(901).await;
    let (status, v) = start(&mut b, &front).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["code"], "reauth_required");
    assert_eq!(count(&front, "ceremonies"), 0);
}

#[tokio::test]
async fn add_after_reauth_succeeds() {
    let (front, mut auth, mut b, first) = member(901).await;
    let (status, v) = reauth(&mut b, &front, &mut auth).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, started) = start(&mut b, &front).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let pk = &started["options"]["publicKey"];
    let excluded: Vec<&str> = pk["excludeCredentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(excluded, [first.as_str()]);
    assert_eq!(pk["authenticatorSelection"]["residentKey"], "required");
    let cred = auth.register(&started["options"], ORIGIN, &Knobs::default());
    let (status, v) = finish(&mut b, &front, &started["ceremony"], cred).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"next": "/r/shop/account"}));
    assert_eq!(count(&front, "credentials"), 2);
    assert_eq!(count(&front, "ceremonies"), 0);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM credentials WHERE name = 'Passkey 2'"),
        1
    );
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM audit WHERE event = 'credential.added'"),
        2
    );
    assert_eq!(events(&front).last().unwrap(), "credential.added");
}

#[tokio::test]
async fn add_start_over_state_cap_refused_cleanly() {
    let (front, _auth, mut b, _) = member(0).await;
    for _ in 0..40 {
        front.sql(
            "INSERT INTO credentials (user_id, credential_id, passkey, name, backup_eligible, \
             backup_state, counter, created_at, flagged_counter_regression) \
             SELECT user_id, randomblob(64), x'00', 'key', 0, 0, 0, 1, 0 FROM users LIMIT 1;",
        );
    }
    let (status, v) = start(&mut b, &front).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "too_many_passkeys");
    assert_eq!(count(&front, "ceremonies"), 0);
}

#[tokio::test]
async fn add_finish_after_sign_out_refused() {
    let (front, mut auth, mut b, _) = member(0).await;
    let (_, started) = start(&mut b, &front).await;
    let cred = auth.register(&started["options"], ORIGIN, &Knobs::default());
    front.sql("UPDATE sessions SET ended_at = 1, end_reason = 'sign_out'");
    let (status, v) = finish(&mut b, &front, &started["ceremony"], cred).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["code"], "passkey_failed");
    assert_eq!(count(&front, "credentials"), 1);
}

#[tokio::test]
async fn add_of_a_non_resident_passkey_is_refused_and_keeps_the_ceremony() {
    let (front, mut auth, mut b, _) = member(0).await;
    let (_, started) = start(&mut b, &front).await;
    let knobs = Knobs {
        cred_props_rk: Some(false),
        ..Knobs::default()
    };
    let cred = auth.register(&started["options"], ORIGIN, &knobs);
    let (status, v) = finish(&mut b, &front, &started["ceremony"], cred).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["code"], "passkey_not_resident");
    assert_eq!(count(&front, "credentials"), 1);
    assert_eq!(count(&front, "ceremonies"), 1);
    // Not a finish attempt: nothing was counted against the address.
    assert_eq!(count(&front, "rate_buckets"), 0);
    let cred = auth.register(&started["options"], ORIGIN, &Knobs::default());
    let (status, v) = finish(&mut b, &front, &started["ceremony"], cred).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(count(&front, "credentials"), 2);
}

#[tokio::test]
async fn add_finish_of_another_users_ceremony_is_refused() {
    let (front, mut auth, mut b, _) = member(0).await;
    let (_, started) = start(&mut b, &front).await;
    let cred = auth.register(&started["options"], ORIGIN, &Knobs::default());
    // The ceremony row now belongs to someone else.
    let other = nbm_types::Ulid::from_bytes([9; 16]);
    front.sql(&format!(
        "INSERT INTO users VALUES ('{other}', randomblob(16), 'Bo', 'active', 0, 1, 1);\n\
         UPDATE ceremonies SET user_id = '{other}';"
    ));
    let (status, v) = finish(&mut b, &front, &started["ceremony"], cred).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["code"], "passkey_failed");
    assert_eq!(count(&front, "credentials"), 1);
}

#[tokio::test]
async fn add_start_without_a_session_is_unauthorised() {
    let front = Front::new();
    let mut b = front.browser();
    let (status, v, _) = b
        .post_json(
            "/r/shop/account/passkeys/add/start",
            json!({"form_token": "x"}),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{v}");
    assert_eq!(v["error"]["code"], "not_signed_in");
}

#[tokio::test]
async fn add_finish_from_another_session_is_refused() {
    let (front, mut auth, mut a, _) = member(0).await;
    let mut b = signed_in(&front, &mut auth).await;
    let (_, started) = start(&mut a, &front).await;
    let cred = auth.register(&started["options"], ORIGIN, &Knobs::default());
    // B's own cookie and tokens, A's ceremony.
    let (status, v) = finish(&mut b, &front, &started["ceremony"], cred).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["code"], "passkey_failed");
    assert_eq!(count(&front, "credentials"), 1);
}

#[tokio::test]
async fn add_and_reauth_tokens_are_not_interchangeable() {
    use crate::ceremony::reauth::tests::PURPOSES as REAUTH;
    let (front, mut auth, mut b, _) = member(0).await;
    // An add start token at the reauth start, and the reverse.
    let (add_start, add_finish) = session_tokens(&front, &b, PURPOSES);
    let (re_start, re_finish) = session_tokens(&front, &b, REAUTH);
    for (path, token) in [
        ("/r/shop/account/reauth/start", &add_start),
        ("/r/shop/account/passkeys/add/start", &re_start),
    ] {
        let (s, v, _) = b.post_json(path, json!({"form_token": token})).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path} {v}");
    }
    let (_, started) = start(&mut b, &front).await;
    let cred = auth.register(&started["options"], ORIGIN, &Knobs::default());
    let (s, v, _) = b
        .post_json(
            "/r/shop/account/passkeys/add/finish",
            json!({"form_token": re_finish, "ceremony": started["ceremony"], "credential": cred}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, v) = crate::ceremony::reauth::tests::start(&mut b, &front).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let (s, v, _) = b
        .post_json(
            "/r/shop/account/reauth/finish",
            json!({"form_token": add_finish, "ceremony": v["ceremony"], "credential": cred}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    // Neither refusal consumed the add ceremony.
    assert_eq!(count(&front, "ceremonies"), 2);
}

#[tokio::test]
async fn adding_passkeys_is_limited_per_member() {
    let (front, _auth, mut b, _) = member(0).await;
    for _ in 0..crate::rate::PASSKEY_CHANGES {
        let (status, v) = start(&mut b, &front).await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
    let (status, v) = start(&mut b, &front).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(v["error"]["code"], "throttled");
}
