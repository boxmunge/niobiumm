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
/// The oldest seeded session, the one a sign-in past the limit ends.
const OLDEST: &str = "01jf7700000000000000000000";
const OLDEST_HASH: &str = "x'0101010101010101010101010101010101010101010101010101010101010101'";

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

fn exec(front: &Front, sql: &str) {
    rusqlite::Connection::open(front.store_path())
        .unwrap()
        .execute_batch(sql)
        .expect("seed");
}

fn text(front: &Front, sql: &str) -> String {
    rusqlite::Connection::open(front.store_path())
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
}

/// One session row of `user` on passkey row `cred`: `n` orders it (older first), `expiry`
/// is both its expiries.
fn session(sid: &str, hash: &str, user: &str, cred: &str, n: i64, expiry: i64) -> String {
    format!(
        "INSERT INTO sessions (session_hash, public_sid, user_id, created_at, last_seen_at, \
         idle_expires_at, absolute_expires_at, auth_time, credential_id, amr) VALUES \
         ({hash}, '{sid}', '{user}', {n}, {n}, {expiry}, {expiry}, {n}, {cred}, '[\"hwk\"]');"
    )
}

#[tokio::test]
async fn a_member_holds_at_most_the_session_limit_and_only_the_oldest_ends() {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    let user = text(&front, "SELECT user_id FROM users");
    let cred: i64 = text(&front, "SELECT CAST(id AS TEXT) FROM credentials")
        .parse()
        .unwrap();
    let c = cred.to_string();
    let max = i64::try_from(MAX_LIVE_SESSIONS_PER_MEMBER).unwrap();
    let live =
        format!("SELECT COUNT(*) FROM sessions WHERE user_id = '{user}' AND ended_at IS NULL");
    let have = front.query_i64(&live);
    // Up to the limit with older working sessions; the oldest has a session-bound family and
    // an offline one. Expired sessions and sessions of a removed passkey don't count.
    let mut seed = session(OLDEST, OLDEST_HASH, &user, &c, 0, 99_999_999_999);
    for i in 1..(max - have) {
        let sid = format!("01jf77{i:020}");
        seed.push_str(&session(
            &sid,
            "randomblob(32)",
            &user,
            &c,
            i,
            99_999_999_999,
        ));
    }
    for i in 0..5 {
        let sid = format!("01jf88{i:020}");
        seed.push_str(&session(&sid, "randomblob(32)", &user, &c, i, 1));
        let sid = format!("01jf99{i:020}");
        seed.push_str(&session(
            &sid,
            "randomblob(32)",
            &user,
            "NULL",
            i,
            99_999_999_999,
        ));
    }
    let family = |f: &str, gid: &str, offline: u8| {
        format!(
            "INSERT INTO families (family_id, public_gid, client_id, user_id, session_hash, \
             offline, scope, created_at, idle_expires_at, absolute_expires_at) VALUES \
             ('{f}', '{gid}', 'cl_01jf0000000000000000000000', '{user}', {OLDEST_HASH}, \
             {offline}, 'openid', 1, 99999999999, 99999999999);"
        )
    };
    let seed = format!(
        "{seed}{}{}",
        family("fbound", "01jfaa00000000000000000001", 0),
        family("foffline", "01jfaa00000000000000000002", 1)
    );
    exec(&front, &seed);
    let limit_lines = || {
        front
            .cap
            .lines()
            .iter()
            .filter(|l| l["event"] == "session_limit_reached")
            .count()
    };
    assert_eq!(limit_lines(), 0);

    sign_in(&front, &mut auth).await;
    // The owner can see why the oldest session stopped working.
    assert_eq!(limit_lines(), 1);
    let line = front
        .cap
        .lines()
        .into_iter()
        .find(|l| l["event"] == "session_limit_reached")
        .unwrap();
    assert!(line["msg"].as_str().unwrap().contains(&user), "{line}");

    let ended = |sid: &str| {
        text(
            &front,
            &format!(
                "SELECT COALESCE(end_reason, 'live') FROM sessions WHERE public_sid = '{sid}'"
            ),
        )
    };
    assert_eq!(ended(OLDEST), "superseded", "the oldest made room");
    assert_eq!(ended("01jf7700000000000000000001"), "live");
    let working = format!(
        "SELECT COUNT(*) FROM sessions WHERE user_id = '{user}' AND ended_at IS NULL \
         AND idle_expires_at > 1000 AND credential_id = {cred}"
    );
    assert_eq!(front.query_i64(&working), max);
    // Sessions that don't work were neither counted nor ended.
    let untouched = "SELECT COUNT(*) FROM sessions WHERE (public_sid LIKE '01jf88%' \
                     OR public_sid LIKE '01jf99%') AND ended_at IS NULL";
    assert_eq!(front.query_i64(untouched), 10);
    let revoked = |f: &str| {
        text(
            &front,
            &format!(
                "SELECT COALESCE(revoke_reason, 'live') FROM families WHERE family_id = '{f}'"
            ),
        )
    };
    assert_ne!(
        revoked("fbound"),
        "live",
        "the session-bound family ends with its session"
    );
    assert_eq!(revoked("foffline"), "live", "an offline grant survives");
}
