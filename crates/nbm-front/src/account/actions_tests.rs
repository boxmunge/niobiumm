#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::harness::{enrol_member, form_token, signed_in, Browser, Front};
use crate::cookies::FormPurpose;
use crate::pages::msg::Msg;
use axum::http::StatusCode;
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_testkit::seed::{bystander_sql, holdings_sql, member_sql, BYSTANDER_SID};
use serde_json::{json, Value};

const OTHER: &str = "01jf4400000000000000000099";
const SESSION_HASH: &str = "(SELECT session_hash FROM sessions WHERE ended_at IS NULL)";

/// A realm with one enrolled member signed in on the returned browser.
async fn member() -> (Front, Browser, String) {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    // Enrolment signs the member in; end that session so the one below is the only one.
    front.sql("UPDATE sessions SET ended_at = 1, end_reason = 'signed_out'");
    let b = signed_in(&front, &mut auth).await;
    front.sql("DELETE FROM journal_outbox");
    let user = front.sql_text("SELECT user_id FROM users");
    (front, b, user)
}

/// Adds a second passkey row for `user` and returns its id.
fn add_row(front: &Front, user: &str, name: &str) -> i64 {
    front.sql(&format!(
        "INSERT INTO credentials (user_id, credential_id, passkey, name, backup_eligible, \
         backup_state, counter, created_at, flagged_counter_regression) \
         VALUES ('{user}', randomblob(16), x'00', '{name}', 0, 0, 0, 1, 0)"
    ));
    front.query_i64("SELECT MAX(id) FROM credentials")
}

fn session_row(front: &Front) -> i64 {
    front.query_i64("SELECT MIN(id) FROM credentials")
}

async fn post(front: &Front, b: &mut Browser, path: &str, extra: Value) -> (StatusCode, Value) {
    let cookie = b.jar.get("__Host-nbm-s-shop").cloned().unwrap_or_default();
    let mut body = json!({"form_token": form_token(front, FormPurpose::Account, &cookie)});
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let (s, v, _) = b.post_json(&format!("/r/shop/account/{path}"), body).await;
    (s, v)
}

fn events(front: &Front) -> Vec<String> {
    front
        .sql_blobs("SELECT event_json FROM journal_outbox ORDER BY staging_id")
        .iter()
        .map(|j| {
            let v: Value = serde_json::from_slice(j).unwrap();
            v["event"].as_str().unwrap().to_owned()
        })
        .collect()
}

fn count(front: &Front, sql: &str) -> i64 {
    front.query_i64(&format!("SELECT COUNT(*) FROM {sql}"))
}

const FAMILY: &str =
    "INSERT INTO families VALUES ('{id}', '{gid}', 'cl_01jf0000000000000000000000', \
                      '{user}', {hash}, {cred}, {offline}, 'openid', 1, 9999, 9999, NULL, NULL);";

fn family(id: &str, gid: &str, user: &str, hash: &str, cred: &str, offline: u8) -> String {
    FAMILY
        .replace("{id}", id)
        .replace("{gid}", gid)
        .replace("{user}", user)
        .replace("{hash}", hash)
        .replace("{cred}", cred)
        .replace("{offline}", &offline.to_string())
}

#[tokio::test]
async fn r08_sign_out_revokes_session_families_gate_sessions() {
    let (front, mut b, user) = member().await;
    let h = SESSION_HASH;
    front.sql(&format!(
        "{} {} INSERT INTO gate_sessions VALUES (x'{}', 'app.example.com', {h}, 1);",
        family("f1", "01jf6600000000000000000011", &user, h, "NULL", 0),
        family("f2", "01jf6600000000000000000012", &user, h, "NULL", 1),
        "ab".repeat(32),
    ));
    let (status, v) = post(&front, &mut b, "sign-out", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"next": "/r/shop/sign-in"}));
    assert!(!b.jar.contains_key("__Host-nbm-s-shop"), "cookie cleared");
    assert_eq!(count(&front, "sessions WHERE ended_at IS NULL"), 0);
    assert_eq!(
        front.sql_text("SELECT end_reason FROM sessions"),
        "signed_out"
    );
    assert_eq!(
        count(
            &front,
            "families WHERE family_id='f1' AND revoked_at IS NOT NULL"
        ),
        1
    );
    assert_eq!(
        count(
            &front,
            "families WHERE family_id='f2' AND revoked_at IS NULL"
        ),
        1
    );
    assert_eq!(count(&front, "gate_sessions"), 0);
    assert_eq!(events(&front), ["session.ended"]);
    assert_eq!(count(&front, "audit WHERE event = 'session.ended'"), 1);
}

#[tokio::test]
async fn r08_remove_revokes_dependents() {
    let (front, mut b, user) = member().await;
    let c2 = add_row(&front, &user, "second");
    let h = &format!("x'{}'", "91".repeat(32));
    front.sql(&format!(
        "INSERT INTO sessions VALUES ({h}, '01jf5500000000000000000091', '{user}', 1, 1, 9999, 9999, \
         1, {c2}, '[\"hwk\"]', NULL, NULL); {} \
         INSERT INTO gate_sessions VALUES (x'{}', 'app.example.com', {h}, 1);",
        family("f1", "01jf6600000000000000000011", &user, h, &c2.to_string(), 0),
        "cd".repeat(32),
    ));
    let (status, v) = post(&front, &mut b, "passkeys/remove", json!({"passkey": c2})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"next": "/r/shop/account"}));
    assert!(
        b.jar.contains_key("__Host-nbm-s-shop"),
        "own session stands"
    );
    assert_eq!(count(&front, "credentials"), 1);
    assert_eq!(
        front.sql_text(
            "SELECT end_reason FROM sessions WHERE public_sid='01jf5500000000000000000091'"
        ),
        "credential_removed"
    );
    assert_eq!(count(&front, "families WHERE revoked_at IS NOT NULL"), 1);
    assert_eq!(count(&front, "gate_sessions"), 0);
    assert_eq!(events(&front), ["credential.removed", "session.ended"]);
    assert_eq!(count(&front, "audit WHERE event = 'credential.removed'"), 1);
    assert_eq!(count(&front, "audit WHERE event = 'session.ended'"), 1);
}

#[tokio::test]
async fn r32_remove_revokes_offline_from_that_credential_only() {
    let (front, mut b, user) = member().await;
    let (c1, c2) = (session_row(&front), add_row(&front, &user, "second"));
    let h = SESSION_HASH;
    front.sql(&format!(
        "{} {}",
        family(
            "off2",
            "01jf6600000000000000000021",
            &user,
            h,
            &c2.to_string(),
            1
        ),
        family(
            "off1",
            "01jf6600000000000000000022",
            &user,
            h,
            &c1.to_string(),
            1
        ),
    ));
    let (status, v) = post(&front, &mut b, "passkeys/remove", json!({"passkey": c2})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        count(
            &front,
            "families WHERE family_id='off2' AND revoked_at IS NOT NULL"
        ),
        1
    );
    assert_eq!(
        count(
            &front,
            "families WHERE family_id='off1' AND revoked_at IS NULL"
        ),
        1
    );
}

#[tokio::test]
async fn last_passkey_refused_with_copy() {
    let (front, mut b, _) = member().await;
    let row = session_row(&front);
    let (status, v) = post(&front, &mut b, "passkeys/remove", json!({"passkey": row})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "last_passkey");
    assert_eq!(v["error"]["message"], Msg::PasskeyLast.text().unwrap());
    assert_eq!(count(&front, "credentials"), 1);
    assert!(events(&front).is_empty());
}

#[tokio::test]
async fn remove_requires_recent_auth() {
    let (front, mut b, user) = member().await;
    let c2 = add_row(&front, &user, "second");
    front.sql("UPDATE sessions SET auth_time = auth_time - 901");
    let (status, v) = post(&front, &mut b, "passkeys/remove", json!({"passkey": c2})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["code"], "reauth_required");
    assert_eq!(count(&front, "credentials"), 2);
    // Renaming and signing out do not need it.
    let (status, _) = post(
        &front,
        &mut b,
        "passkeys/rename",
        json!({"passkey": c2, "name": "x"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(&front, &mut b, "sign-out", json!({})).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn remove_own_session_credential_signs_out() {
    let (front, mut b, user) = member().await;
    add_row(&front, &user, "second");
    let own = session_row(&front);
    let (status, v) = post(&front, &mut b, "passkeys/remove", json!({"passkey": own})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"next": "/r/shop/sign-in"}));
    assert!(!b.jar.contains_key("__Host-nbm-s-shop"), "cookie cleared");
    assert_eq!(count(&front, "sessions WHERE ended_at IS NULL"), 0);
    assert_eq!(events(&front), ["credential.removed", "session.ended"]);
}

#[tokio::test]
async fn remove_of_another_members_passkey_is_not_found() {
    let (front, mut b, user) = member().await;
    add_row(&front, &user, "second");
    front.sql(&member_sql(OTHER, "Bo", false, 1, 1));
    let theirs = front.query_i64("SELECT MAX(id) FROM credentials");
    let (status, v) = post(
        &front,
        &mut b,
        "passkeys/remove",
        json!({"passkey": theirs}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
    assert_eq!(v["error"]["code"], "bad_request");
    assert_eq!(count(&front, "credentials"), 3);
}

#[tokio::test]
async fn sign_out_everywhere_ends_all_and_stages_one_event() {
    let (front, mut b, user) = member().await;
    front.sql(&member_sql(OTHER, "Bo", false, 1, 1));
    front.sql(&holdings_sql(&user, OTHER));
    front.sql(&bystander_sql(OTHER));
    // Every gate session hangs on a live session: drop the seed's one on its ended session and
    // add one on the member's own.
    front.sql(&format!(
        "DELETE FROM gate_sessions WHERE session_hash = x'{}'; \
         INSERT INTO gate_sessions VALUES (x'{}', 'app.example.com', {SESSION_HASH}, 1);",
        "12".repeat(32),
        "ee".repeat(32),
    ));
    let (status, v) = post(&front, &mut b, "sign-out-everywhere", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"next": "/r/shop/sign-in"}));
    assert!(!b.jar.contains_key("__Host-nbm-s-shop"));
    let mine = format!("user_id = '{user}'");
    assert_eq!(
        count(
            &front,
            &format!("sessions WHERE {mine} AND ended_at IS NULL")
        ),
        0
    );
    assert_eq!(
        count(
            &front,
            &format!("families WHERE {mine} AND revoked_at IS NULL")
        ),
        0
    );
    assert_eq!(count(&front, "gate_sessions"), 0);
    assert_eq!(events(&front), ["signout.everywhere"]);
    assert_eq!(count(&front, "audit WHERE event = 'signout.everywhere'"), 1);
    let details = front.sql_text("SELECT details FROM audit WHERE event = 'signout.everywhere'");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&details).unwrap(),
        json!({"sessions_ended": 3, "families_revoked": 2})
    );
    // Another member's session is not touched.
    assert_eq!(
        count(
            &front,
            &format!("sessions WHERE public_sid = '{BYSTANDER_SID}' AND ended_at IS NULL")
        ),
        1
    );
}

#[tokio::test]
async fn rename_validates_and_audits() {
    let (front, mut b, _) = member().await;
    let row = session_row(&front);
    for bad in ["a".repeat(65), "a\u{7}".to_owned(), String::new()] {
        let (status, v) = post(
            &front,
            &mut b,
            "passkeys/rename",
            json!({"passkey": row, "name": bad}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["code"], "name_invalid");
    }
    let (status, v) = post(
        &front,
        &mut b,
        "passkeys/rename",
        json!({"passkey": row, "name": "e\u{301}"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"next": "/r/shop/account"}));
    assert_eq!(
        front.sql_text(&format!("SELECT name FROM credentials WHERE id={row}")),
        "\u{e9}"
    );
    assert_eq!(count(&front, "audit WHERE event = 'credential.renamed'"), 1);
    assert!(events(&front).is_empty());
    // A passkey that is not theirs.
    front.sql(&member_sql(OTHER, "Bo", false, 1, 1));
    let theirs = front.query_i64("SELECT MAX(id) FROM credentials");
    let (status, v) = post(
        &front,
        &mut b,
        "passkeys/rename",
        json!({"passkey": theirs, "name": "mine"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
    assert_eq!(v["error"]["code"], "bad_request");
    assert_eq!(
        front.sql_text(&format!("SELECT name FROM credentials WHERE id={theirs}")),
        "key"
    );
    assert_eq!(count(&front, "audit WHERE event = 'credential.renamed'"), 1);
}

#[tokio::test]
async fn renames_are_limited_per_member_and_an_unchanged_name_writes_nothing() {
    let (front, mut b, _) = member().await;
    let row = session_row(&front);
    let rename = |name: String| json!({"passkey": row, "name": name});
    for n in 0..crate::rate::PASSKEY_RENAMES {
        let (status, v) = post(&front, &mut b, "passkeys/rename", rename(format!("k{n}"))).await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
    let (status, _) = post(&front, &mut b, "passkeys/rename", rename("over".into())).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let audited = count(&front, "audit WHERE event = 'credential.renamed'");
    assert_eq!(audited, i64::from(crate::rate::PASSKEY_RENAMES));
    // Once the window ends a rename to the same name answers as done and writes nothing.
    front.clock.advance(600);
    let last = format!("k{}", crate::rate::PASSKEY_RENAMES - 1);
    let (status, v) = post(&front, &mut b, "passkeys/rename", rename(last)).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        count(&front, "audit WHERE event = 'credential.renamed'"),
        audited
    );
}

#[tokio::test]
async fn account_actions_need_origin_and_token() {
    let (front, b, user) = member().await;
    let c2 = add_row(&front, &user, "second");
    let cookie = b.jar.get("__Host-nbm-s-shop").cloned().unwrap();
    let good = form_token(&front, FormPurpose::Account, &cookie);
    let wrong_purpose = form_token(&front, FormPurpose::AddStart, &cookie);
    let wrong_binding = form_token(&front, FormPurpose::Account, &"z".repeat(43));
    let calls = [
        ("sign-out", json!({})),
        ("sign-out-everywhere", json!({})),
        ("passkeys/remove", json!({"passkey": c2})),
        ("passkeys/rename", json!({"passkey": c2, "name": "x"})),
    ];
    let mut cross = b.fork();
    for (path, extra) in &calls {
        let mut body = extra.clone();
        body["form_token"] = json!(good);
        let mut no_origin = b.fork().without_origin();
        let (s, v, _) = no_origin
            .post_json(&format!("/r/shop/account/{path}"), body)
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path} without origin: {v}");
        for token in [wrong_purpose.as_str(), wrong_binding.as_str(), "junk", ""] {
            let mut body = extra.clone();
            body["form_token"] = json!(token);
            let (s, v, _) = cross
                .post_json(&format!("/r/shop/account/{path}"), body)
                .await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{path} {token:?}: {v}");
        }
    }
    assert_eq!(count(&front, "credentials"), 2);
    assert_eq!(
        front.sql_text(&format!("SELECT name FROM credentials WHERE id={c2}")),
        "second"
    );
    assert_eq!(count(&front, "sessions WHERE ended_at IS NULL"), 1);
    assert!(events(&front).is_empty());
}

/// Removing a passkey counts towards the member's passkey changes but is never refused for it.
#[tokio::test]
async fn removal_counts_towards_passkey_changes_and_is_never_refused() {
    use crate::rate::{RateKey, PASSKEY_CHANGES};
    let (front, mut b, user) = member().await;
    let realm = front.env.id;
    let key = RateKey::User(nbm_types::UserId::parse(&user).unwrap());
    let changes = &front.state.volume().passkey_changes;
    let now = front.realm().await.clock.now();
    for _ in 0..PASSKEY_CHANGES {
        changes.allow(&realm, &key, now, PASSKEY_CHANGES);
    }
    let c2 = add_row(&front, &user, "second");
    let (status, v) = post(&front, &mut b, "passkeys/remove", json!({"passkey": c2})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(count(&front, "credentials"), 1);
    let (front, mut b, user) = member().await;
    let c2 = add_row(&front, &user, "second");
    let (status, v) = post(&front, &mut b, "passkeys/remove", json!({"passkey": c2})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(front.state.volume().passkey_changes.keys(&front.env.id), 1);
}
