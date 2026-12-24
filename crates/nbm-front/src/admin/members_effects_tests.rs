//! What the member actions stage, audit and answer: the socket-equivalent events, the
//! reinvite link, roles, self-actions and no-ops.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use super::members_tests::{
    act, code, cookie_of, member_page, outbox_events, seed, state_of, user, written, ADMIN,
    EVERYWHERE, REINVITE, ROLES, STATE,
};
use crate::ceremony::harness::{signed_in_as, Front};
use crate::http::test_env::AUTH;
use crate::pages::format;
use axum::http::StatusCode;
use nbm_store::config::{RoleEntry, RoleState};
use nbm_store::write_config;
use nbm_testkit::seed::{
    bystander_sql, holdings_sql, BYSTANDER_GIDS, BYSTANDER_SID, HOLD_UNBOUND_INVITE,
};
use nbm_types::{Clock, RoleName, Ulid};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn names(events: &[Value]) -> Vec<&str> {
    events
        .iter()
        .map(|e| e["event"].as_str().unwrap())
        .collect()
}

/// The newest audit row's event and details.
fn last_audit(front: &Front) -> (String, Value) {
    let row = front.sql_text("SELECT event || ' ' || details FROM audit ORDER BY seq DESC LIMIT 1");
    let (event, details) = row.split_once(' ').unwrap();
    (event.to_owned(), serde_json::from_str(details).unwrap())
}

/// A member `u` holding sessions, families, invites, ceremonies and codes, next to `v`'s
/// rows that must survive.
fn holder(front: &Front, u: &Ulid, v: &Ulid) {
    seed(front, u, "Una", false, 2);
    seed(front, v, "Vic", false, 1);
    front.sql(&holdings_sql(&u.to_string(), &v.to_string()));
    front.sql(&bystander_sql(&v.to_string()));
}

/// `v`'s rows (and the unbound invite) are as `holder` left them.
fn bystander_untouched(front: &Front, v: &Ulid) {
    let live = front.sql_text(&format!(
        "SELECT public_sid FROM sessions WHERE user_id = '{v}' AND ended_at IS NULL"
    ));
    assert_eq!(live, BYSTANDER_SID);
    let fams =
        format!("SELECT COUNT(*) FROM families WHERE user_id = '{v}' AND revoked_at IS NULL");
    assert_eq!(
        front.query_i64(&fams),
        i64::try_from(BYSTANDER_GIDS.len()).unwrap()
    );
    let mine =
        |t: &str| front.query_i64(&format!("SELECT COUNT(*) FROM {t} WHERE user_id = '{v}'"));
    assert_eq!((mine("ceremonies"), mine("codes")), (1, 1));
    let unbound = format!(
        "SELECT COUNT(*) FROM invites WHERE invite_id = '{HOLD_UNBOUND_INVITE}' AND voided_at IS NULL"
    );
    assert_eq!(front.query_i64(&unbound), 1);
}

/// `u`'s access is gone: no live session or family, ceremony, code or gate session.
fn holdings_gone(front: &Front, u: &Ulid) {
    for sql in [
        format!("SELECT COUNT(*) FROM sessions WHERE user_id = '{u}' AND ended_at IS NULL"),
        format!("SELECT COUNT(*) FROM families WHERE user_id = '{u}' AND revoked_at IS NULL"),
        format!("SELECT COUNT(*) FROM ceremonies WHERE user_id = '{u}' OR invite_id IS NOT NULL"),
        format!("SELECT COUNT(*) FROM codes WHERE user_id = '{u}'"),
        "SELECT COUNT(*) FROM gate_sessions".to_owned(),
    ] {
        assert_eq!(front.query_i64(&sql), 0, "{sql}");
    }
}

/// R08 and R31, page part: a disable stages what the socket journals, one `user.disabled`
/// that stands for every holding it ends; the counts are in the audit record.
#[tokio::test]
async fn page_disable_stages_socket_equivalent_events() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let (u, v) = (user(2), user(3));
    holder(&front, &u, &v);
    let (status, body, _) = act(
        &front,
        &mut b,
        STATE,
        json!({"user_id": u, "state": "disabled"}),
    )
    .await;
    assert_eq!((status, body), (StatusCode::OK, member_page(&u)));
    let events = outbox_events(&front);
    assert_eq!(names(&events), ["user.disabled"]);
    assert_eq!(
        last_audit(&front),
        (
            "user.disabled".to_owned(),
            json!({"sessions_ended": 2, "families_revoked": 2, "invites_voided": 1})
        )
    );
    holdings_gone(&front, &u);
    bystander_untouched(&front, &v);
}

#[tokio::test]
async fn page_reinvite_wipes_and_returns_link_once() {
    let front = Front::new();
    let a = user(1);
    let mut b = signed_in_as(&front, &a, true, 0).await;
    let (u, v) = (user(2), user(3));
    holder(&front, &u, &v);
    let now = front.clock.now();
    let (status, body, headers) = act(&front, &mut b, REINVITE, json!({"user_id": u})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(headers.get("set-cookie").is_none());
    let url = body["url"].as_str().unwrap();
    let prefix = format!("https://{AUTH}/r/shop/invite#");
    let token = url.strip_prefix(&prefix).unwrap();
    assert!(token.starts_with("nbmiv_") && token.len() == 49, "{token}");
    assert_eq!(body["expires"], format::date_time(now + 259_200).unwrap());
    assert_eq!(body["next"], member_page(&u)["next"]);
    assert_eq!(
        front.query_i64(&format!(
            "SELECT COUNT(*) FROM credentials WHERE user_id = '{u}'"
        )),
        0
    );
    let bound = front.sql_blobs(&format!(
        "SELECT token_hash FROM invites WHERE for_user_id = '{u}' AND voided_at IS NULL \
         AND consumed_at IS NULL"
    ));
    assert_eq!(bound, [Sha256::digest(token.as_bytes()).to_vec()]);
    let row = front.sql_text(&format!(
        "SELECT created_by || ' ' || (expires_at - created_at) || ' ' || realm_admin || ' ' \
         || roles FROM invites WHERE for_user_id = '{u}' AND voided_at IS NULL \
         AND consumed_at IS NULL"
    ));
    assert_eq!(row, format!("admin_page:{a} 259200 0 []"));
    let events = outbox_events(&front);
    assert_eq!(names(&events), ["user.reinvited"]);
    let (event, details) = last_audit(&front);
    assert_eq!(event, "user.reinvited");
    assert_eq!(details["passkeys_removed"], 2);
    assert_eq!(details["sessions_ended"], 2);
    assert_eq!(details["families_revoked"], 2);
    assert!(details["invite_id"].as_str().unwrap().starts_with("inv_"));
    // The token is in the reply only.
    let audit = front.sql_text("SELECT group_concat(event || details || target) FROM audit");
    assert!(!audit.contains("nbmiv_"), "{audit}");
    let invites = front.sql_text("SELECT group_concat(created_by || roles) FROM invites");
    assert!(!invites.contains("nbmiv_"));
    assert!(!String::from_utf8(
        front
            .sql_blobs("SELECT event_json FROM journal_outbox")
            .concat()
    )
    .unwrap()
    .contains("nbmiv_"));
    assert!(front
        .cap
        .lines()
        .iter()
        .all(|l| !l.to_string().contains("nbmiv_")));
    holdings_gone(&front, &u);
    bystander_untouched(&front, &v);
}

#[tokio::test]
async fn page_reinvite_disabled_refused() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let bob = user(2);
    seed(&front, &bob, "Bob", false, 1);
    front.sql(&format!(
        "UPDATE users SET state = 'disabled' WHERE user_id = '{bob}'"
    ));
    let (status, v, _) = act(&front, &mut b, REINVITE, json!({"user_id": bob})).await;
    assert_eq!(
        (status, code(&v)),
        (StatusCode::CONFLICT, "member_disabled")
    );
    assert_eq!(
        v["error"]["message"],
        "Bob is disabled. Enable them first, then send the new invitation."
    );
    let creds = format!("SELECT COUNT(*) FROM credentials WHERE user_id = '{bob}'");
    assert_eq!(front.query_i64(&creds), 1);
    assert_eq!(front.query_i64("SELECT COUNT(*) FROM invites"), 0);
    assert_eq!(written(&front), (0, 0));
}

fn role(name: &str, state: RoleState) -> RoleEntry {
    RoleEntry {
        name: RoleName::parse(name).unwrap(),
        state,
        disabled_at: (state == RoleState::Disabled).then_some(1_700_000_001),
        created_at: 1_700_000_000,
    }
}

#[tokio::test]
async fn roles_change_only_active_roles() {
    let front = Front::new();
    let mut cfg = front.env.config.clone();
    cfg.roles.push(role("gone", RoleState::Disabled));
    cfg.roles.push(role("extra", RoleState::Active));
    cfg.realm.revision = 2;
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    front.sql("UPDATE config_copy SET revision = 2");
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let u = user(2);
    seed(&front, &u, "Una", false, 1);
    front.sql(&format!(
        "INSERT INTO user_roles (user_id, role) VALUES ('{u}', 'staff'), ('{u}', 'gone')"
    ));
    for roles in [json!(["gone"]), json!(["extra", "extra"]), json!(["nope"])] {
        let (status, v, _) =
            act(&front, &mut b, ROLES, json!({"user_id": u, "roles": roles})).await;
        assert_eq!(
            (status, code(&v)),
            (StatusCode::BAD_REQUEST, "role_invalid"),
            "{roles}"
        );
        assert_eq!(v["error"]["field"], "roles");
    }
    assert_eq!(written(&front), (0, 0));
    let (status, v, _) = act(
        &front,
        &mut b,
        ROLES,
        json!({"user_id": u, "roles": ["extra"]}),
    )
    .await;
    assert_eq!((status, v), (StatusCode::OK, member_page(&u)));
    let held = front.sql_text(&format!(
        "SELECT group_concat(role, ',') FROM (SELECT role FROM user_roles WHERE user_id = '{u}' ORDER BY role)"
    ));
    assert_eq!(held, "extra,gone");
    let events = outbox_events(&front);
    let subjects: Vec<(&str, &Value)> = events
        .iter()
        .map(|e| (e["event"].as_str().unwrap(), &e["subject"]["role"]))
        .collect();
    assert_eq!(
        subjects,
        [
            ("role.assigned", &json!("extra")),
            ("role.unassigned", &json!("staff"))
        ]
    );
    let audits = front.sql_text(
        "SELECT group_concat(event || ' ' || details, ' | ') FROM \
         (SELECT event, details FROM audit ORDER BY seq)",
    );
    assert_eq!(
        audits,
        r#"role.assigned {"roles":["extra"]} | role.unassigned {"roles":["staff"]}"#
    );
}

#[tokio::test]
async fn sign_out_everywhere_from_admin_stages_one_event() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let (u, v) = (user(2), user(3));
    holder(&front, &u, &v);
    let (status, body, headers) = act(&front, &mut b, EVERYWHERE, json!({"user_id": u})).await;
    assert_eq!((status, body), (StatusCode::OK, member_page(&u)));
    assert!(headers.get("set-cookie").is_none());
    assert_eq!(names(&outbox_events(&front)), ["signout.everywhere"]);
    let (event, details) = last_audit(&front);
    assert_eq!(event, "signout.everywhere");
    assert_eq!(details, json!({"sessions_ended": 2, "families_revoked": 2}));
    let live = format!("SELECT COUNT(*) FROM sessions WHERE user_id = '{u}' AND ended_at IS NULL");
    assert_eq!(front.query_i64(&live), 0);
    bystander_untouched(&front, &v);
}

/// The admin page's own `GET` is not part of this test; the account page
/// stands in for "the next page needs a session".
#[tokio::test]
async fn self_reinvite_signs_out_and_clears_cookie() {
    let front = Front::new();
    let a = user(1);
    let mut b = signed_in_as(&front, &a, true, 0).await;
    let _other = signed_in_as(&front, &user(2), true, 0).await;
    let old = cookie_of(&b);
    let (status, v, headers) = act(&front, &mut b, REINVITE, json!({"user_id": a})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let cleared = headers["set-cookie"].to_str().unwrap();
    assert!(
        cleared.starts_with("__Host-nbm-s-shop=;") && cleared.contains("Max-Age=0"),
        "{cleared}"
    );
    assert_eq!(v["next"], "/r/shop/sign-in");
    assert!(v["url"].as_str().unwrap().contains("#nbmiv_"));
    assert!(!b.jar.contains_key("__Host-nbm-s-shop"));
    // Even replaying the old cookie, the session is over.
    b.set_cookie("__Host-nbm-s-shop", &old);
    let (status, _, headers) = b.get("/r/shop/admin").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(headers["location"]
        .to_str()
        .unwrap()
        .contains("/r/shop/sign-in"));
}

#[tokio::test]
async fn noop_actions_write_nothing() {
    let front = Front::new();
    let a = user(1);
    let mut b = signed_in_as(&front, &a, true, 0).await;
    let (d, m) = (user(2), user(3));
    seed(&front, &d, "Dee", false, 1);
    seed(&front, &m, "Moe", false, 1);
    front.sql(&format!(
        "UPDATE users SET state = 'disabled' WHERE user_id = '{d}'"
    ));
    let cases = [
        (STATE, json!({"user_id": d, "state": "disabled"}), d),
        (STATE, json!({"user_id": m, "state": "active"}), m),
        (ADMIN, json!({"user_id": a, "realm_admin": true}), a),
        (ADMIN, json!({"user_id": m, "realm_admin": false}), m),
        (ROLES, json!({"user_id": m, "roles": []}), m),
        (EVERYWHERE, json!({"user_id": m}), m),
    ];
    for (path, body, who) in cases {
        let (status, v, _) = act(&front, &mut b, path, body.clone()).await;
        assert_eq!(
            (status, v),
            (StatusCode::OK, member_page(&who)),
            "{path} {body}"
        );
    }
    assert_eq!(written(&front), (0, 0));
}

/// Asserts the reply ended the actor's own session: the cookie is cleared, `next` is
/// sign-in, and the old cookie no longer opens a page that needs a session.
async fn signed_out(
    b: &mut crate::ceremony::harness::Browser,
    old: &str,
    v: &Value,
    headers: &axum::http::HeaderMap,
) {
    let cleared = headers["set-cookie"].to_str().unwrap();
    assert!(
        cleared.starts_with("__Host-nbm-s-shop=;") && cleared.contains("Max-Age=0"),
        "{cleared}"
    );
    assert_eq!(v["next"], "/r/shop/sign-in");
    b.set_cookie("__Host-nbm-s-shop", old);
    let (status, _, _) = b.get("/r/shop/account").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn self_disable_and_sign_out_everywhere_clear_cookie() {
    let front = Front::new();
    let a = user(1);
    let _other = signed_in_as(&front, &user(2), true, 0).await;
    let mut b = signed_in_as(&front, &a, true, 0).await;
    let old = cookie_of(&b);
    let (status, v, headers) = act(&front, &mut b, EVERYWHERE, json!({"user_id": a})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    signed_out(&mut b, &old, &v, &headers).await;

    // A third admin disables themself.
    let c = user(3);
    let mut b = signed_in_as(&front, &c, true, 0).await;
    let old = cookie_of(&b);
    let body = json!({"user_id": c, "state": "disabled"});
    let (status, v, headers) = act(&front, &mut b, STATE, body).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    signed_out(&mut b, &old, &v, &headers).await;
    assert_eq!(state_of(&front, &c), "disabled 1");
}

#[tokio::test]
async fn self_revoke_admin_goes_to_account() {
    let front = Front::new();
    let a = user(1);
    let _other = signed_in_as(&front, &user(2), true, 0).await;
    let mut b = signed_in_as(&front, &a, true, 0).await;
    let body = json!({"user_id": a, "realm_admin": false});
    let (status, v, headers) = act(&front, &mut b, ADMIN, body).await;
    assert_eq!(
        (status, v),
        (StatusCode::OK, json!({"next": "/r/shop/account"}))
    );
    assert!(headers.get("set-cookie").is_none());
    assert_eq!(state_of(&front, &a), "active 0");
    assert_eq!(names(&outbox_events(&front)), ["realm_admin.revoked"]);
}

/// A no-op that still ends holdings: disabling a disabled member who still holds something
/// ends it, stages nothing (the member's earlier `user.disabled` stands for it), and audits
/// `user.holdings_ended` as the socket's sweep.
#[tokio::test]
async fn disable_of_disabled_member_ends_leftover_holdings() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let (u, v) = (user(2), user(3));
    holder(&front, &u, &v);
    front.sql(&format!(
        "UPDATE users SET state = 'disabled' WHERE user_id = '{u}'"
    ));
    let body = json!({"user_id": u, "state": "disabled"});
    let (status, got, _) = act(&front, &mut b, STATE, body).await;
    assert_eq!((status, got), (StatusCode::OK, member_page(&u)));
    assert!(outbox_events(&front).is_empty());
    assert_eq!(written(&front).1, 1);
    assert_eq!(
        last_audit(&front),
        (
            "user.holdings_ended".to_owned(),
            json!({"sessions_ended": 2, "families_revoked": 2, "invites_voided": 1})
        )
    );
    holdings_gone(&front, &u);
    bystander_untouched(&front, &v);
}

/// Two pending admin-page invites made by `by` (one granting realm admin) and one made by
/// someone else; returns the ids of `by`'s.
fn minted_by(front: &Front, by: &Ulid) -> [&'static str; 2] {
    let ids = [
        "inv_01jf0000000000000000000a01",
        "inv_01jf0000000000000000000a02",
    ];
    front.sql(&format!(
        "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, created_by, created_at, \
         expires_at) VALUES ('{}', randomblob(32), '[]', 1, 'admin_page:{by}', 1, 99999999999), \
         ('{}', randomblob(32), '[]', 0, 'admin_page:{by}', 1, 99999999999), \
         ('inv_01jf0000000000000000000a03', randomblob(32), '[]', 1, 'admin', 1, 99999999999);",
        ids[0], ids[1]
    ));
    ids
}

fn live_invites(front: &Front) -> String {
    front.sql_text(
        "SELECT group_concat(invite_id) FROM (SELECT invite_id FROM invites \
         WHERE voided_at IS NULL AND consumed_at IS NULL ORDER BY invite_id)",
    )
}

/// The invites a realm admin minted from the admin page stop working when they are
/// disabled or lose the realm-admin flag. A disable's one `user.disabled` stands for them;
/// losing the flag stages one `invite.voided` each.
#[tokio::test]
async fn invites_minted_by_an_admin_end_with_their_removal() {
    for (path, body, staged) in [
        (STATE, json!({"state": "disabled"}), false),
        (ADMIN, json!({"realm_admin": false}), true),
    ] {
        let front = Front::new();
        let mut b = signed_in_as(&front, &user(1), true, 0).await;
        let other = user(2);
        seed(&front, &other, "Oz", true, 1);
        let ids = minted_by(&front, &other);
        let mut body = body;
        body["user_id"] = json!(other);
        let (status, v, _) = act(&front, &mut b, path, body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {v}");
        assert_eq!(
            live_invites(&front),
            "inv_01jf0000000000000000000a03",
            "{path}"
        );
        let events = outbox_events(&front);
        let voided: Vec<&Value> = events
            .iter()
            .filter(|e| e["event"] == "invite.voided")
            .map(|e| &e["subject"]["invite_id"])
            .collect();
        let want: Vec<&str> = if staged { ids.to_vec() } else { Vec::new() };
        assert_eq!(voided, want, "{path}");
    }
}

/// Losing the realm-admin flag voids only the invites still pending: one that has already
/// expired can't be used, so it is neither voided nor staged.
#[tokio::test]
async fn revoking_the_flag_leaves_expired_invites_alone() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let other = user(2);
    seed(&front, &other, "Oz", true, 1);
    let ids = minted_by(&front, &other);
    front.sql(&format!(
        "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, created_by, created_at, \
         expires_at) VALUES ('inv_01jf0000000000000000000a04', randomblob(32), '[]', 0, \
         'admin_page:{other}', 1, 2);"
    ));
    let body = json!({"user_id": other, "realm_admin": false});
    let (status, v, _) = act(&front, &mut b, ADMIN, body).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let events = outbox_events(&front);
    let voided: Vec<&Value> = events
        .iter()
        .filter(|e| e["event"] == "invite.voided")
        .map(|e| &e["subject"]["invite_id"])
        .collect();
    assert_eq!(voided, ids.to_vec());
    assert_eq!(
        front.query_i64(
            "SELECT count(*) FROM invites WHERE invite_id = 'inv_01jf0000000000000000000a04' \
             AND voided_at IS NULL"
        ),
        1
    );
}

/// While the journal is held, a page reinvite that removes no passkey stages nothing: its
/// line would remove nothing on replay. One that removes passkeys still stages its line.
#[tokio::test]
async fn held_page_reinvite_that_removes_no_passkey_stages_nothing() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let (u, v) = (user(2), user(3));
    holder(&front, &u, &v);
    let low = nbm_store::witness::witness_space_low_path(&front.env.paths.witness_dir());
    std::fs::write(low, b"").unwrap();
    let (status, body, _) = act(&front, &mut b, REINVITE, json!({"user_id": u})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(names(&outbox_events(&front)), ["user.reinvited"]);
    front.sql("DELETE FROM journal_outbox");
    let (status, body, _) = act(&front, &mut b, REINVITE, json!({"user_id": u})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(outbox_events(&front).is_empty());
    let (event, details) = last_audit(&front);
    assert_eq!(event, "user.reinvited");
    assert_eq!(details["passkeys_removed"], 0);
}
