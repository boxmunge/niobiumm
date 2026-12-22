//! The existing-member path: signing in on the enrolment page, or continuing as the signed-in
//! member, links the enrolment to that member (contract §4.3 option 2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::harness::{
    attr, authorize, claim, create, edit, enrolling, enrolment, exchange, live, page, query,
    redirect, role, staged, value, with_roles, CB, ORIGIN, PAGE,
};
use crate::ceremony::harness::{enrol_member, signed_in, signed_in_as, Browser, Front};
use crate::oidc::harness::verify_jws;
use axum::http::{HeaderMap, StatusCode};
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_types::Ulid;
use serde_json::{json, Value};

/// A member with a real passkey `auth` holds, and the role `staff`; returns their user id.
async fn member(front: &Front, auth: &mut TestAuthenticator) -> String {
    enrol_member(front, auth, 1, &Knobs::default()).await;
    let user = front.sql_text("SELECT user_id FROM users");
    front.sql(&format!(
        "INSERT INTO user_roles (user_id, role) VALUES ('{user}', 'staff')"
    ));
    user
}

/// The member's roles, sorted.
fn roles(front: &Front, user: &str) -> String {
    front.sql_text(&format!(
        "SELECT group_concat(role, ',') FROM (SELECT role FROM user_roles \
         WHERE user_id = '{user}' ORDER BY role)"
    ))
}

/// Follows `next` to the app; returns the redirect's headers.
async fn onward(b: &mut Browser, next: &Value) -> HeaderMap {
    let (s, _, h) = b.get(next.as_str().unwrap()).await;
    assert_eq!(s, StatusCode::FOUND, "{h:?}");
    h
}

/// `POST /enrolment/continue` with the page's own token and transaction.
async fn continue_as(b: &mut Browser, html: &str) -> (StatusCode, Value) {
    let body = json!({"form_token": attr(html, "data-token"), "txn": attr(html, "data-txn")});
    let (s, v, _) = b.post_json(&attr(html, "data-continue-url"), body).await;
    (s, v)
}

#[tokio::test]
async fn enrolment_existing_member_links_and_reports_existing() {
    let front = Front::with_signer();
    with_roles(&front);
    let (client, secret) = enrolling(&front, "shop", CB, &["member", "staff"]);
    let mut auth = TestAuthenticator::new();
    let user = member(&front, &mut auth).await;
    let before = staged(&front);
    let (token, id) = enrolment(&front, client, &["member", "staff"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "st").await;
    let html = page(&mut b).await;
    assert!(
        html.contains("Already have a passkey for Shop? Sign in"),
        "{html}"
    );
    let (s, v) = claim(&mut b, &mut auth).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let txn = attr(&html, "data-txn");
    assert_eq!(
        v,
        json!({"next": format!("/r/shop/authorize/continue?txn={txn}")})
    );
    assert!(!live(&front, &id));
    assert_eq!(front.query_i64("SELECT count(*) FROM users"), 1);
    // Added, none removed: `staff` was held already, so only `member` is new.
    assert_eq!(roles(&front, &user), "member,staff");
    let mut after = before.clone();
    after.push("role.assigned".into());
    assert_eq!(staged(&front), after);
    let audit = front.sql_text(
        "SELECT actor_kind || ' ' || actor_id || ' ' || target || ' ' || details FROM audit \
         WHERE event = 'enrolment.consumed'",
    );
    assert_eq!(
        audit,
        format!("user {user} {id} {{\"client_id\":\"{client}\",\"outcome\":\"existing\"}}")
    );
    let h = onward(&mut b, &v["next"]).await;
    let pairs = redirect(&h, CB);
    assert_eq!(value(&pairs, "state"), Some("st"));
    let v = exchange(&front, &client, &secret, value(&pairs, "code").unwrap()).await;
    assert_eq!(v["enrolment"], json!({"outcome": "existing"}));
    let id_token = verify_jws(&front, v["id_token"].as_str().unwrap(), "JWT");
    assert_eq!(id_token["sub"], user.as_str());
    assert_eq!(id_token["roles"], json!(["member", "staff"]));
}

#[tokio::test]
async fn continue_as_signed_in_member_claims_without_ceremony() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let user = Ulid::from_bytes([4; 16]);
    let mut b = signed_in_as(&front, &user, false, 10).await;
    authorize(&mut b, &client, CB, &token, "s").await;
    let html = page(&mut b).await;
    assert!(html.contains("You&#39;re signed in as Ann"), "{html}");
    assert!(html.contains("Continue as Ann"), "{html}");
    assert!(html.contains("Create a new passkey instead"), "{html}");
    assert!(!html.contains("data-claim-start=\""), "{html}");
    let (s, v) = continue_as(&mut b, &html).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let txn = attr(&html, "data-txn");
    assert_eq!(v["next"], format!("/r/shop/authorize/continue?txn={txn}"));
    assert_eq!(front.query_i64("SELECT count(*) FROM ceremonies"), 0);
    assert!(!live(&front, &id));
    assert_eq!(
        front.sql_text("SELECT enrolment_outcome FROM invites"),
        "existing"
    );
    assert_eq!(roles(&front, &user.to_string()), "member");
    assert_eq!(staged(&front), ["role.assigned"]);
    let h = onward(&mut b, &v["next"]).await;
    assert!(value(&redirect(&h, CB), "code").is_some());
    // The session stands: continuing as the member opened no other.
    assert_eq!(front.query_i64("SELECT count(*) FROM sessions"), 1);
}

#[tokio::test]
async fn continue_as_with_max_age_needs_confirm() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let mut b = signed_in_as(&front, &Ulid::from_bytes([4; 16]), false, 100).await;
    let q = query(
        &client,
        CB,
        "s",
        &[("max_age", "10"), ("enrolment", &token)],
    );
    let (s, _, h) = b.get(&format!("/r/shop/authorize?{q}")).await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &PAGE.parse().unwrap())
    );
    let html = page(&mut b).await;
    let (s, v) = continue_as(&mut b, &html).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"next": "/r/shop/sign-in"}));
    assert!(
        live(&front, &id),
        "nothing is consumed before the confirmation"
    );
    let (_, html, _) = b.get("/r/shop/sign-in").await;
    assert!(html.contains("data-mode=\"confirm\""), "{html}");
}

#[tokio::test]
async fn new_and_existing_redirects_identical_but_code() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let mut auth = TestAuthenticator::new();
    member(&front, &mut auth).await;
    let mut locations = Vec::new();
    for existing in [false, true] {
        let (token, _) = enrolment(&front, client, &["member"], None).await;
        let mut b = front.browser();
        authorize(&mut b, &client, CB, &token, "same").await;
        let (s, v) = if existing {
            claim(&mut b, &mut auth).await
        } else {
            create(&mut b, &mut TestAuthenticator::new()).await
        };
        assert_eq!(s, StatusCode::OK, "{v}");
        let h = onward(&mut b, &v["next"]).await;
        let loc = h["location"].to_str().unwrap().to_owned();
        let code = value(&redirect(&h, CB), "code").unwrap().to_owned();
        locations.push(loc.replace(&code, "CODE"));
    }
    assert_eq!(locations[0], locations[1]);
}

#[tokio::test]
async fn disabled_member_cannot_claim() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let mut auth = TestAuthenticator::new();
    let user = member(&front, &mut auth).await;
    front.sql(&format!(
        "UPDATE users SET state = 'disabled' WHERE user_id = '{user}'"
    ));
    let sessions = front.query_i64("SELECT count(*) FROM sessions");
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    let (s, v) = claim(&mut b, &mut auth).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["code"], "passkey_failed");
    assert!(live(&front, &id));
    assert_eq!(roles(&front, &user), "staff");
    assert_eq!(front.query_i64("SELECT count(*) FROM sessions"), sessions);
}

#[tokio::test]
async fn claim_continue_requires_origin_and_form_token() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let mut b = signed_in_as(&front, &Ulid::from_bytes([4; 16]), false, 10).await;
    authorize(&mut b, &client, CB, &token, "s").await;
    let html = page(&mut b).await;
    let url = attr(&html, "data-continue-url");
    let txn = attr(&html, "data-txn");
    // Another form's token (the page's ceremony start, bound to the pre-session cookie).
    let wrong = json!({"form_token": attr(&html, "data-start-token"), "txn": txn});
    let (s, v, _) = b.post_json(&url, wrong).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let mut cross = b.fork().without_origin();
    let right = json!({"form_token": attr(&html, "data-token"), "txn": txn});
    let (s, v, _) = cross.post_json(&url, right).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(live(&front, &id));
    // The page's own transaction only.
    let other = json!({"form_token": attr(&html, "data-token"), "txn": "another"});
    let (s, v, _) = b.post_json(&url, other).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["code"], "enrolment_invalid");
    assert!(live(&front, &id));
}

/// Runs the confirm page's ceremony (the recent authentication) with `auth`'s passkey.
async fn confirm(b: &mut Browser, auth: &mut TestAuthenticator) {
    let (_, html, _) = b.get("/r/shop/sign-in").await;
    assert!(html.contains("data-mode=\"confirm\""), "{html}");
    let (s, v, _) = b
        .post_json(
            &attr(&html, "data-start-url"),
            json!({"form_token": attr(&html, "data-start-token")}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let body = json!({"form_token": attr(&html, "data-finish-token"),
                      "ceremony": v["ceremony"], "credential": cred});
    let (s, v, _) = b.post_json(&attr(&html, "data-finish-url"), body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Confirm mode's onward link returns to the authorization, which shows the page again.
    let (s, _, h) = b.get(&attr(&html, "data-next-url")).await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &PAGE.parse().unwrap())
    );
}

/// The whole `max_age` leg: "Continue as" sends the member to confirm, the confirmation
/// returns to the page, and "Continue as" then claims with outcome `existing`.
#[tokio::test]
async fn continue_as_after_confirm_claims() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let mut auth = TestAuthenticator::new();
    let user = member(&front, &mut auth).await;
    let mut b = signed_in(&front, &mut auth).await;
    front.clock.advance(120);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let q = query(
        &client,
        CB,
        "s",
        &[("max_age", "10"), ("enrolment", &token)],
    );
    let (s, _, _) = b.get(&format!("/r/shop/authorize?{q}")).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let html = page(&mut b).await;
    let (s, v) = continue_as(&mut b, &html).await;
    assert_eq!(
        (s, &v),
        (StatusCode::OK, &json!({"next": "/r/shop/sign-in"}))
    );
    confirm(&mut b, &mut auth).await;
    assert!(live(&front, &id), "confirming claims nothing");
    let html = page(&mut b).await;
    let (s, v) = continue_as(&mut b, &html).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!live(&front, &id));
    assert_eq!(
        front.sql_text("SELECT enrolment_outcome FROM invites WHERE client_id IS NOT NULL"),
        "existing"
    );
    assert_eq!(roles(&front, &user), "member,staff");
    let h = onward(&mut b, &v["next"]).await;
    assert!(value(&redirect(&h, CB), "code").is_some());
}

/// The enrolment goes between the claim's checks and its transaction (here a trigger takes it
/// as the ceremony row is consumed, as a concurrent finish would): the whole sign-in is undone
/// (no session, no role) and recorded as `enrolment_gone`, never as an invite.
#[tokio::test]
async fn claim_consume_miss_rolls_back() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let mut auth = TestAuthenticator::new();
    let user = member(&front, &mut auth).await;
    let sessions = front.query_i64("SELECT count(*) FROM sessions");
    let before = staged(&front);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    front.sql(&format!(
        "CREATE TRIGGER taken AFTER DELETE ON ceremonies BEGIN \
         UPDATE invites SET consumed_at = 1, consumed_by_user = '{user}', \
         enrolment_outcome = 'existing' WHERE invite_id = '{id}'; END;"
    ));
    let (s, v) = claim(&mut b, &mut auth).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["code"], "enrolment_invalid");
    assert_eq!(front.query_i64("SELECT count(*) FROM sessions"), sessions);
    assert_eq!(roles(&front, &user), "staff");
    assert_eq!(staged(&front), before);
    assert_eq!(
        front.sql_text(
            "SELECT group_concat(event || ' ' || details, '; ') FROM audit \
                        WHERE event IN ('signin.failed', 'signin.succeeded', 'enrolment.consumed')"
        ),
        "signin.failed {\"reason\":\"enrolment_gone\"}"
    );
}

/// The client's enrolment roles narrow after the page loaded: the claim grants only what the
/// client may grant at consumption, here nothing, and still links the member.
#[tokio::test]
async fn claim_grants_only_roles_still_grantable() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member", "staff"]);
    let mut auth = TestAuthenticator::new();
    let user = member(&front, &mut auth).await;
    front.sql(&format!("DELETE FROM user_roles WHERE user_id = '{user}'"));
    let (token, id) = enrolment(&front, client, &["member", "staff"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    page(&mut b).await;
    edit(&front, |cfg| {
        let c = cfg.clients.iter_mut().find(|c| c.client_id == client);
        c.unwrap().enrolment.as_mut().unwrap().roles = vec![role("staff")];
    });
    let (s, v) = claim(&mut b, &mut auth).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!live(&front, &id));
    assert_eq!(roles(&front, &user), "staff");
    let added: Vec<_> = staged(&front)
        .into_iter()
        .filter(|e| e == "role.assigned")
        .collect();
    assert_eq!(added, ["role.assigned"]);
}
