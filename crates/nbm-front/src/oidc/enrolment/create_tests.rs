//! The new-member path: the enrolment page's ceremony, what it grants, what it stages and
//! audits, and the code it leads to.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::harness::{
    attr, authorize, create, edit, enrolling, enrolment, exchange, finish_body, live, redirect,
    role, staged, start, value, with_roles, AUTHZ, CB,
};
use crate::ceremony::harness::Front;
use crate::http::router;
use crate::http::test_env::{proxied, AUTH};
use crate::oidc::harness::verify_jws;
use axum::body::Body;
use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use nbm_testkit::passkey::TestAuthenticator;
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn enrolment_cannot_grant_outside_enrolment_roles_or_admin() {
    let front = Front::new();
    with_roles(&front);
    let (client, secret) = enrolling(&front, "shop", CB, &["member"]);
    // Asking `/enrol` for admin was already refused.
    let app = router::build(front.state.clone());
    let req = proxied("POST", "/r/shop/enrol", AUTH)
        .header("content-type", "application/json")
        .header(
            "authorization",
            format!("Basic {}", STANDARD.encode(format!("{client}:{secret}"))),
        )
        .body(Body::from(json!({"roles": ["admin"]}).to_string()))
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    // The configuration narrows the client's enrolment roles and widens its allowed roles.
    edit(&front, |cfg| {
        let c = cfg
            .clients
            .iter_mut()
            .find(|c| c.client_id == client)
            .unwrap();
        c.enrolment.as_mut().unwrap().roles = vec![];
        c.allowed_roles.push(role("admin"));
    });
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    let (s, v) = create(&mut b, &mut TestAuthenticator::new()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(front.query_i64("SELECT count(*) FROM users"), 1);
    assert_eq!(front.query_i64("SELECT count(*) FROM user_roles"), 0);
    assert_eq!(front.query_i64("SELECT realm_admin FROM users"), 0);
    assert!(!live(&front, &id));
    assert!(!staged(&front).iter().any(|e| e == "role.assigned"));
}

#[tokio::test]
async fn enrolment_new_member_code_reports_new() {
    let front = Front::with_signer();
    with_roles(&front);
    let (client, secret) = enrolling(&front, "shop", CB, &["member", "staff"]);
    let (token, id) = enrolment(&front, client, &["member"], Some("Dee")).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "st").await;
    let (s, v) = create(&mut b, &mut TestAuthenticator::new()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let next = v["next"].as_str().unwrap().to_owned();
    assert!(
        next.starts_with("/r/shop/authorize/continue?txn=") && next.len() > 31,
        "{next}"
    );
    let user = front.sql_text("SELECT user_id FROM users");
    assert_eq!(front.sql_text("SELECT display_name FROM users"), "Dee");
    assert_eq!(front.sql_text("SELECT role FROM user_roles"), "member");
    assert_eq!(
        staged(&front),
        ["user.created", "credential.added", "role.assigned"]
    );
    let audit = front.sql_text(
        "SELECT actor_kind || ' ' || actor_id || ' ' || target || ' ' || details FROM audit \
         WHERE event = 'enrolment.consumed'",
    );
    assert_eq!(
        audit,
        format!("user {user} {id} {{\"client_id\":\"{client}\",\"outcome\":\"new\"}}")
    );
    assert_eq!(
        front.query_i64("SELECT count(*) FROM audit WHERE event = 'invite.redeemed'"),
        1
    );
    // Continue issues the code; the exchange reports the outcome outside the ID token.
    let (s, _, h) = b.get(&next).await;
    assert_eq!(s, StatusCode::FOUND);
    let pairs = redirect(&h, CB);
    assert_eq!(value(&pairs, "state"), Some("st"));
    let code = value(&pairs, "code").unwrap().to_owned();
    let v = exchange(&front, &client, &secret, &code).await;
    assert_eq!(v["enrolment"], json!({"outcome": "new"}));
    let id_token = verify_jws(&front, v["id_token"].as_str().unwrap(), "JWT");
    assert_eq!(id_token["sub"], user.as_str());
    assert_eq!(id_token["roles"], json!(["member"]));
    assert!(id_token.get("enrolment").is_none());
    let at = verify_jws(&front, v["access_token"].as_str().unwrap(), "at+jwt");
    assert_eq!(at["roles"], json!(["member"]));
}

#[tokio::test]
async fn enrolment_concurrent_finishes_one_member() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, _) = enrolment(&front, client, &["member"], None).await;
    let (mut one, mut two) = (front.browser(), front.browser().on_ip(20));
    // The token is accepted once, so both browsers carry the one transaction it opened.
    authorize(&mut one, &client, CB, &token, "a").await;
    two.jar.insert(AUTHZ.into(), one.jar[AUTHZ].clone());
    let (html1, s1) = start(&mut one).await;
    let (html2, s2) = start(&mut two).await;
    let body1 = finish_body(&html1, &s1, &mut TestAuthenticator::new());
    let body2 = finish_body(&html2, &s2, &mut TestAuthenticator::new());
    let (url1, url2) = (
        attr(&html1, "data-finish-url"),
        attr(&html2, "data-finish-url"),
    );
    let ((st1, v1, _), (st2, v2, _)) =
        tokio::join!(one.post_json(&url1, body1), two.post_json(&url2, body2));
    let mut answers = [(st1, v1), (st2, v2)];
    answers.sort_by_key(|(s, _)| s.as_u16());
    assert_eq!(answers[0].0, StatusCode::OK, "{answers:?}");
    assert!(answers[0].1["next"]
        .as_str()
        .unwrap()
        .starts_with("/r/shop/authorize/continue?txn="));
    assert_eq!(answers[1].0, StatusCode::BAD_REQUEST, "{answers:?}");
    assert_eq!(answers[1].1["error"]["code"], "enrolment_invalid");
    assert_eq!(front.query_i64("SELECT count(*) FROM users"), 1);
    assert_eq!(front.query_i64("SELECT count(*) FROM credentials"), 1);
    assert_eq!(front.query_i64("SELECT count(*) FROM sessions"), 1);
}

#[tokio::test]
async fn enrolment_finish_needs_the_pages_transaction() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    let (html, started) = start(&mut b).await;
    let mut body = finish_body(&html, &started, &mut TestAuthenticator::new());
    body["txn"] = json!("not-the-transaction");
    let (s, v, _) = b.post_json(&attr(&html, "data-finish-url"), body).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["code"], "enrolment_invalid");
    assert!(live(&front, &id));
    assert_eq!(front.query_i64("SELECT count(*) FROM users"), 0);
}

/// The client's roles are checked again at consumption: a client that lost `enrolment` between the page and the finish makes
/// the finish fail uniformly, creating no one and leaving the enrolment live.
#[tokio::test]
async fn enrolment_config_removed_before_finish_refused() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    let (html, started) = start(&mut b).await;
    edit(&front, |cfg| {
        let c = cfg.clients.iter_mut().find(|c| c.client_id == client);
        c.unwrap().enrolment = None;
    });
    let body = finish_body(&html, &started, &mut TestAuthenticator::new());
    let (s, v, _) = b.post_json(&attr(&html, "data-finish-url"), body).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["code"], "enrolment_invalid");
    assert_eq!(front.query_i64("SELECT count(*) FROM users"), 0);
    assert!(live(&front, &id));
}

/// Fails 300 invite starts behind the test address, over 30 browsers: the address's
/// `failures_per_ip_per_10min` is used up.
async fn use_up_the_address(front: &Front) {
    use crate::ceremony::invite::tests::{load, start as invite_start, token};
    for _ in 0..30 {
        let mut c = front.browser();
        let p = load(&mut c).await;
        for _ in 0..10 {
            let (status, _, _) = invite_start(&mut c, &p, &token('z')).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
    }
}

/// Failures others caused behind the same address never refuse a start on the page of a
/// live enrolment: neither the new-member start nor the existing-member sign-in.
#[tokio::test]
async fn enrolment_starts_go_through_an_address_others_used_up() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, _) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    use_up_the_address(&front).await;
    let (html, _) = start(&mut b).await;
    let (status, v, _) = b
        .post_json(
            &attr(&html, "data-claim-start"),
            json!({"form_token": attr(&html, "data-start-token"), "txn": attr(&html, "data-txn")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // A start naming no live enrolment is refused by the address.
    let (status, v, _) = b
        .post_json(
            &attr(&html, "data-start-url"),
            json!({"form_token": attr(&html, "data-start-token"), "txn": "not-the-transaction"}),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{v}");
}

/// A finish naming no live enrolment is counted as a failure only while the browser is under
/// its limit; past it the finish is refused without writing.
#[tokio::test]
async fn enrolment_finishes_without_a_transaction_stop_at_the_limit() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, _) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    let (html, started) = start(&mut b).await;
    let mut body = finish_body(&html, &started, &mut TestAuthenticator::new());
    body["txn"] = json!("not-the-transaction");
    let url = attr(&html, "data-finish-url");
    let limit = crate::rate_browser::BROWSER_LIMIT;
    for n in 0..limit + 5 {
        let (s, v, _) = b.post_json(&url, body.clone()).await;
        let want = if n < limit {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        assert_eq!(s, want, "finish {n}: {v}");
    }
    assert_eq!(
        front.query_i64("SELECT COALESCE(SUM(count), 0) FROM rate_buckets"),
        i64::from(limit)
    );
}
