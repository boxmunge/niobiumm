//! A sign-up transaction is carried on by the sign-in page and by `authorize/continue` only
//! once this browser acted on it (`enrolment::stray`); otherwise those pages drop it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::harness::{
    attr, authorize, clears_authz, enrolling, enrolment, start, with_roles, AUTHZ, CB, ORIGIN, PAGE,
};
use crate::ceremony::harness::{enrol_member, Browser, Front};
use axum::http::StatusCode;
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use serde_json::{json, Value};

const SIGN_IN: &str = "/r/shop/sign-in";

/// A realm with a member holding `auth`'s passkey and an app `shop` with a live enrolment, and
/// a signed-out browser that a navigation sent through authorize with that enrolment.
async fn planted() -> (Front, TestAuthenticator, Browser) {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, _) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    let (s, h) = authorize(&mut b, &client, CB, &token, "s").await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &PAGE.parse().unwrap())
    );
    assert!(b.jar.contains_key(AUTHZ));
    (front, auth, b)
}

/// The sign-in page's `data-txn` (empty when it carries none) and whether it dropped the
/// transaction cookie.
async fn sign_in_page(b: &mut Browser) -> (String, String, bool) {
    let (status, html, h) = b.get(SIGN_IN).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    (attr(&html, "data-txn"), html, clears_authz(&h))
}

/// Starts and finishes a sign-in from the page `html` with `auth`, posting `txn`.
async fn sign_in(b: &mut Browser, auth: &mut TestAuthenticator, html: &str, txn: &str) -> Value {
    let form = json!({"form_token": attr(html, "data-start-token")});
    let (s, v, _) = b.post_json("/r/shop/sign-in/start", form).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let txn = Some(txn).filter(|t| !t.is_empty());
    let body = json!({"form_token": attr(html, "data-finish-token"), "ceremony": v["ceremony"],
                      "credential": cred, "txn": txn});
    let (s, v, h) = b.post_json("/r/shop/sign-in/finish", body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    json!({"next": v["next"], "clears": clears_authz(&h)})
}

#[tokio::test]
async fn account_sign_in_drops_a_sign_up_the_browser_never_acted_on() {
    let (_front, mut auth, mut b) = planted().await;
    // The account page sends a signed-out browser to the sign-in page, which drops the sign-up.
    let (s, _, h) = b.get("/r/shop/account").await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &SIGN_IN.parse().unwrap())
    );
    let (txn, html, cleared) = sign_in_page(&mut b).await;
    assert_eq!(txn, "");
    assert!(cleared);
    assert!(!b.jar.contains_key(AUTHZ));
    let v = sign_in(&mut b, &mut auth, &html, &txn).await;
    assert_eq!(v["next"], "/r/shop/account");
}

#[tokio::test]
async fn sign_in_page_carries_a_sign_up_under_way() {
    let (_front, mut auth, mut b) = planted().await;
    let (page, _) = start(&mut b).await;
    let (txn, html, cleared) = sign_in_page(&mut b).await;
    assert_eq!(txn, attr(&page, "data-txn"));
    assert!(!cleared);
    let v = sign_in(&mut b, &mut auth, &html, &txn).await;
    assert_eq!(
        v,
        json!({"next": "/r/shop/authorize/continue", "clears": false})
    );
}

#[tokio::test]
async fn sign_in_finish_drops_a_sign_up_no_longer_under_way() {
    let (front, mut auth, mut b) = planted().await;
    start(&mut b).await;
    let (txn, html, _) = sign_in_page(&mut b).await;
    assert!(!txn.is_empty());
    // The sign-up's ceremony ends (it expired, or was used) before the sign-in finishes.
    front.sql("DELETE FROM ceremonies WHERE invite_id IS NOT NULL");
    let v = sign_in(&mut b, &mut auth, &html, &txn).await;
    assert_eq!(v, json!({"next": "/r/shop/account", "clears": true}));
}

#[tokio::test]
async fn signed_out_continue_drops_a_sign_up_the_browser_never_acted_on() {
    let (_front, _, mut b) = planted().await;
    let (s, _, h) = b.get("/r/shop/authorize/continue").await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &"/r/shop/account".parse().unwrap())
    );
    assert!(clears_authz(&h));
}

#[tokio::test]
async fn signed_out_continue_returns_to_a_sign_up_under_way() {
    let (_front, _, mut b) = planted().await;
    start(&mut b).await;
    let (s, _, h) = b.get("/r/shop/authorize/continue").await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &PAGE.parse().unwrap())
    );
    assert!(!clears_authz(&h));
}
