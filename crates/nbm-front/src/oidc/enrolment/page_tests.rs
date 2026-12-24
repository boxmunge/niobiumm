//! The `enrolment` authorize parameter, the enrolment page and cancel (contract §4.3).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::harness::{
    attr, authorize, clears_authz, edit, enrolling, enrolment, enrolment_with, live, new_token,
    page, query, redirect, start, value, with_roles, AUTHZ, CB, PAGE, REFUSED,
};
use crate::ceremony::harness::{signed_in_as, Front};
use axum::http::{HeaderMap, StatusCode};
use nbm_store::enrolments::{self, Outcome};
use nbm_testkit::snapshot::StoreSnapshot;
use nbm_types::{Clock, Ulid};
use serde_json::json;

const OTHER_CB: &str = "https://blog.example.com/cb";

/// The `Location` of a refusal with `state` removed, for byte comparison.
fn without_state(h: &HeaderMap, state: &str) -> String {
    let loc = h["location"].to_str().unwrap();
    let cut = loc.replace(&format!("&state={state}"), "");
    assert_ne!(cut, loc, "the refusal carries state: {loc}");
    cut
}

fn assert_refused(status: StatusCode, h: &HeaderMap, cb: &str, state: &str) {
    assert_eq!(status, StatusCode::FOUND, "{h:?}");
    let pairs = redirect(h, cb);
    assert_eq!(value(&pairs, "error"), Some("access_denied"));
    assert_eq!(value(&pairs, "error_description"), Some(REFUSED));
    assert_eq!(value(&pairs, "state"), Some(state));
    assert_eq!(
        value(&pairs, "iss"),
        Some("https://auth.example.com/r/shop")
    );
    assert!(h.get("set-cookie").is_none(), "nothing is sealed");
}

#[tokio::test]
async fn enrolment_bound_to_creating_client() {
    let front = Front::new();
    with_roles(&front);
    let (a, _) = enrolling(&front, "shop", CB, &["member"]);
    let (b_id, _) = enrolling(&front, "blog", OTHER_CB, &["member"]);
    let mut b = front.browser();
    // Client A's enrolment in B's authorize: refused to B's own redirect URI.
    let (a_token, a_id) = enrolment(&front, a, &["member"], None).await;
    let (s, h) = authorize(&mut b, &b_id, OTHER_CB, &a_token, "s1").await;
    assert_refused(s, &h, OTHER_CB, "s1");
    let reference = without_state(&h, "s1");
    assert!(live(&front, &a_id), "a refusal never consumes");

    let now = front.clock.now();
    let unknown = new_token();
    let expired = new_token();
    enrolment_with(&front, b_id, &expired, &["member"], None, now - 1).await;
    let (consumed, consumed_id) = enrolment(&front, b_id, &["member"], None).await;
    let user = Ulid::from_bytes([3; 16]);
    front
        .realm()
        .await
        .store
        .write(move |tx| enrolments::consume(tx, &consumed_id, &user, Outcome::New, now))
        .await
        .unwrap()
        .unwrap();
    let (voided, voided_id) = enrolment(&front, b_id, &["member"], None).await;
    front.sql(&format!(
        "UPDATE invites SET voided_at = {now} WHERE invite_id = '{voided_id}'"
    ));
    let malformed = "nbmen_short".to_owned();
    for (n, token) in [unknown, expired, consumed, voided, malformed]
        .iter()
        .enumerate()
    {
        let state = format!("s{}", n + 2);
        let (s, h) = authorize(&mut b, &b_id, OTHER_CB, token, &state).await;
        assert_refused(s, &h, OTHER_CB, &state);
        assert_eq!(without_state(&h, &state), reference, "case {n}");
    }
    // A client that no longer has `enrolment` makes its own live enrolment fail the same way.
    let (kept, _) = enrolment(&front, b_id, &["member"], None).await;
    edit(&front, |cfg| {
        let c = cfg.clients.iter_mut().find(|c| c.client_id == b_id);
        c.unwrap().enrolment = None;
    });
    let (s, h) = authorize(&mut b, &b_id, OTHER_CB, &kept, "s9").await;
    assert_refused(s, &h, OTHER_CB, "s9");
    assert_eq!(without_state(&h, "s9"), reference);
    // The right client is sent to the enrolment page, never to sign-in.
    let (s, h) = authorize(&mut b, &a, CB, &a_token, "ok").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h["location"], PAGE);
}

#[tokio::test]
async fn enrolment_cancel_redirects_access_denied_with_state() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, id) = enrolment(&front, client, &["member"], Some("Dee")).await;
    // R33: the authorize that presents a live enrolment token rewrites only that row's
    // token hash; the page and cancel write nothing.
    let before = StoreSnapshot::take(&front.store_path());
    let mut b = front.browser();
    let (s, _) = authorize(&mut b, &client, CB, &token, "s").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let after_authorize = StoreSnapshot::take(&front.store_path());
    before.assert_unchanged_except(&after_authorize, &["invites"]);
    assert_eq!(front.query_i64("SELECT count(*) FROM invites"), 1);
    let html = page(&mut b).await;
    assert!(html.contains("data-mode=\"enrolment\""), "{html}");
    assert!(
        html.contains("value=\"Dee\""),
        "the name hint pre-fills: {html}"
    );
    assert!(html.contains("Cancel and go back to shop"), "{html}");
    assert!(
        html.contains("<form method=\"post\" action=\"/r/shop/enrolment/cancel\">"),
        "{html}"
    );
    let txn = attr(&html, "data-txn");
    // A cancel from another site, by `GET`, or naming another transaction changes nothing.
    let (s, _, _) = b.get("/r/shop/enrolment/cancel").await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    let mut elsewhere = b.fork().without_origin();
    let (s, _, _) = elsewhere
        .post_form("/r/shop/enrolment/cancel", &format!("txn={txn}"))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = b.post_form("/r/shop/enrolment/cancel", "txn=other").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(b.jar.contains_key(AUTHZ));
    let (s, _, h) = b
        .post_form("/r/shop/enrolment/cancel", &format!("txn={txn}"))
        .await;
    assert_eq!(s, StatusCode::FOUND);
    assert_eq!(
        h["location"],
        format!(
            "{CB}?error=access_denied&error_description=The+user+cancelled+the+sign-up.\
             &state=s&iss=https%3A%2F%2Fauth.example.com%2Fr%2Fshop"
        )
    );
    assert!(clears_authz(&h));
    assert!(!b.jar.contains_key(AUTHZ));
    assert!(live(&front, &id), "cancel leaves the enrolment live");
    // Cancel again without a transaction: the expired notice, no redirect.
    let (s, html, _) = b
        .post_form("/r/shop/enrolment/cancel", &format!("txn={txn}"))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(html.contains("data-page=\"authorize-expired\""), "{html}");
    after_authorize.assert_unchanged_except(&StoreSnapshot::take(&front.store_path()), &[]);
    // The app sends the user back with a new enrolment: the page shows again.
    let (token, _) = enrolment(&front, client, &["member"], None).await;
    let (s, h) = authorize(&mut b, &client, CB, &token, "s2").await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &PAGE.parse().unwrap())
    );
    page(&mut b).await;
}

#[tokio::test]
async fn enrolment_prompt_none_invalid_request() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    let q = query(
        &client,
        CB,
        "s",
        &[("prompt", "none"), ("enrolment", &token)],
    );
    let (s, _, h) = b.get(&format!("/r/shop/authorize?{q}")).await;
    assert_eq!(s, StatusCode::FOUND);
    let pairs = redirect(&h, CB);
    assert_eq!(value(&pairs, "error"), Some("invalid_request"));
    assert_eq!(value(&pairs, "state"), Some("s"));
    assert!(live(&front, &id));
}

#[tokio::test]
async fn enrolment_not_consumed_by_authorize_or_page_reload() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    let (s, h) = authorize(&mut b, &client, CB, &token, "a").await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &PAGE.parse().unwrap())
    );
    page(&mut b).await;
    page(&mut b).await;
    // Starting a ceremony does not consume it either.
    start(&mut b).await;
    assert!(live(&front, &id));
    assert_eq!(front.query_i64("SELECT count(*) FROM users"), 0);
}

/// The token in the authorize URL is accepted once: the enrolment then continues only
/// through the transaction of the browser that presented it, and the same URL opened again
/// (another browser, or a later visit) is refused like a used link.
#[tokio::test]
async fn enrolment_token_is_accepted_by_one_authorize_request_only() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    let (s, _) = authorize(&mut b, &client, CB, &token, "a").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let mut other = front.browser();
    let (s, h) = authorize(&mut other, &client, CB, &token, "b").await;
    assert_eq!(s, StatusCode::FOUND);
    let pairs = redirect(&h, CB);
    assert_eq!(value(&pairs, "error"), Some("access_denied"));
    assert_eq!(value(&pairs, "error_description"), Some(REFUSED));
    assert!(live(&front, &id));
    page(&mut b).await;
    start(&mut b).await;
}

/// A request that fails before its transaction is sealed leaves the token usable.
#[tokio::test]
async fn enrolment_token_survives_an_authorize_request_that_fails() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, _) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    // A session cookie sends the request to the store, which cannot read sessions now.
    b.set_cookie("__Host-nbm-s-shop", &"A".repeat(43));
    front.sql("ALTER TABLE sessions RENAME TO sessions_away");
    let (s, _) = authorize(&mut b, &client, CB, &token, "a").await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    front.sql("ALTER TABLE sessions_away RENAME TO sessions");
    let (s, _) = authorize(&mut b, &client, CB, &token, "a").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn enrolment_token_survives_a_request_too_large_to_seal() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, _) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    // Within the parameter limit, but too large once sealed into the cookie.
    let huge = "\u{1}".repeat(1000);
    let (s, h) = authorize(&mut b, &client, CB, &token, &huge).await;
    assert_eq!(s, StatusCode::FOUND);
    let pairs = redirect(&h, CB);
    assert_eq!(value(&pairs, "error"), Some("invalid_request"));
    assert!(!b.jar.contains_key(AUTHZ));
    let (s, h) = authorize(&mut b, &client, CB, &token, "a").await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &PAGE.parse().unwrap())
    );
}

#[tokio::test]
async fn sign_in_elsewhere_never_replaces_a_sign_up_under_way() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, _) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    start(&mut b).await;
    let sealed = b.jar[AUTHZ].clone();
    // A plain authorize for any client sends the browser back to its sign-up instead.
    let q = query(&client, CB, "other", &[("prompt", "login")]);
    let (s, _, h) = b.get(&format!("/r/shop/authorize?{q}")).await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &PAGE.parse().unwrap())
    );
    assert!(h.get("set-cookie").is_none());
    assert_eq!(b.jar[AUTHZ], sealed);
    page(&mut b).await;
}

/// A sign-up transaction set by a navigation alone, which the browser never acted on, is
/// replaced by the next authorize like any other transaction.
#[tokio::test]
async fn a_sign_up_the_browser_never_acted_on_is_replaced_by_the_next_authorize() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, _) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    let first = b.jar[AUTHZ].clone();
    let q = query(&client, CB, "other", &[("prompt", "login")]);
    let (s, _, h) = b.get(&format!("/r/shop/authorize?{q}")).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_ne!(h["location"], PAGE);
    assert!(h.get("set-cookie").is_some());
    assert_ne!(b.jar[AUTHZ], first);
}

/// Only a ceremony for the transaction's own enrolment holds it: one the browser started for
/// another sign-up does not make a sign-up a later navigation set count as acted on.
#[tokio::test]
async fn a_ceremony_for_another_sign_up_does_not_hold_a_new_one() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (first, _) = enrolment(&front, client, &["member"], None).await;
    let (second, _) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &first, "s").await;
    start(&mut b).await;
    authorize(&mut b, &client, CB, &second, "t").await;
    let planted = b.jar[AUTHZ].clone();
    let q = query(&client, CB, "other", &[("prompt", "login")]);
    let (s, _, h) = b.get(&format!("/r/shop/authorize?{q}")).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_ne!(h["location"], PAGE);
    assert_ne!(b.jar[AUTHZ], planted);
}

/// The sign-in that claims the enrolment, started from the page, holds it too.
#[tokio::test]
async fn a_claim_started_on_the_page_holds_the_sign_up() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, _) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    let html = page(&mut b).await;
    let (status, v, _) = b
        .post_json(
            &attr(&html, "data-claim-start"),
            json!({"form_token": attr(&html, "data-start-token"), "txn": attr(&html, "data-txn")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let sealed = b.jar[AUTHZ].clone();
    let q = query(&client, CB, "other", &[("prompt", "login")]);
    let (s, _, h) = b.get(&format!("/r/shop/authorize?{q}")).await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &PAGE.parse().unwrap())
    );
    assert_eq!(b.jar[AUTHZ], sealed);
}

#[tokio::test]
async fn enrolment_page_without_transaction_is_expired() {
    let front = Front::new();
    let mut b = front.browser();
    let (s, html, _) = b.get(PAGE).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(html.contains("data-page=\"authorize-expired\""), "{html}");
}

#[tokio::test]
async fn enrolment_page_redirects_when_it_is_gone() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    let mut b = front.browser();
    authorize(&mut b, &client, CB, &token, "s").await;
    front.sql(&format!(
        "UPDATE invites SET voided_at = 1 WHERE invite_id = '{id}'"
    ));
    let (s, _, h) = b.get(PAGE).await;
    assert_eq!(s, StatusCode::FOUND);
    let pairs = redirect(&h, CB);
    assert_eq!(value(&pairs, "error_description"), Some(REFUSED));
    assert_eq!(value(&pairs, "state"), Some("s"));
    assert!(clears_authz(&h));
}

#[tokio::test]
async fn continue_without_consumption_returns_to_enrolment_page() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, id) = enrolment(&front, client, &["member"], None).await;
    // A live session does not skip the enrolment page, and continue without a consumed
    // enrolment goes back to it, issuing nothing.
    let mut b = signed_in_as(&front, &Ulid::from_bytes([4; 16]), false, 10).await;
    let (s, h) = authorize(&mut b, &client, CB, &token, "s").await;
    assert_eq!(
        (s, &h["location"]),
        (StatusCode::SEE_OTHER, &PAGE.parse().unwrap())
    );
    let (s, _, h) = b.get("/r/shop/authorize/continue").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h["location"], PAGE);
    assert!(!clears_authz(&h), "the transaction is kept");
    assert_eq!(front.query_i64("SELECT count(*) FROM codes"), 0);
    assert!(live(&front, &id));
}

#[tokio::test]
async fn nbmen_token_refused_on_invite_page() {
    let front = Front::new();
    with_roles(&front);
    let (client, _) = enrolling(&front, "shop", CB, &["member"]);
    let (token, _) = enrolment(&front, client, &["member"], None).await;
    // An enrolment row whose hash is that of an invite-shaped token.
    let invite_shaped = format!("nbmiv_{}", "e".repeat(43));
    let at = front.clock.now() + 900;
    enrolment_with(&front, client, &invite_shaped, &["member"], None, at).await;
    let mut b = front.browser();
    let (_, html, _) = b.get("/r/shop/invite").await;
    for t in [token.as_str(), invite_shaped.as_str()] {
        let (s, v, _) = b
            .post_json(
                "/r/shop/invite/start",
                json!({"form_token": attr(&html, "data-start-token"), "token": t}),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["code"], "invite_invalid");
    }
}
