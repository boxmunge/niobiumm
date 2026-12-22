//! The conformance-suite shims (test-hooks only): PKCE stays required unless a client is named, and the
//! waiver never skips a value that is present; autologin never answers `prompt=none`.
#![cfg(feature = "test-hooks")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use super::conformance::Conformance;
use crate::ceremony::harness::Browser;
use crate::http::router;
use crate::http::state::AppState;
use crate::oidc::harness::app_client;
use crate::oidc::shop::{assert_invalid_grant, shop, Shop, CB, CHALLENGE};
use axum::http::{HeaderMap, StatusCode};
use nbm_types::{ClientId, Clock};
use std::os::unix::fs::MetadataExt;

const SESSION_COOKIE: &str = "__Host-nbm-s-shop";

/// `s` with its router rebuilt under `conf`; the signed-in browser keeps its cookies.
async fn with(mut s: Shop, conf: Conformance) -> Shop {
    let uid = std::fs::metadata(s.front.env.paths.root()).unwrap().uid();
    let mut fc = s.front.env.front_config();
    fc.signer_uid = uid;
    fc.clock = s.front.clock.clone();
    fc.conformance = conf;
    let (log, cap) = crate::log::Logger::capture_with(s.front.clock.clone());
    s.front.state = AppState::new(&fc, log).unwrap();
    s.front.cap = cap;
    s.app = router::build(s.front.state.clone());
    let jar = s.b.jar.clone();
    s.b = s.front.browser_on(s.app.clone());
    s.b.jar = jar;
    s
}

fn waiving(client: ClientId) -> Conformance {
    Conformance {
        pkce_waiver: [client].into(),
        ..Conformance::default()
    }
}

/// `GET /authorize` for `client` as `b`, with the PKCE pair and any `extra` pairs.
async fn authorize(
    b: &mut Browser,
    client: ClientId,
    pkce: bool,
    extra: &[(&str, &str)],
) -> (StatusCode, HeaderMap) {
    let mut pairs = vec![
        ("response_type", "code"),
        ("redirect_uri", CB),
        ("scope", "openid"),
        ("state", "st"),
    ];
    let id = client.to_string();
    pairs.push(("client_id", &id));
    if pkce {
        pairs.push(("code_challenge", CHALLENGE));
        pairs.push(("code_challenge_method", "S256"));
    }
    pairs.extend_from_slice(extra);
    let q = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let (status, _, h) = b.get(&format!("/r/shop/authorize?{q}")).await;
    (status, h)
}

fn param(h: &HeaderMap, name: &str) -> Option<String> {
    let loc = h["location"].to_str().unwrap();
    form_urlencoded::parse(loc.split_once('?').unwrap().1.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn pkce_still_required_without_waiver() {
    let mut s = shop().await;
    let (status, h) = authorize(&mut s.b, s.client, false, &[]).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(param(&h, "error").as_deref(), Some("invalid_request"));
    assert_eq!(param(&h, "code"), None);
}

#[tokio::test]
async fn waiver_only_for_named_client() {
    let s = shop().await;
    let (other, _) = app_client(&s.front, "other-app", CB);
    let waived = s.client;
    let mut s = with(s, waiving(waived)).await;
    let wrong = "w".repeat(43);

    // The named client gets a code without a challenge, and redeems it without a verifier.
    let (status, h) = authorize(&mut s.b, waived, false, &[]).await;
    assert_eq!(status, StatusCode::FOUND);
    let code = param(&h, "code").expect("a code");
    let (status, v, _) = s
        .post(s.form(&code, &[("code_verifier", None)]), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");

    // A verifier it does send is still checked in full: there is no challenge to match.
    let (_, h) = authorize(&mut s.b, waived, false, &[]).await;
    let code = param(&h, "code").unwrap();
    let got = s
        .post(s.form(&code, &[("code_verifier", Some(&wrong))]), None)
        .await;
    assert_invalid_grant(&got);

    // So is a challenge it does send: no verifier cannot redeem it, the right one can.
    let (_, h) = authorize(&mut s.b, waived, true, &[]).await;
    let code = param(&h, "code").unwrap();
    let got = s
        .post(s.form(&code, &[("code_verifier", None)]), None)
        .await;
    assert_invalid_grant(&got);
    let (_, h) = authorize(&mut s.b, waived, true, &[]).await;
    let code = param(&h, "code").unwrap();
    let (status, v, _) = s.exchange(&code).await;
    assert_eq!(status, StatusCode::OK, "{v}");

    // Another client still needs PKCE.
    let (_, h) = authorize(&mut s.b, other, false, &[]).await;
    assert_eq!(param(&h, "error").as_deref(), Some("invalid_request"));
    assert_eq!(param(&h, "code"), None);
}

#[tokio::test]
async fn autologin_issues_code_and_respects_prompt_none() {
    let s = shop().await;
    let user = s.user;
    let conf = Conformance {
        autologin: Some(user),
        ..Conformance::default()
    };
    let s = with(s, conf).await;
    let client = s.client;
    let sessions = |s: &Shop| s.front.query_i64("SELECT count(*) FROM sessions");
    let known = sessions(&s);

    // A browser with no cookie: prompt=none is login_required, and nothing is created.
    let mut b = s.front.browser_on(s.app.clone());
    let (status, h) = authorize(&mut b, client, true, &[("prompt", "none")]).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(param(&h, "error").as_deref(), Some("login_required"));
    assert!(!b.jar.contains_key(SESSION_COOKIE));
    assert_eq!(sessions(&s), known);

    // Without prompt=none it signs in: a code, a session cookie, and a code that redeems.
    let (_, h) = authorize(&mut b, client, true, &[]).await;
    let code = param(&h, "code").expect("a code");
    assert!(b.jar.contains_key(SESSION_COOKIE));
    assert_eq!(sessions(&s), known + 1);
    let (status, v, _) = s.exchange(&code).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let before = s.front.query_i64("SELECT max(auth_time) FROM sessions");

    // prompt=login re-authenticates the same session: auth_time moves, no second session.
    s.front.clock.advance(5);
    let (_, h) = authorize(&mut b, client, true, &[("prompt", "login")]).await;
    assert!(param(&h, "code").is_some(), "{h:?}");
    assert_eq!(sessions(&s), known + 1);
    assert_eq!(
        s.front.query_i64("SELECT max(auth_time) FROM sessions"),
        before + 5
    );
    assert_eq!(before + 5, s.front.clock.now());

    // And prompt=none now succeeds silently on that session.
    let (_, h) = authorize(&mut b, client, true, &[("prompt", "none")]).await;
    assert!(param(&h, "code").is_some(), "{h:?}");
}
