//! The gate client at `/authorize`: accepted only with its derived callback URIs,
//! never at `/token`, and re-checked at continue.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::params_tests::{base, query, with};
use crate::ceremony::harness::{signed_in_as, Browser, Front};
use crate::http::router;
use crate::http::test_env::{body, proxied, AUTH};
use crate::oidc::harness::app_client;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use nbm_store::{write_config, ClientKind, GateRouteEntry};
use nbm_types::{ClientId, Host, RedirectUri, RouteId, Ulid};
use tower::ServiceExt;

const GATE: &str = "cl_01jf0000000000000000000003";
const SITE_CB: &str = "https://site.example.com/__boxmunge/gate/callback";
const OTHER_CB: &str = "https://other.example.com/__boxmunge/gate/callback";
const APP_CB: &str = "https://shop.example.com/auth/callback";

/// A front whose realm has one gate route on `site.example.com`, the gate client's redirect
/// list as admin writes it, and one app client.
fn front() -> (Front, ClientId) {
    let front = Front::with_signer();
    let (app, _) = app_client(&front, "shop-app", APP_CB);
    let mut cfg = (*front.config()).clone();
    let gate = cfg
        .clients
        .iter_mut()
        .find(|c| c.kind == ClientKind::Gate)
        .unwrap();
    gate.redirect_uris = vec![RedirectUri::parse(SITE_CB).unwrap()];
    let client_id = gate.client_id;
    cfg.gate_routes.push(GateRouteEntry {
        host: Host::parse("site.example.com").unwrap(),
        route_id: RouteId::parse("r0").unwrap(),
        client_id,
        roles: vec![cfg.roles[0].name.clone()],
    });
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    (front, app)
}

fn authorize(client: &str, cb: &str) -> String {
    format!("/r/shop/authorize?{}", query(&base(client, cb)))
}

async fn signed_in(front: &Front) -> Browser {
    signed_in_as(front, &Ulid::from_bytes([7; 16]), false, 10).await
}

fn assert_broken(got: &(StatusCode, String, HeaderMap), what: &str) {
    assert_eq!(got.0, StatusCode::BAD_REQUEST, "{what}");
    assert!(got.2.get("location").is_none(), "{what}: never redirects");
    assert!(got.1.contains("data-page=\"authorize-broken\""), "{what}");
    assert!(got.1.contains("unknown app"), "{what}: no client is named");
    assert!(!got.1.contains("shop-app"), "{what}");
}

fn pairs(h: &HeaderMap) -> Vec<(String, String)> {
    let loc = h["location"].to_str().unwrap();
    form_urlencoded::parse(loc.split_once('?').unwrap().1.as_bytes())
        .into_owned()
        .collect()
}

async fn gate_code(front: &Front) -> String {
    let mut b = signed_in(front).await;
    let (s, _, h) = b.get(&authorize(GATE, SITE_CB)).await;
    assert_eq!(s, StatusCode::FOUND);
    pairs(&h).into_iter().find(|(k, _)| k == "code").unwrap().1
}

#[tokio::test]
async fn gate_client_authorize_accepts_only_derived_callbacks() {
    let (front, _) = front();
    let mut b = signed_in(&front).await;
    let (s, _, h) = b.get(&authorize(GATE, SITE_CB)).await;
    assert_eq!(s, StatusCode::FOUND);
    let loc = h["location"].to_str().unwrap();
    assert!(loc.starts_with(&format!("{SITE_CB}?")), "{loc}");
    let names: Vec<String> = pairs(&h).into_iter().map(|(k, _)| k).collect();
    assert_eq!(names, ["code", "state", "iss"]);
}

#[tokio::test]
async fn gate_client_with_app_uri_is_broken_page() {
    let (front, _) = front();
    let mut b = signed_in(&front).await;
    for (what, cb) in [("app uri", APP_CB), ("other host", OTHER_CB)] {
        let got = b.get(&authorize(GATE, cb)).await;
        assert_broken(&got, what);
    }
    let got = b.get(&authorize(GATE, "")).await;
    assert_broken(&got, "no uri");
}

#[tokio::test]
async fn gate_client_enrolment_refused() {
    let (front, _) = front();
    let mut b = signed_in(&front).await;
    let token = format!("nbmen_{}", "A".repeat(43));
    let q = query(&with(base(GATE, SITE_CB), "enrolment", Some(&token)));
    let (s, _, h) = b.get(&format!("/r/shop/authorize?{q}")).await;
    assert_eq!(s, StatusCode::FOUND);
    let loc = h["location"].to_str().unwrap();
    assert!(loc.starts_with(&format!("{SITE_CB}?")), "{loc}");
    let p = pairs(&h);
    assert!(
        p.contains(&("error".into(), "access_denied".into())),
        "{p:?}"
    );
}

#[tokio::test]
async fn gate_client_code_never_redeems_at_token() {
    let (front, _) = front();
    let code = gate_code(&front).await;
    let app = router::build(front.state.clone());
    let secret = format!("nbmcs_{}", "A".repeat(43));
    for extra in ["", &format!("&client_secret={secret}")] {
        let form = format!(
            "grant_type=authorization_code&code={code}&redirect_uri={SITE_CB}\
             &code_verifier={}&client_id={GATE}{extra}",
            crate::oidc::shop::VERIFIER
        );
        let req = proxied("POST", "/r/shop/token", AUTH)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let v: serde_json::Value = serde_json::from_str(&body(resp).await).unwrap();
        assert_eq!(v["error"], "invalid_client");
    }
    assert_eq!(front.query_i64("SELECT count(*) FROM families"), 0);
}

#[tokio::test]
async fn resume_rechecks_gate_callback_list() {
    let (front, _) = front();
    let mut b = front.browser();
    let (s, _, h) = b.get(&authorize(GATE, SITE_CB)).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{h:?}");
    // The host's routes go away, and with them its derived callback.
    let mut cfg = (*front.config()).clone();
    cfg.gate_routes.clear();
    for c in cfg
        .clients
        .iter_mut()
        .filter(|c| c.kind == ClientKind::Gate)
    {
        c.redirect_uris.clear();
    }
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    let got = b.get("/r/shop/authorize/continue").await;
    assert_broken(&got, "continue");
}
