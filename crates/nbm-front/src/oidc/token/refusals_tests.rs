//! Refusals `/token` does not write itself (the body cap's `413`, the `405` fallback, an
//! extractor rejection) still reach the client in the RFC 6749 §5.2 shape, never cached.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use crate::ceremony::harness::Front;
use crate::http::router;
use crate::http::test_env::{body, proxied, AUTH};
use axum::body::Body;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use serde_json::Value;
use tower::ServiceExt;

const PATH: &str = "/r/shop/token";

async fn send(app: &Router, req: axum::http::Request<Body>) -> (StatusCode, Value, HeaderMap) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let text = body(resp).await;
    let v = serde_json::from_str(&text).unwrap_or_else(|_| panic!("{status}: {text:?}"));
    (status, v, headers)
}

/// The RFC 6749 §5.2 body: exactly `error` and `error_description`, JSON, `no-store`.
fn assert_oauth(got: &(StatusCode, Value, HeaderMap), status: StatusCode, error: &str) {
    let (s, v, h) = got;
    assert_eq!(*s, status, "{v}");
    assert_eq!(v["error"], error, "{v}");
    assert!(v["error_description"].is_string(), "{v}");
    assert_eq!(v.as_object().unwrap().len(), 2, "{v}");
    assert_eq!(h["content-type"], "application/json");
    assert_eq!(h["cache-control"], "no-store");
}

fn form_post(len: usize, declared: bool, accept_json: bool) -> axum::http::Request<Body> {
    let mut b =
        proxied("POST", PATH, AUTH).header("content-type", "application/x-www-form-urlencoded");
    if declared {
        b = b.header("content-length", len);
    }
    if accept_json {
        b = b.header("accept", "application/json");
    }
    b.body(Body::from(vec![b'a'; len])).unwrap()
}

#[tokio::test]
async fn oversize_token_body_is_oauth_json() {
    let front = Front::new();
    let app = router::build(front.state.clone());
    for accept_json in [false, true] {
        let got = send(&app, form_post(70_000, true, accept_json)).await;
        assert_oauth(&got, StatusCode::PAYLOAD_TOO_LARGE, "invalid_request");
    }
    // Undeclared: the body cap refuses it once read, before the endpoint runs.
    let got = send(&app, form_post(70_000, false, false)).await;
    assert_oauth(&got, StatusCode::PAYLOAD_TOO_LARGE, "invalid_request");
}

#[tokio::test]
async fn wrong_method_on_token_is_oauth_json() {
    let front = Front::new();
    let app = router::build(front.state.clone());
    for method in ["GET", "PUT", "DELETE"] {
        let req = proxied(method, PATH, AUTH).body(Body::empty()).unwrap();
        let got = send(&app, req).await;
        assert_oauth(&got, StatusCode::METHOD_NOT_ALLOWED, "invalid_request");
        let allow = got.2["allow"].to_str().unwrap();
        assert!(allow.contains("POST"), "{allow}");
    }
    // The re-cast keeps what the access line reads.
    let lines = front.cap.lines();
    let access = lines.iter().rfind(|l| l["event"] == "request").unwrap();
    assert_eq!(access["realm"], "shop", "{access}");
}

#[tokio::test]
async fn extractor_rejection_on_token_is_oauth_json() {
    // The realm segment is never a number: the extractor always rejects, in plain text.
    async fn numeric(Path((_,)): Path<(u64,)>) -> &'static str {
        "{}"
    }
    let front = Front::new();
    let app = router::assemble_for_tests(
        front.state.clone(),
        Router::new().route("/token", post(numeric)),
    );
    let req = proxied("POST", PATH, AUTH)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("grant_type=authorization_code"))
        .unwrap();
    let got = send(&app, req).await;
    assert_oauth(&got, StatusCode::BAD_REQUEST, "invalid_request");
}

#[tokio::test]
async fn other_realm_paths_keep_their_pages() {
    let front = Front::new();
    let app = router::build(front.state.clone());
    for path in ["/r/shop/token/x", "/r/shop/tokens"] {
        let req = proxied("POST", path, AUTH).body(Body::empty()).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
        let ct = resp.headers()["content-type"].to_str().unwrap().to_owned();
        assert!(ct.starts_with("text/html"), "{path}: {ct}");
    }
}

/// A wrong `Host` or an unknown realm is the router's `404` page, not a `/token` refusal.
#[tokio::test]
async fn wrong_host_and_unknown_realm_keep_their_pages() {
    let front = Front::new();
    let app = router::build(front.state.clone());
    for (path, host) in [(PATH, "other.example.com"), ("/r/nowhere/token", AUTH)] {
        let req = proxied("POST", path, host).body(Body::empty()).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path} {host}");
        let ct = resp.headers()["content-type"].to_str().unwrap().to_owned();
        assert!(ct.starts_with("text/html"), "{path} {host}: {ct}");
    }
}
