#![allow(clippy::unwrap_used)]
use super::*;
use crate::http::test_env::{body, proxied, Env};
use axum::body::Body;
use axum::extract::Path;
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use axum::Router;
use tower::ServiceExt;

fn app(state: &AppState) -> Router {
    let router: Router<AppState> = Router::new()
        .route("/n/{id}", get(|Path(_): Path<u32>| async { "ok" }))
        .route(
            "/j",
            get(|| async {
                (
                    StatusCode::BAD_REQUEST,
                    [("content-type", "application/json")],
                    "{\"error\":\"x\"}",
                )
            }),
        )
        .route(
            "/w",
            get(|| async {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [("retry-after", "9"), ("www-authenticate", "Basic")],
                    "slow down",
                )
            }),
        )
        .route(
            "/s",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
        )
        .route("/e", get(|| async { StatusCode::BAD_REQUEST }))
        .route_layer(from_fn_with_state(state.clone(), layer))
        .layer(crate::mw::headers::layer(state.logger().clone()));
    router.with_state(state.clone())
}

async fn get_(app: Router, uri: &str) -> Response {
    let req = proxied("GET", uri, "auth.example.com")
        .body(Body::empty())
        .unwrap();
    app.oneshot(req).await.unwrap()
}

#[tokio::test]
async fn extractor_rejection_is_error_page() {
    let env = Env::new();
    let (state, cap) = env.state();
    let r = get_(app(&state), "/n/abc").await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(r.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/html"));
    let page = body(r).await;
    assert!(page.contains("data-page=\"error\""), "{page}");
    let lines: Vec<_> = cap
        .lines()
        .into_iter()
        .filter(|l| l["event"] == "request_rejected")
        .collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["status"], 400);
    assert_eq!(lines[0]["level"], "warn", "{}", lines[0]);
    assert!(!lines[0].to_string().contains("abc"), "{}", lines[0]);
}

#[tokio::test]
async fn json_and_empty_responses_pass_through() {
    let env = Env::new();
    let (state, cap) = env.state();
    let r = get_(app(&state), "/j").await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(r.headers()["content-type"], "application/json");
    assert_eq!(body(r).await, "{\"error\":\"x\"}");
    let r = get_(app(&state), "/e").await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body(r).await, "");
    assert!(cap.lines().iter().all(|l| l["event"] != "request_rejected"));
}

#[tokio::test]
async fn retry_and_auth_headers_survive_the_swap() {
    let env = Env::new();
    let (state, _) = env.state();
    let r = get_(app(&state), "/w").await;
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers()["retry-after"], "9");
    assert_eq!(r.headers()["www-authenticate"], "Basic");
    assert!(body(r).await.contains("data-page=\"error\""));
}

#[tokio::test]
async fn plain_text_5xx_is_the_error_page() {
    let env = Env::new();
    let (state, cap) = env.state();
    let r = get_(app(&state), "/s").await;
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let page = body(r).await;
    assert!(page.contains("data-page=\"error\""), "{page}");
    assert!(!page.contains("boom"));
    let lines = cap.lines();
    let line = lines
        .iter()
        .find(|l| l["event"] == "request_rejected")
        .unwrap();
    assert_eq!(line["level"], "error", "{line}");
    assert!(!line.to_string().contains("boom"), "{line}");
}
