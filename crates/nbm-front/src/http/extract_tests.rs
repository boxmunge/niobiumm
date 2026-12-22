#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;
use crate::http::test_env::{req, Env, AUTH};
use axum::routing::get;
use axum::Router;
use tower::ServiceExt;

async fn ip(_: ClientIp) -> &'static str {
    "ip"
}

async fn rid(_: RequestId) -> &'static str {
    "rid"
}

#[tokio::test]
async fn client_ip_extractor_outside_layer_is_wiring_bug() {
    let env = Env::new();
    let (state, cap) = env.state();
    let app = Router::new().route("/ip", get(ip)).with_state(state);
    let r = app.oneshot(req("/ip", AUTH)).await.unwrap();
    assert_eq!(r.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    let n = cap
        .lines()
        .iter()
        .filter(|l| l["event"] == "wiring_bug")
        .count();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn request_id_extractor_outside_layer_is_wiring_bug() {
    let env = Env::new();
    let (state, cap) = env.state();
    let app = Router::new().route("/rid", get(rid)).with_state(state);
    let r = app.oneshot(req("/rid", AUTH)).await.unwrap();
    assert_eq!(r.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        cap.lines()
            .iter()
            .filter(|l| l["event"] == "wiring_bug")
            .count(),
        1
    );
}
