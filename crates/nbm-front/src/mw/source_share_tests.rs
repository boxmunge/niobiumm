//! Each source's share and the answer bytes.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::*;
use axum::http::Request as HttpRequest;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use std::sync::Arc;
use tokio::sync::Notify;
use tower::ServiceExt;

const LIMITS: ShareLimits = ShareLimits {
    share: 2,
    queue: 1,
    wait: Duration::from_secs(2),
    response_bytes: 100,
    source_bytes: 90,
    max_response: 1_000,
};

fn app(log: Logger, release: &Arc<Notify>) -> Router {
    let held = Arc::clone(release);
    Router::new()
        .route(
            "/slow",
            get(move || {
                let held = Arc::clone(&held);
                async move { held.notified().await }
            }),
        )
        .route(
            "/n/{n}",
            get(
                |axum::extract::Path(n): axum::extract::Path<usize>| async move {
                    vec![b'a'; n].into_response()
                },
            ),
        )
        .route("/healthz", get(|| async { "ok" }))
        .layer(layer_with(log, LIMITS))
}

fn from(path: &str, ip: &str) -> HttpRequest<Body> {
    HttpRequest::get(path)
        .header("x-forwarded-for", ip)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn one_source_holds_only_its_share() {
    let (log, _) = Logger::capture();
    let release = Arc::new(Notify::new());
    let app = app(log, &release);
    let held: Vec<_> = (0..2)
        .map(|_| tokio::spawn(app.clone().oneshot(from("/slow", "192.0.2.1"))))
        .collect();
    tokio::task::yield_now().await;
    // One more waits its turn; a second one more is refused at once.
    let waiting = tokio::spawn(app.clone().oneshot(from("/n/1", "192.0.2.1")));
    tokio::task::yield_now().await;
    let started = tokio::time::Instant::now();
    let over = app
        .clone()
        .oneshot(from("/n/1", "192.0.2.1"))
        .await
        .unwrap();
    assert_eq!(over.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(over.headers()["retry-after"], "1");
    assert_eq!(started.elapsed(), Duration::ZERO);
    // Another address, and the health check, are served meanwhile; so is the same /64's
    // neighbour outside the /56.
    for (path, ip) in [("/n/1", "192.0.2.2"), ("/healthz", "192.0.2.1")] {
        let r = app.clone().oneshot(from(path, ip)).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{path} {ip}");
    }
    // The waiting one gives up after the wait.
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(started.elapsed(), Duration::from_secs(2));
    release.notify_waiters();
    for h in held {
        assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
    }
    // With the share back, the source is served again.
    let r = app.oneshot(from("/n/1", "192.0.2.1")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn ipv6_sources_are_their_56_prefix() {
    let (log, _) = Logger::capture();
    let release = Arc::new(Notify::new());
    let app = app(log, &release);
    let held: Vec<_> = ["2001:db8:0:1::1", "2001:db8:0:2::1"]
        .iter()
        .map(|ip| tokio::spawn(app.clone().oneshot(from("/slow", ip))))
        .collect();
    tokio::task::yield_now().await;
    let queued = tokio::spawn(app.clone().oneshot(from("/n/1", "2001:db8:0:3::1")));
    tokio::task::yield_now().await;
    let same = app
        .clone()
        .oneshot(from("/n/1", "2001:db8:0:ff::1"))
        .await
        .unwrap();
    assert_eq!(same.status(), StatusCode::SERVICE_UNAVAILABLE);
    let other = app
        .clone()
        .oneshot(from("/n/1", "2001:db8:0:100::1"))
        .await
        .unwrap();
    assert_eq!(other.status(), StatusCode::OK);
    release.notify_waiters();
    for h in held {
        assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
    }
    assert_eq!(queued.await.unwrap().unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn answer_bytes_are_counted_until_the_body_is_taken() {
    let (log, cap) = Logger::capture();
    let app = app(log, &Arc::new(Notify::new()));
    let first = app
        .clone()
        .oneshot(from("/n/80", "192.0.2.1"))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    // Another source's answer does not fit beside the untaken one.
    let second = app
        .clone()
        .oneshot(from("/n/80", "192.0.2.2"))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(cap.lines().iter().any(|l| l["event"] == "responses_full"));
    let body = axum::body::to_bytes(first.into_body(), 1_000)
        .await
        .unwrap();
    assert_eq!(body.len(), 80);
    let third = app
        .clone()
        .oneshot(from("/n/80", "192.0.2.2"))
        .await
        .unwrap();
    assert_eq!(third.headers()["content-length"], "80");
    assert_eq!(third.status(), StatusCode::OK);
    // One source's own bytes are capped below the total: 80 + 20 fits the total, not the
    // source's 90.
    let mine = app
        .clone()
        .oneshot(from("/n/20", "192.0.2.2"))
        .await
        .unwrap();
    assert_eq!(mine.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop(third);
    let mine = app.oneshot(from("/n/20", "192.0.2.2")).await.unwrap();
    assert_eq!(mine.status(), StatusCode::OK);
}

#[tokio::test]
async fn answers_are_handed_over_in_pieces() {
    let (log, _) = Logger::capture();
    let limits = ShareLimits {
        response_bytes: 1 << 20,
        source_bytes: 1 << 20,
        max_response: 1 << 20,
        ..LIMITS
    };
    let app = Router::new()
        .route("/big", get(|| async { vec![b'z'; 40_000].into_response() }))
        .layer(layer_with(log, limits));
    let resp = app.oneshot(from("/big", "192.0.2.1")).await.unwrap();
    let mut body = resp.into_body();
    let mut sizes = Vec::new();
    while let Some(frame) = body.frame().await {
        sizes.push(frame.unwrap().into_data().unwrap().len());
    }
    assert_eq!(sizes, [CHUNK, CHUNK, 40_000 - 2 * CHUNK]);
}

#[tokio::test]
async fn an_answer_over_the_largest_size_is_a_logged_500() {
    let (log, cap) = Logger::capture();
    let app = app(log, &Arc::new(Notify::new()));
    let r = app.oneshot(from("/n/1001", "192.0.2.1")).await.unwrap();
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(cap
        .lines()
        .iter()
        .any(|l| l["event"] == "wiring_bug" && l["level"] == "error"));
}

use http_body_util::BodyExt as _;
