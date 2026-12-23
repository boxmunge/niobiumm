//! Each share and the answer bytes.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::*;
use axum::http::Request as HttpRequest;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Extension, Router};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

const LIMITS: ShareLimits = ShareLimits {
    ordinary: Places { share: 2, queue: 1 },
    light: Places { share: 4, queue: 4 },
    client: Places { share: 2, queue: 0 },
    wait: Duration::from_secs(2),
    response_bytes: 100,
    source_bytes: 90,
    max_response: 1_000,
};

/// Held handlers wait for this; once released, every handler, waiting or later, goes on.
struct Release(tokio::sync::watch::Sender<bool>);

impl Release {
    fn new() -> Self {
        Self(tokio::sync::watch::Sender::new(false))
    }

    fn notify_waiters(&self) {
        self.0.send_replace(true);
    }

    async fn notified(&self) {
        let mut rx = self.0.subscribe();
        drop(rx.wait_for(|v| *v).await);
    }
}

fn app(log: Logger, release: &Arc<Release>) -> Router {
    let (held, light) = (Arc::clone(release), Arc::clone(release));
    let client = Arc::clone(release);
    Router::new()
        .route(
            "/slow",
            get(move || {
                let held = Arc::clone(&held);
                async move { held.notified().await }
            }),
        )
        .route(
            "/gate/check",
            get(move || {
                let held = Arc::clone(&light);
                async move { held.notified().await }
            }),
        )
        .route(
            "/r/shop/token",
            post(move |Extension(t): Extension<ShareTicket>| {
                let held = Arc::clone(&client);
                async move {
                    if t.to_client(realm(), app_client()).await.is_err() {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    held.notified().await;
                    "ok".into_response()
                }
            }),
        )
        .route("/n/{n}", get(sized))
        .route("/healthz", get(|| async { "ok" }))
        .layer(layer_with(log, LIMITS))
}

async fn sized(axum::extract::Path(n): axum::extract::Path<usize>) -> Response {
    vec![b'a'; n].into_response()
}

fn realm() -> RealmId {
    RealmId::parse("rlm_01jf0000000000000000000000").unwrap()
}

fn app_client() -> ClientId {
    ClientId::parse("cl_01jf0000000000000000000002").unwrap()
}

/// A request as the client-IP layer hands it on: with the address it resolved.
fn from(path: &str, ip: &str) -> HttpRequest<Body> {
    with_ip(HttpRequest::get(path), ip)
}

fn with_ip(b: axum::http::request::Builder, ip: &str) -> HttpRequest<Body> {
    let mut req = b.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ClientIp(ip.parse().unwrap()));
    req
}

#[tokio::test(start_paused = true)]
async fn one_source_holds_only_its_share() {
    let (log, _) = Logger::capture();
    let release = Arc::new(Release::new());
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
    // Another address, and the health check (which has no address), are served meanwhile.
    let r = app
        .clone()
        .oneshot(from("/n/1", "192.0.2.2"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let healthz = HttpRequest::get("/healthz").body(Body::empty()).unwrap();
    let r = app.clone().oneshot(healthz).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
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
    let release = Arc::new(Release::new());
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

#[tokio::test(start_paused = true)]
async fn gate_checks_have_their_own_larger_share() {
    let (log, _) = Logger::capture();
    let release = Arc::new(Release::new());
    let app = app(log, &release);
    let ip = "192.0.2.1";
    // The source's ordinary share is full, and one more waits for it.
    let ordinary: Vec<_> = (0..2)
        .map(|_| tokio::spawn(app.clone().oneshot(from("/slow", ip))))
        .collect();
    tokio::task::yield_now().await;
    let queued = tokio::spawn(app.clone().oneshot(from("/n/1", ip)));
    tokio::task::yield_now().await;
    let refused = app.clone().oneshot(from("/n/1", ip)).await.unwrap();
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    // Gate checks from that source still get four places at once and four waiting.
    let checks: Vec<_> = (0..8)
        .map(|_| tokio::spawn(app.clone().oneshot(from("/gate/check", ip))))
        .collect();
    tokio::task::yield_now().await;
    let over = app.clone().oneshot(from("/gate/check", ip)).await.unwrap();
    assert_eq!(over.status(), StatusCode::SERVICE_UNAVAILABLE);
    release.notify_waiters();
    for h in checks.into_iter().chain(ordinary) {
        assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
    }
    assert_eq!(queued.await.unwrap().unwrap().status(), StatusCode::OK);
}

#[test]
fn the_light_requests_are_gate_checks_discovery_and_jwks() {
    let light = |m: Method, p: &str| {
        let parts = HttpRequest::builder()
            .method(m)
            .uri(p)
            .body(())
            .unwrap()
            .into_parts()
            .0;
        is_light(&parts)
    };
    assert!(light(Method::GET, "/gate/check?route=r1"));
    assert!(light(Method::GET, "/r/shop/jwks"));
    assert!(light(
        Method::GET,
        "/r/shop/.well-known/openid-configuration"
    ));
    assert!(!light(Method::POST, "/gate/check"));
    assert!(!light(Method::GET, "/r/shop/token"));
    assert!(!light(Method::GET, "/r/shop/jwks/x"));
    assert!(!light(Method::GET, "/r/shop/authorize"));
    assert!(!light(Method::GET, "/__boxmunge/gate/callback"));
}

#[tokio::test(start_paused = true)]
async fn an_authenticated_client_leaves_its_source_share() {
    let (log, _) = Logger::capture();
    let release = Arc::new(Release::new());
    let app = app(log, &release);
    // Calls from apps behind one address move to the client's share, so the address's
    // ordinary share stays free for others.
    let token = || with_ip(HttpRequest::post("/r/shop/token"), "172.18.0.1");
    let calls: Vec<_> = (0..2)
        .map(|_| tokio::spawn(app.clone().oneshot(token())))
        .collect();
    tokio::task::yield_now().await;
    let slow: Vec<_> = (0..2)
        .map(|_| tokio::spawn(app.clone().oneshot(from("/slow", "172.18.0.1"))))
        .collect();
    tokio::task::yield_now().await;
    // The client's own share is full, with no queue: the next call is refused by this
    // layer, whatever its handler answered.
    let over = app.clone().oneshot(token()).await.unwrap();
    assert_eq!(over.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(over.headers()["retry-after"], "1");
    release.notify_waiters();
    for h in calls.into_iter().chain(slow) {
        assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn new_requests_are_refused_before_their_handler_while_answer_bytes_are_full() {
    let (log, cap) = Logger::capture();
    let runs = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&runs);
    let app = Router::new()
        .route(
            "/n/{n}",
            get(move |n: axum::extract::Path<usize>| {
                counted.fetch_add(1, Ordering::SeqCst);
                sized(n)
            }),
        )
        .layer(layer_with(log, LIMITS));
    let first = app
        .clone()
        .oneshot(from("/n/80", "192.0.2.1"))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    // Under the total still: admitted, and its answer goes out past the total.
    let second = app
        .clone()
        .oneshot(from("/n/80", "192.0.2.2"))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    // Now over it: refused before the handler runs.
    let third = app
        .clone()
        .oneshot(from("/n/1", "192.0.2.3"))
        .await
        .unwrap();
    assert_eq!(third.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(runs.load(Ordering::SeqCst), 2);
    assert!(cap.lines().iter().any(|l| l["event"] == "responses_full"));
    for r in [first, second] {
        let body = axum::body::to_bytes(r.into_body(), 1_000).await.unwrap();
        assert_eq!(body.len(), 80);
    }
    let fourth = app
        .clone()
        .oneshot(from("/n/80", "192.0.2.3"))
        .await
        .unwrap();
    assert_eq!(fourth.headers()["content-length"], "80");
    // One share's own bytes are capped below the total: at 90 it takes no new request.
    let mine = app
        .clone()
        .oneshot(from("/n/10", "192.0.2.3"))
        .await
        .unwrap();
    assert_eq!(mine.status(), StatusCode::OK);
    let over = app
        .clone()
        .oneshot(from("/n/1", "192.0.2.3"))
        .await
        .unwrap();
    assert_eq!(over.status(), StatusCode::SERVICE_UNAVAILABLE);
    drop((fourth, mine));
    let again = app.oneshot(from("/n/1", "192.0.2.3")).await.unwrap();
    assert_eq!(again.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_refresh_and_a_passkey_finish_built_while_the_bytes_are_full_are_sent() {
    let (log, _) = Logger::capture();
    let committed = Arc::new(AtomicUsize::new(0));
    let go = Arc::new(Release::new());
    let route = |label: &'static str| {
        let (committed, go) = (Arc::clone(&committed), Arc::clone(&go));
        post(move || async move {
            go.notified().await;
            committed.fetch_add(1, Ordering::SeqCst);
            format!("{label}: committed").into_response()
        })
    };
    let app = Router::new()
        .route("/r/shop/token", route("refresh"))
        .route("/r/shop/ceremony/finish", route("finish"))
        .route("/n/{n}", get(sized))
        .layer(layer_with(log, LIMITS));
    // A refresh and a passkey finish are in their handlers when the bytes fill up.
    let post_from = |path: &str, ip: &str| with_ip(HttpRequest::post(path), ip);
    let refresh = tokio::spawn(app.clone().oneshot(post_from("/r/shop/token", "192.0.2.1")));
    let finish = tokio::spawn(
        app.clone()
            .oneshot(post_from("/r/shop/ceremony/finish", "192.0.2.2")),
    );
    tokio::task::yield_now().await;
    let unread = app
        .clone()
        .oneshot(from("/n/90", "192.0.2.3"))
        .await
        .unwrap();
    let unread2 = app
        .clone()
        .oneshot(from("/n/20", "192.0.2.4"))
        .await
        .unwrap();
    let full = app
        .clone()
        .oneshot(from("/n/1", "192.0.2.5"))
        .await
        .unwrap();
    assert_eq!(
        full.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the bytes are full"
    );
    go.notify_waiters();
    for (h, want) in [
        (refresh, "refresh: committed"),
        (finish, "finish: committed"),
    ] {
        let r = h.await.unwrap().unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body = axum::body::to_bytes(r.into_body(), 1_000).await.unwrap();
        assert_eq!(body, want.as_bytes());
    }
    assert_eq!(committed.load(Ordering::SeqCst), 2);
    drop((unread, unread2));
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
        .route("/big", get(|| async { vec![b'z'; 20_000].into_response() }))
        .layer(layer_with(log, limits));
    let resp = app.oneshot(from("/big", "192.0.2.1")).await.unwrap();
    let mut body = resp.into_body();
    let mut sizes = Vec::new();
    while let Some(frame) = body.frame().await {
        sizes.push(frame.unwrap().into_data().unwrap().len());
    }
    assert_eq!(sizes, [CHUNK, CHUNK, 20_000 - 2 * CHUNK]);
}

#[tokio::test]
async fn an_answer_over_the_largest_size_is_a_logged_500() {
    let (log, cap) = Logger::capture();
    let app = app(log, &Arc::new(Release::new()));
    let r = app.oneshot(from("/n/1001", "192.0.2.1")).await.unwrap();
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(cap
        .lines()
        .iter()
        .any(|l| l["event"] == "wiring_bug" && l["level"] == "error"));
}

#[tokio::test]
async fn a_request_without_a_resolved_address_is_a_logged_500() {
    let (log, cap) = Logger::capture();
    let app = app(log, &Arc::new(Release::new()));
    let req = HttpRequest::get("/n/1").body(Body::empty()).unwrap();
    let r = app.oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(cap.lines().iter().any(|l| l["event"] == "wiring_bug"));
}

use http_body_util::BodyExt as _;

#[tokio::test]
async fn every_request_below_the_share_runs_within_its_deadline() {
    let (log, _) = Logger::capture();
    let app = Router::new()
        .route(
            "/left",
            get(|| async {
                let left = crate::deadline::bounded(Duration::from_secs(60));
                left.as_millis().to_string()
            }),
        )
        .layer(layer_with(log, LIMITS));
    let r = app.oneshot(from("/left", "192.0.2.1")).await.unwrap();
    let body = axum::body::to_bytes(r.into_body(), 100).await.unwrap();
    let left: u128 = std::str::from_utf8(&body).unwrap().parse().unwrap();
    let deadline = crate::deadline::REQUEST_DEADLINE.as_millis();
    assert!(left <= deadline && left > deadline - 1000, "{left} ms left");
}

#[tokio::test]
async fn admin_pages_count_their_largest_answer_from_admission() {
    let (log, _) = Logger::capture();
    let limits = ShareLimits {
        max_response: 60,
        ..LIMITS
    };
    let release = Arc::new(Release::new());
    let held = Arc::clone(&release);
    let app = Router::new()
        .route(
            "/r/shop/admin",
            get(move || {
                let held = Arc::clone(&held);
                async move {
                    held.notified().await;
                    "page"
                }
            }),
        )
        .layer(layer_with(log, limits));
    // Two pages being built reserve 120 bytes: over the 100 in all, so a third is refused
    // before its handler runs, however small its answer would be.
    let pages: Vec<_> = ["192.0.2.1", "192.0.2.2"]
        .iter()
        .map(|ip| tokio::spawn(app.clone().oneshot(from("/r/shop/admin", ip))))
        .collect();
    tokio::task::yield_now().await;
    let third = app
        .clone()
        .oneshot(from("/r/shop/admin", "192.0.2.3"))
        .await
        .unwrap();
    assert_eq!(third.status(), StatusCode::SERVICE_UNAVAILABLE);
    release.notify_waiters();
    let mut answers = Vec::new();
    for h in pages {
        let r = h.await.unwrap().unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        answers.push(r);
    }
    // Built, they count their own 4 bytes each, and room is back.
    let again = app
        .oneshot(from("/r/shop/admin", "192.0.2.3"))
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::OK);
    drop(answers);
}
