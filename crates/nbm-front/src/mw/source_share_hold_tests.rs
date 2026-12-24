//! What a request holds while it waits, reads a body or builds an answer, and that it lets
//! go of all of it however it ends.
#![allow(clippy::unwrap_used)]
use super::*;

/// An admin page that reserves the largest answer, as the real one does once the member is
/// known to be an admin, then waits for `release`.
fn reserving_route(release: &Arc<Release>) -> axum::routing::MethodRouter {
    let r = Arc::clone(release);
    get(move |Extension(t): Extension<ShareTicket>| {
        let r = Arc::clone(&r);
        async move {
            if t.reserve_largest_answer(realm()).is_err() {
                return "refused".into_response();
            }
            r.notified().await;
            "page".into_response()
        }
    })
}

#[tokio::test]
async fn a_reserved_largest_answer_holds_the_bytes_until_the_answer_is_counted() {
    let (log, _) = Logger::capture();
    let limits = ShareLimits {
        max_response: 60,
        ..LIMITS
    };
    let release = Arc::new(Release::new());
    let app = Router::new()
        .route("/r/shop/admin", reserving_route(&release))
        .layer(layer_with(log, limits));
    // Two pages being built reserve 120 bytes: over the 100 in all, so a third is refused
    // before it builds anything, and the layer answers it 503 whatever its handler returned.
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
    assert_eq!(third.headers()["retry-after"], "1");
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

#[tokio::test(start_paused = true)]
async fn a_reservation_goes_with_a_request_dropped_in_its_handler() {
    let (log, cap) = Logger::capture();
    let limits = ShareLimits {
        max_response: 60,
        ..LIMITS
    };
    let never = Arc::new(Release::new());
    let app = Router::new()
        .route("/r/shop/admin", reserving_route(&never))
        .route("/n/{n}", get(sized))
        .layer(layer_with(log, limits));
    for ip in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
        let page = tokio::spawn(app.clone().oneshot(from("/r/shop/admin", ip)));
        tokio::task::yield_now().await;
        page.abort();
        assert!(page.await.unwrap_err().is_cancelled());
    }
    let r = app.oneshot(from("/n/1", "192.0.2.4")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(!cap.lines().iter().any(|l| l["event"] == "wiring_bug"));
}

#[test]
fn requests_with_a_body_are_held_under_the_body_share() {
    let source = Source::of("192.0.2.1".parse().unwrap());
    let key = |m: Method, p: &str, bodiless: bool| {
        let parts = HttpRequest::builder()
            .method(m)
            .uri(p)
            .body(())
            .unwrap()
            .into_parts()
            .0;
        key_for(&parts, bodiless, source)
    };
    assert_eq!(key(Method::GET, "/gate/check", true), Key::Light(source));
    assert_eq!(key(Method::GET, "/gate/check", false), Key::Body(source));
    assert_eq!(key(Method::GET, "/r/shop/jwks", false), Key::Body(source));
    assert_eq!(key(Method::POST, "/r/shop/token", false), Key::Body(source));
    assert_eq!(
        key(Method::POST, "/r/shop/token", true),
        Key::Ordinary(source)
    );
    assert_eq!(
        key(Method::GET, "/r/shop/admin", true),
        Key::Ordinary(source)
    );
}

/// A request as the client-IP layer hands it on, with a body still to be read.
pub(super) fn with_body(path: &str, ip: &str) -> HttpRequest<Body> {
    let mut req = HttpRequest::post(path).body(Body::from("x=1")).unwrap();
    req.extensions_mut().insert(ClientIp(ip.parse().unwrap()));
    req
}

/// Waits for `release` in a handler, whatever the method.
pub(super) fn held_route(release: &Arc<Release>) -> axum::routing::MethodRouter {
    let r = Arc::clone(release);
    axum::routing::any(move || {
        let r = Arc::clone(&r);
        async move { r.notified().await }
    })
}

#[tokio::test(start_paused = true)]
async fn a_request_dropped_while_it_waits_leaves_no_answer_bytes_behind() {
    let (log, _) = Logger::capture();
    let limits = ShareLimits {
        max_response: 60,
        ..LIMITS
    };
    let release = Arc::new(Release::new());
    let app = Router::new()
        .route("/slow", held_route(&release))
        .route("/r/shop/admin", get(|| async { "page" }))
        .route("/n/{n}", get(sized))
        .layer(layer_with(log, limits));
    // From each of two sources, an admin page request queues behind a full share, and its
    // connection goes before a place comes free.
    let mut holders = Vec::new();
    for ip in ["192.0.2.1", "192.0.2.2"] {
        for _ in 0..2 {
            holders.push(tokio::spawn(app.clone().oneshot(from("/slow", ip))));
        }
        tokio::task::yield_now().await;
        let queued = tokio::spawn(app.clone().oneshot(from("/r/shop/admin", ip)));
        tokio::task::yield_now().await;
        queued.abort();
        assert!(queued.await.unwrap_err().is_cancelled());
    }
    // Nothing is waiting to be written, so another source is served.
    let r = app
        .clone()
        .oneshot(from("/n/1", "192.0.2.3"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    release.notify_waiters();
    for h in holders {
        assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
    }
}

#[tokio::test(start_paused = true)]
async fn admin_page_requests_hold_no_answer_bytes_before_their_handler_reserves() {
    let (log, _) = Logger::capture();
    let limits = ShareLimits {
        max_response: 60,
        ..LIMITS
    };
    let release = Arc::new(Release::new());
    let app = Router::new()
        .route("/r/shop/admin", held_route(&release))
        .route("/n/{n}", get(sized))
        .layer(layer_with(log, limits));
    // Admin page requests in their handlers (no session checked yet) from several sources.
    let pages: Vec<_> = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]
        .iter()
        .map(|ip| tokio::spawn(app.clone().oneshot(from("/r/shop/admin", ip))))
        .collect();
    tokio::task::yield_now().await;
    let r = app
        .clone()
        .oneshot(from("/n/1", "192.0.2.5"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    release.notify_waiters();
    for h in pages {
        assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
    }
}

#[tokio::test(start_paused = true)]
async fn a_source_holds_only_its_body_share() {
    let (log, _) = Logger::capture();
    let release = Arc::new(Release::new());
    let app = Router::new()
        .route("/slow", held_route(&release))
        .route("/gate/check", held_route(&release))
        .route("/n/{n}", get(sized))
        .layer(layer_with(log, LIMITS));
    let ip = "192.0.2.1";
    let body = tokio::spawn(app.clone().oneshot(with_body("/slow", ip)));
    tokio::task::yield_now().await;
    // One request with a body is in, one more waits; the next is refused at once.
    let queued = tokio::spawn(app.clone().oneshot(with_body("/slow", ip)));
    tokio::task::yield_now().await;
    let over = tokio::time::timeout(
        Duration::from_millis(10),
        app.clone().oneshot(with_body("/slow", ip)),
    )
    .await
    .expect("refused at once")
    .unwrap();
    assert_eq!(over.status(), StatusCode::SERVICE_UNAVAILABLE);
    // A gate check carrying a body counts as a request with a body, not a light one.
    let check = tokio::time::timeout(
        Duration::from_millis(10),
        app.clone().oneshot(with_body("/gate/check", ip)),
    )
    .await
    .expect("refused at once")
    .unwrap();
    assert_eq!(check.status(), StatusCode::SERVICE_UNAVAILABLE);
    // The source's requests without a body, and other sources, are served meanwhile.
    let r = app.clone().oneshot(from("/n/1", ip)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let other = tokio::spawn(app.clone().oneshot(with_body("/slow", "192.0.2.2")));
    tokio::task::yield_now().await;
    release.notify_waiters();
    for h in [body, queued, other] {
        assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
    }
}
