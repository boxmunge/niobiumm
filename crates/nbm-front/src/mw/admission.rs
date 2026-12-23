//! The layer just inside the body cap, so a request is admitted with its body already read:
//! at most [`MAX_IN_FLIGHT`] requests are served at once. A request waits up to
//! [`IN_FLIGHT_WAIT`] for a place, then gets `503` with `Retry-After`. An admitted request
//! that has no response within [`HANDLER_TIMEOUT`] is dropped and answered the same way, so
//! its place comes free. The health check is never held back: it says whether front runs, not
//! how busy it is.
use crate::http::serve::{HANDLER_TIMEOUT, IN_FLIGHT_WAIT, MAX_IN_FLIGHT};
use crate::mw::body_limit::busy;
use crate::mw::proxy_token::is_healthz;
use axum::extract::{Request, State};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::Response;
use axum::routing::Route;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tower_layer::Layer;
use tower_service::Service;

/// The places and how long to wait for one.
#[derive(Clone)]
struct Places {
    free: Arc<Semaphore>,
    wait: Duration,
    serve: Duration,
}

/// The layer with front's limits.
pub fn layer() -> impl Layer<
    Route,
    Service: Service<Request, Response = Response, Error = Infallible, Future: Send>
                 + Clone
                 + Send
                 + Sync
                 + 'static,
> + Clone
       + Send
       + Sync
       + 'static {
    layer_with(MAX_IN_FLIGHT, IN_FLIGHT_WAIT, HANDLER_TIMEOUT)
}

pub(crate) fn layer_with(
    places: usize,
    wait: Duration,
    serve: Duration,
) -> impl Layer<
    Route,
    Service: Service<Request, Response = Response, Error = Infallible, Future: Send>
                 + Clone
                 + Send
                 + Sync
                 + 'static,
> + Clone
       + Send
       + Sync
       + 'static {
    let places = Places {
        free: Arc::new(Semaphore::new(places)),
        wait,
        serve,
    };
    from_fn_with_state(places, middleware)
}

async fn middleware(State(places): State<Places>, req: Request, next: Next) -> Response {
    if is_healthz(&req) {
        return next.run(req).await;
    }
    let wait = crate::deadline::bounded(places.wait);
    let place = tokio::time::timeout(wait, Arc::clone(&places.free).acquire_owned()).await;
    let Ok(Ok(_place)) = place else {
        return busy(&req.into_parts().0);
    };
    // The refusal is built from a copy of the head: the request itself goes to the handler.
    let (parts, body) = req.into_parts();
    let head = head_of(&parts);
    match tokio::time::timeout(places.serve, next.run(Request::from_parts(parts, body))).await {
        Ok(resp) => resp,
        Err(_) => busy(&head),
    }
}

/// What a refusal needs from the request: its headers and the CSP nonce.
fn head_of(parts: &axum::http::request::Parts) -> axum::http::request::Parts {
    let mut head = Request::new(()).into_parts().0;
    head.headers.clone_from(&parts.headers);
    if let Some(nonce) = parts.extensions.get::<crate::mw::headers::CspNonce>() {
        head.extensions.insert(nonce.clone());
    }
    head
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::Router;
    use std::sync::Arc;
    use tokio::sync::Notify;
    use tower::ServiceExt;

    #[tokio::test(start_paused = true)]
    async fn requests_over_the_cap_wait_then_get_503() {
        let release = Arc::new(Notify::new());
        let held = Arc::clone(&release);
        let app = Router::new()
            .route(
                "/slow",
                get(move || {
                    let held = Arc::clone(&held);
                    async move { held.notified().await }
                }),
            )
            .route("/healthz", get(|| async { "ok" }))
            .layer(layer_with(
                2,
                Duration::from_secs(5),
                Duration::from_secs(60),
            ));
        let get = |path: &str| HttpRequest::get(path).body(Body::empty()).unwrap();
        let slow: Vec<_> = (0..2)
            .map(|_| tokio::spawn(app.clone().oneshot(get("/slow"))))
            .collect();
        tokio::task::yield_now().await;
        let started = tokio::time::Instant::now();
        let over = app.clone().oneshot(get("/slow")).await.unwrap();
        assert_eq!(over.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(over.headers()["retry-after"], "1");
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        let health = app.clone().oneshot(get("/healthz")).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        release.notify_waiters();
        for s in slow {
            assert_eq!(s.await.unwrap().unwrap().status(), StatusCode::OK);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_served_too_long_gets_503_and_frees_its_place() {
        let app = Router::new()
            .route("/stuck", get(std::future::pending::<()>))
            .route("/", get(|| async { "ok" }))
            .layer(layer_with(
                1,
                Duration::from_secs(5),
                Duration::from_secs(15),
            ));
        let get = |path: &str| HttpRequest::get(path).body(Body::empty()).unwrap();
        let started = tokio::time::Instant::now();
        let stuck = app.clone().oneshot(get("/stuck")).await.unwrap();
        assert_eq!(stuck.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(stuck.headers()["retry-after"], "1");
        assert_eq!(started.elapsed(), Duration::from_secs(15));
        assert_eq!(
            app.oneshot(get("/")).await.unwrap().status(),
            StatusCode::OK
        );
    }
}
