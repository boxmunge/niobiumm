//! Fourth layer: request bodies are capped at 64 KiB and must arrive within
//! [`BODY_TIMEOUT`], and at no less than [`BODY_MIN_RATE`] once [`BODY_GRACE`] has passed;
//! the body is read whole here, before admission and any handler. At most
//! [`BODY_PLACES`] requests with a body are read or held at once: a request waits up to
//! [`IN_FLIGHT_WAIT`] for a place, then gets `503`. A request without a body takes no place,
//! and a `GET` or `HEAD` with one gets `400` at once: no such route reads a body.
use crate::http::api_error::{wants_json, ApiError, PageCode};
use crate::http::page;
use crate::http::serve::{BODY_GRACE, BODY_MIN_RATE, BODY_PLACES, BODY_TIMEOUT, IN_FLIGHT_WAIT};
use crate::mw::headers::{self, CspNonce};
use crate::mw::source_share::ShareTicket;
use axum::body::HttpBody as _;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::header::{CONTENT_LENGTH, RETRY_AFTER};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::Route;
use http_body_util::{BodyExt as _, LengthLimitError, Limited};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tower_layer::Layer;
use tower_service::Service;

/// The largest request body, in bytes.
pub const MAX_BODY: usize = 65_536;
const MAX_BODY_DECLARED: u64 = 65_536;

/// Refuses a declared `Content-Length` over the cap with `413`, a body that turns out longer
/// with `413` too, and a body that falls behind its deadline ([`body_deadline`]) with `408`.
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
    layer_with(BODY_PLACES, IN_FLIGHT_WAIT)
}

/// The places for bodies and how long to wait for one.
#[derive(Clone)]
struct Places {
    free: Arc<Semaphore>,
    wait: Duration,
}

pub(crate) fn layer_with(
    places: usize,
    wait: Duration,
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
    };
    from_fn_with_state(places, middleware)
}

/// A refusal in the caller's terms: the JSON error (`code`) for a JSON caller, otherwise the
/// error page. The page needs the CSP nonce the headers layer sets; without one (a stack wired
/// without that layer) only the status is sent.
pub(crate) fn refusal(parts: &Parts, status: StatusCode, code: PageCode) -> Response {
    let mut resp = if wants_json(&parts.headers) {
        ApiError::of(code).into_response(status)
    } else if let Some(nonce) = parts.extensions.get::<CspNonce>() {
        page::error(status, nonce)
    } else {
        status.into_response()
    };
    headers::apply_fixed(&mut resp);
    resp
}

/// `503` with `Retry-After: 1`: no place came free in time. A browser's page load (a `GET`
/// or `HEAD` that does not ask for JSON) gets the busy page, which reloads itself. For a gate
/// check the method is the forwarded one (`X-Forwarded-Method`, the request being checked):
/// the subrequest itself is always a `GET`, and a form post must not be sent again.
pub(crate) fn busy(parts: &Parts) -> Response {
    if let Some(nonce) = parts.extensions.get::<CspNonce>() {
        if is_page_load(parts) {
            let mut resp = page::busy(nonce);
            headers::apply_fixed(&mut resp);
            return resp;
        }
    }
    let mut resp = refusal(
        parts,
        StatusCode::SERVICE_UNAVAILABLE,
        PageCode::Unavailable,
    );
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("1"));
    resp
}

/// Whether `parts` is a browser's page load that may get the busy page: a `GET` or `HEAD`
/// (for a gate check, the forwarded method) that does not ask for JSON, on a page with a CSP
/// nonce.
pub(crate) fn is_page_load(parts: &Parts) -> bool {
    let load = page_method(parts).is_some_and(|m| m == Method::GET || m == Method::HEAD);
    load && !wants_json(&parts.headers) && parts.extensions.get::<CspNonce>().is_some()
}

/// The method of the page the browser loads: the request's own, or for a gate check the one
/// forwarded (`None` when that is absent or unreadable).
fn page_method(parts: &Parts) -> Option<Method> {
    if parts.uri.path() != "/gate/check" {
        return Some(parts.method.clone());
    }
    let mut v = parts.headers.get_all("x-forwarded-method").iter();
    match (v.next(), v.next()) {
        (Some(m), None) => Method::from_bytes(m.as_bytes()).ok(),
        _ => None,
    }
}

async fn middleware(State(places): State<Places>, req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let refuse = |status: StatusCode| refusal(&parts, status, PageCode::BadRequest);
    if let Some(v) = parts.headers.get(CONTENT_LENGTH) {
        match v.to_str().ok().and_then(|v| v.trim().parse::<u64>().ok()) {
            None => return refuse(StatusCode::BAD_REQUEST),
            Some(n) if n > MAX_BODY_DECLARED => return refuse(StatusCode::PAYLOAD_TOO_LARGE),
            Some(_) => {}
        }
    }
    if body.is_end_stream() {
        return next.run(Request::from_parts(parts, body)).await;
    }
    if parts.method == Method::GET || parts.method == Method::HEAD {
        return refuse(StatusCode::BAD_REQUEST);
    }
    // Held until the response, so the bodies in memory never outnumber the places.
    let wait = crate::deadline::bounded(places.wait);
    let place = tokio::time::timeout(wait, Arc::clone(&places.free).acquire_owned()).await;
    let Ok(Ok(_place)) = place else {
        return busy(&parts);
    };
    // Read whole here, against the clock: a body sent slowly, or never finished, is dropped
    // with its connection's place rather than held for as long as the sender likes.
    let bytes = match read_paced(body).await {
        Ok(bytes) => bytes,
        Err(status) => return refuse(status),
    };
    // A back-channel request leaves its source's body share now its body is whole.
    let ticket = parts.extensions.get::<ShareTicket>().cloned();
    if let Some(ticket) = ticket {
        if ticket.body_read().await.is_err() {
            return busy(&parts);
        }
    }
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

/// When a body that started arriving at `start` and has delivered `received` bytes so far must
/// have delivered more: [`BODY_GRACE`] plus the time [`BODY_MIN_RATE`] allows for `received`,
/// and never later than [`BODY_TIMEOUT`] after `start`. Each chunk buys time in proportion to
/// its size, so an ordinary upload finishes well inside its deadline while a body sent a few
/// bytes at a time loses its place soon after the grace.
// At most ten seconds past a monotonic instant, so the addition cannot overflow.
#[allow(clippy::arithmetic_side_effects)]
fn body_deadline(start: Instant, received: usize) -> Instant {
    let earned_ms = u64::try_from(received)
        .unwrap_or(u64::MAX)
        .saturating_mul(1000)
        / BODY_MIN_RATE;
    let paced = BODY_GRACE.saturating_add(Duration::from_millis(earned_ms));
    let own = start + paced.min(BODY_TIMEOUT);
    // A body still arriving when the request's deadline passes is refused with the rest.
    match crate::deadline::current() {
        Some(d) => own.min(Instant::from_std(d)),
        None => own,
    }
}

/// Reads `body` whole, up to [`MAX_BODY`], against [`body_deadline`]. A refusal carries its
/// status: `413` for too long, `408` for too slow, `400` for a broken body.
async fn read_paced(body: Body) -> Result<Bytes, StatusCode> {
    let start = Instant::now();
    let mut body = Limited::new(body, MAX_BODY);
    let mut buf = Vec::new();
    loop {
        let frame = tokio::time::timeout_at(body_deadline(start, buf.len()), body.frame()).await;
        match frame {
            Err(_) => return Err(StatusCode::REQUEST_TIMEOUT),
            Ok(None) => return Ok(Bytes::from(buf)),
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    buf.extend_from_slice(&data);
                }
            }
            Ok(Some(Err(e))) if e.downcast_ref::<LengthLimitError>().is_some() => {
                return Err(StatusCode::PAYLOAD_TOO_LARGE)
            }
            Ok(Some(Err(_))) => return Err(StatusCode::BAD_REQUEST),
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;
    use axum::http::Request as HttpRequest;
    use axum::routing::post;
    use axum::Router;
    use tower::ServiceExt;

    async fn echo_len(body: Body) -> Response {
        match axum::body::to_bytes(body, usize::MAX).await {
            Ok(b) => b.len().to_string().into_response(),
            Err(_) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        }
    }

    fn app() -> Router {
        Router::new().route("/p", post(echo_len)).layer(layer())
    }

    fn stalled() -> HttpRequest<Body> {
        HttpRequest::post("/p")
            .header("content-length", "10")
            .body(Body::new(Stalled))
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn slow_bodies_wait_for_body_places_only() {
        let app = Router::new()
            .route("/p", post(echo_len))
            .route("/g", axum::routing::get(|| async { "ok" }))
            .layer(layer_with(1, Duration::from_secs(5)));
        // Keeps pace (2 KiB a second) for longer than the place wait, then stops at 20 KiB.
        let held = tokio::spawn(app.clone().oneshot(drip(2048, Duration::from_secs(1), 10)));
        tokio::task::yield_now().await;
        let started = tokio::time::Instant::now();
        let over = app.clone().oneshot(stalled()).await.unwrap();
        assert_eq!(over.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(over.headers()["retry-after"], "1");
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        let get = HttpRequest::get("/g").body(Body::empty()).unwrap();
        assert_eq!(
            app.clone().oneshot(get).await.unwrap().status(),
            StatusCode::OK
        );
        let held = held.await.unwrap().unwrap();
        assert_eq!(held.status(), StatusCode::OK);
        assert_eq!(text(held).await, "20480");
        let ok = HttpRequest::post("/p").body(Body::from("abc")).unwrap();
        assert_eq!(app.oneshot(ok).await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_on_a_get_or_head_is_refused_without_a_place() {
        let app = Router::new()
            .route("/p", post(echo_len))
            .route("/g", axum::routing::get(|| async { "ok" }))
            .layer(layer_with(1, Duration::from_secs(5)));
        // Every body place is taken.
        let held = tokio::spawn(app.clone().oneshot(drip(2048, Duration::from_secs(1), 4)));
        tokio::task::yield_now().await;
        let started = tokio::time::Instant::now();
        for m in [axum::http::Method::GET, axum::http::Method::HEAD] {
            let req = HttpRequest::builder()
                .method(m.clone())
                .uri("/g")
                .header("content-length", "10")
                .body(Body::new(Stalled))
                .unwrap();
            let r = app.clone().oneshot(req).await.unwrap();
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{m}");
        }
        assert_eq!(started.elapsed(), Duration::ZERO);
        // A GET without a body is served as before.
        let get = HttpRequest::get("/g").body(Body::empty()).unwrap();
        assert_eq!(app.oneshot(get).await.unwrap().status(), StatusCode::OK);
        assert_eq!(held.await.unwrap().unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn body_over_64k_refused() {
        let post = |n: usize| {
            HttpRequest::post("/p")
                .header("content-length", n)
                .body(Body::from(vec![b'a'; n]))
                .unwrap()
        };
        let r = app().oneshot(post(65_537)).await.unwrap();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(r.headers()["x-frame-options"], "DENY");
        let r = app().oneshot(post(65_536)).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    fn declared(n: usize, headers: &[(&str, &str)]) -> HttpRequest<Body> {
        let mut b = HttpRequest::post("/p").header("content-length", n);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut req = b.body(Body::from(vec![b'a'; n])).unwrap();
        req.extensions_mut().insert(CspNonce("n0nce".into()));
        req
    }

    async fn text(r: Response) -> String {
        let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn declared_oversize_json_body_gets_json_error() {
        let n = 70 * 1024;
        for h in [
            ("content-type", "application/json"),
            ("accept", "application/json"),
        ] {
            let r = app().oneshot(declared(n, &[h])).await.unwrap();
            assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE, "{h:?}");
            assert_eq!(r.headers()["content-type"], "application/json");
            assert_eq!(r.headers()["x-frame-options"], "DENY");
            let v: serde_json::Value = serde_json::from_str(&text(r).await).unwrap();
            assert_eq!(v["error"]["code"], "bad_request");
            assert_eq!(v["error"]["field"], serde_json::Value::Null);
            assert!(v["error"]["message"].is_string() && v["error"]["fix"].is_string());
        }
        let r = app().oneshot(declared(n, &[])).await.unwrap();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html"));
        assert!(text(r).await.contains("data-page=\"error\""));
    }

    #[tokio::test]
    async fn unparseable_content_length_is_400() {
        let r = app()
            .oneshot(
                HttpRequest::post("/p")
                    .header("content-length", "12x")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn undeclared_oversize_body_fails_when_read() {
        let r = app()
            .oneshot(
                HttpRequest::post("/p")
                    .body(Body::from(vec![b'a'; 65_537]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn extractor_maps_undeclared_oversize_body_to_413() {
        async fn bytes(b: axum::body::Bytes) -> String {
            b.len().to_string()
        }
        let app = Router::new().route("/p", post(bytes)).layer(layer());
        let r = app
            .oneshot(
                HttpRequest::post("/p")
                    .body(Body::from(vec![b'a'; 65_537]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// A body that never sends anything.
    struct Stalled;

    impl axum::body::HttpBody for Stalled {
        type Data = axum::body::Bytes;
        type Error = Infallible;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Pending
        }
    }

    /// A body that sends `chunk` bytes every `every`, `count` times, then ends.
    struct Drip {
        chunk: usize,
        left: usize,
        every: Duration,
        sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
    }

    fn drip(chunk: usize, every: Duration, count: usize) -> HttpRequest<Body> {
        let body = Drip {
            chunk,
            left: count,
            every,
            sleep: Box::pin(tokio::time::sleep(every)),
        };
        HttpRequest::post("/p")
            .header("content-length", chunk * count)
            .body(Body::new(body))
            .unwrap()
    }

    impl axum::body::HttpBody for Drip {
        type Data = axum::body::Bytes;
        type Error = Infallible;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            use std::task::Poll;
            if self.left == 0 {
                return Poll::Ready(None);
            }
            if self.sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.left -= 1;
            let next = tokio::time::Instant::now() + self.every;
            self.sleep.as_mut().reset(next);
            let data = axum::body::Bytes::from(vec![b'a'; self.chunk]);
            Poll::Ready(Some(Ok(hyper::body::Frame::data(data))))
        }
    }

    use std::future::Future as _;

    #[tokio::test(start_paused = true)]
    async fn stalled_body_is_dropped_with_408_after_the_grace() {
        let started = tokio::time::Instant::now();
        let r = app().oneshot(stalled()).await.unwrap();
        assert_eq!(r.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(started.elapsed(), BODY_GRACE);
        assert_eq!(r.headers()["x-frame-options"], "DENY");
    }

    #[tokio::test(start_paused = true)]
    async fn body_below_the_minimum_rate_loses_its_place_early() {
        // 16 bytes every half second: far below the minimum rate once the grace is over.
        let started = tokio::time::Instant::now();
        let r = app()
            .oneshot(drip(16, Duration::from_millis(500), 100))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::REQUEST_TIMEOUT);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn body_at_a_steady_ordinary_rate_is_read_whole() {
        // 64 KiB at 8 KiB a second takes 8 s, inside the overall limit.
        let r = app()
            .oneshot(drip(8192, Duration::from_secs(1), 8))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(text(r).await, "65536");
    }

    #[tokio::test(start_paused = true)]
    async fn body_still_arriving_at_the_overall_limit_is_dropped() {
        // Keeps pace, but would take 16 s in all.
        let r = app()
            .oneshot(drip(4096, Duration::from_secs(1), 16))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::REQUEST_TIMEOUT);
    }

    #[tokio::test]
    async fn a_busy_page_load_explains_itself_and_reloads_a_bounded_number_of_times() {
        let parts_of = |m: Method, json: bool| {
            let mut b = HttpRequest::builder().method(m).uri("/r/shop/admin");
            if json {
                b = b.header("accept", "application/json");
            }
            let (mut parts, ()) = b.body(()).unwrap().into_parts();
            parts.extensions.insert(CspNonce("n0nce".into()));
            parts
        };
        let r = busy(&parts_of(Method::GET, false));
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.headers()[RETRY_AFTER], "1");
        let page = text(r).await;
        assert!(page.contains("data-page=\"busy\""), "{page}");
        assert!(page.contains("reloads by itself"), "{page}");
        assert!(page.contains("<script nonce=\"n0nce\""), "{page}");
        assert!(page.contains("location.reload()") && page.contains("seen.length >= 3"));
        // A form post or a JSON caller keeps its own refusal: nothing is sent again by itself.
        let post = text(busy(&parts_of(Method::POST, false))).await;
        assert!(post.contains("data-page=\"error\"") && !post.contains("location.reload"));
        let json = busy(&parts_of(Method::GET, true));
        assert_eq!(json.headers()[RETRY_AFTER], "1");
        assert!(text(json).await.starts_with('{'));
    }

    #[tokio::test]
    async fn a_busy_gate_check_decides_on_the_forwarded_method() {
        let check = |fwd: Option<&str>| {
            let mut b = HttpRequest::builder()
                .method(Method::GET)
                .uri("/gate/check")
                .header("accept", "text/html");
            if let Some(m) = fwd {
                b = b.header("x-forwarded-method", m);
            }
            let (mut parts, ()) = b.body(()).unwrap().into_parts();
            parts.extensions.insert(CspNonce("n0nce".into()));
            parts
        };
        for (fwd, reloads) in [
            (Some("GET"), true),
            (Some("HEAD"), true),
            (Some("POST"), false),
            (Some("PUT"), false),
            (None, false),
        ] {
            let r = busy(&check(fwd));
            assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
            let page = text(r).await;
            assert_eq!(page.contains("location.reload"), reloads, "{fwd:?}: {page}");
        }
    }
}
