//! Outermost layer: a request id and CSP nonce for every request, `X-Request-Id` on every
//! response, and one access line per request (route template only, never the path or query).
use crate::log::{Level, Line, Logger};
use crate::mw::headers;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::Route;
use nbm_types::{RealmSlug, Ulid};
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;
use tower_layer::Layer;
use tower_service::Service;

/// Set on the request: this request's id.
#[derive(Debug, Clone, Copy)]
pub struct RequestId(pub Ulid);

/// Response extension (set by the handler on its response, not on the request): the realm this
/// request was served for.
#[derive(Debug, Clone)]
pub struct LogRealm(pub RealmSlug);

/// Response extension (set by the router on every matched route's response): the route
/// template, never the raw path.
#[derive(Debug, Clone)]
pub struct RouteLabel(pub Arc<str>);

/// Response extension: the client address, set whenever the IP layer resolved one. This layer
/// is outermost and cannot see request extensions set by inner layers, so the IP layer sets it
/// on every response it produces once it has an address, its own refusals included. It is
/// absent when no single address exists and on proxy-token refusals.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

/// The route label for a response no handler labelled.
const UNMATCHED: &str = "unmatched";

/// Draws random bytes from the OS.
type Draw = fn(&mut [u8]) -> Result<(), getrandom::Error>;

/// Assigns the id and nonce, echoes `X-Request-Id` and writes the access line.
pub fn layer(
    logger: Logger,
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
    from_fn_with_state(logger, middleware)
}

async fn middleware(s: State<Logger>, r: Request, n: Next) -> Response {
    run(s, r, n, getrandom::fill).await
}

async fn run(State(log): State<Logger>, mut req: Request, next: Next, draw: Draw) -> Response {
    let start = Instant::now();
    let mut id_bytes = [0u8; 16];
    if let Err(e) = draw(&mut id_bytes) {
        log.emit_coalesced(
            "request_id_random",
            Line::new(
                Level::Error,
                "random_failed",
                format!("cannot draw request randomness from the OS: {e}"),
            ),
        );
        let mut resp = (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
        headers::apply_fixed(&mut resp);
        return resp;
    }
    let id = Ulid::from_bytes(id_bytes);
    req.extensions_mut().insert(RequestId(id));
    // A client-sent X-Request-Id is never read; ours replaces any copy a handler might echo.
    let mut resp = next.run(req).await;
    if let Ok(v) = HeaderValue::from_str(&id.to_string()) {
        resp.headers_mut().insert("x-request-id", v);
    }
    let route = resp
        .extensions()
        .get::<RouteLabel>()
        .map_or_else(|| UNMATCHED.to_owned(), |l| l.0.to_string());
    let mut line = Line::new(Level::Info, "request", "request served")
        .request_id(id)
        .route(route)
        .status(resp.status().as_u16())
        .ms(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
    if let Some(r) = resp.extensions().get::<LogRealm>() {
        line = line.realm(&r.0);
    }
    if let Some(ip) = resp.extensions().get::<ClientIp>() {
        line = line.ip(ip.0);
    }
    log.emit(line);
    resp
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    async fn labelled() -> Response {
        let mut r = "ok".into_response();
        r.extensions_mut()
            .insert(RouteLabel("/r/{realm}/{*rest}".into()));
        r.extensions_mut()
            .insert(LogRealm(RealmSlug::parse("shop").unwrap()));
        r.extensions_mut()
            .insert(ClientIp("192.0.2.7".parse().unwrap()));
        r
    }

    fn app(log: Logger) -> Router {
        Router::new()
            .route("/r/x/y", get(labelled))
            .route("/plain", get(|| async { "ok" }))
            .layer(layer(log))
    }

    async fn call(app: &Router, uri: &str, hdr: Option<&str>) -> Response {
        let mut b = HttpRequest::builder().uri(uri);
        if let Some(h) = hdr {
            b = b.header("x-request-id", h);
        }
        app.clone()
            .oneshot(b.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn request_id_echoed_and_fresh() {
        let (log, cap) = Logger::capture();
        let app = app(log);
        let client = "01arz3ndektsv4rrffq69g5fav";
        let a = call(&app, "/plain", Some(client)).await;
        let b = call(&app, "/plain", None).await;
        let ida = a.headers()["x-request-id"].to_str().unwrap().to_owned();
        let idb = b.headers()["x-request-id"].to_str().unwrap().to_owned();
        assert_ne!(ida, idb);
        assert_ne!(ida, client, "a client-sent id is ignored");
        assert!(Ulid::parse(&ida).is_ok() && Ulid::parse(&idb).is_ok());
        assert_eq!(cap.lines()[0]["request_id"], ida);
    }

    #[tokio::test]
    async fn access_line_has_template_not_path() {
        let (log, cap) = Logger::capture();
        let app = app(log);
        call(&app, "/r/x/y?code=nbmac_abc", None).await;
        call(&app, "/nowhere?code=nbmac_abc", None).await;
        let lines = cap.lines();
        assert_eq!(lines[0]["event"], "request");
        assert_eq!(lines[0]["route"], "/r/{realm}/{*rest}");
        assert_eq!(lines[0]["realm"], "shop");
        assert_eq!(lines[0]["ip"], "192.0.2.7");
        assert_eq!(lines[0]["status"], 200);
        assert!(lines[0]["ms"].is_u64());
        assert_eq!(lines[1]["route"], "unmatched");
        assert_eq!(lines[1]["status"], 404);
        for l in &lines {
            let s = l.to_string();
            assert!(!s.contains("nbmac_") && !s.contains("/nowhere") && !s.contains("/r/x/y"));
        }
    }

    async fn failing(s: State<Logger>, r: Request, n: Next) -> Response {
        run(s, r, n, |_| Err(getrandom::Error::UNSUPPORTED)).await
    }

    #[tokio::test]
    async fn random_failure_500_has_security_headers() {
        let (log, cap) = Logger::capture();
        let app = Router::new()
            .route("/plain", get(|| async { "ok" }))
            .layer(from_fn_with_state(log, failing));
        let r = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/plain")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(r.headers()["x-frame-options"], "DENY");
        assert_eq!(r.headers()["cache-control"], "no-store");
        assert_eq!(cap.lines()[0]["event"], "random_failed");
    }
}
