//! Second layer: security headers on every response and a nonce-bound CSP on HTML.
use crate::log::{Level, Line, Logger};
use crate::mw::request_id::RequestId;
use axum::extract::{Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::Route;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nbm_types::{Host, NbmError};
use std::convert::Infallible;
use tower_layer::Layer;
use tower_service::Service;

/// Set on the request by this layer for every request: the nonce for the request's HTML
/// response (16 random bytes, base64url). An HTML response always carries a CSP using it.
#[derive(Debug, Clone)]
pub struct CspNonce(pub String);

/// Response extension: skip `Cache-Control: no-store` (discovery and JWKS).
#[derive(Debug, Clone, Copy)]
pub struct Cacheable;

/// Response extension: send `Referrer-Policy: same-origin` instead of `no-referrer`. A
/// browser sends `Origin: null` on a same-origin form `POST` from a `no-referrer` page, so a
/// page whose form is checked against `Origin` needs this.
#[derive(Debug, Clone, Copy)]
pub struct SameOriginReferrer;

/// An exact `https://host[:port]` origin, safe to place in a CSP source list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin(String);

impl Origin {
    /// # Errors
    /// `invalid_value` unless `s` is `https://` + a lowercase DNS host (the `Host` rules: no IP literal) + an optional port,
    /// with no path, query, quote, whitespace or `;`.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        let bad = || {
            NbmError::invalid(
                format!("`{s}` is not an exact https origin"),
                "Use https://host or https://host:port, lowercase, with nothing after it.",
            )
        };
        let rest = s.strip_prefix("https://").ok_or_else(bad)?;
        let (host, port) = match rest.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        };
        Host::parse(host).map_err(|_| bad())?;
        if let Some(p) = port {
            let digits = !p.is_empty() && p.len() <= 5 && p.bytes().all(|c| c.is_ascii_digit());
            if !digits || p.parse::<u16>().map_or(true, |n| n == 0) {
                return Err(bad());
            }
        }
        Ok(Self(s.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Response extension: origins a page adds to its CSP.
#[derive(Debug, Clone, Default)]
pub struct CspExtra {
    pub form_action: Option<Origin>,
    pub img_src: Option<Origin>,
}

/// Sets the fixed headers on every response and the CSP on `text/html` responses.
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

/// The headers every response carries, whatever produced it.
pub fn apply_fixed(resp: &mut Response) {
    let resp_same_origin = resp.extensions().get::<SameOriginReferrer>().is_some();
    let h = resp.headers_mut();
    let policy = if resp_same_origin {
        "same-origin"
    } else {
        "no-referrer"
    };
    h.insert("referrer-policy", HeaderValue::from_static(policy));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    if resp.extensions().get::<Cacheable>().is_none() {
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

fn is_html(resp: &Response) -> bool {
    resp.headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("text/html"))
        })
}

fn csp(nonce: &str, extra: Option<&CspExtra>) -> String {
    let origin = |o: Option<&Origin>| o.map_or_else(String::new, |o| format!(" {}", o.as_str()));
    let img = origin(extra.and_then(|e| e.img_src.as_ref()));
    let fa = origin(extra.and_then(|e| e.form_action.as_ref()));
    format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; \
         img-src 'self' data:{img}; connect-src 'self'; form-action 'self'{fa}; \
         frame-ancestors 'none'; base-uri 'none'"
    )
}

type Draw = fn(&mut [u8]) -> Result<(), getrandom::Error>;

async fn middleware(s: State<Logger>, r: Request, n: Next) -> Response {
    run(s, r, n, getrandom::fill).await
}

fn fail(log: &Logger, id: Option<RequestId>, msg: String) -> Response {
    let mut line = Line::new(Level::Error, "response_headers_failed", msg);
    if let Some(id) = id {
        line = line.request_id(id.0);
    }
    log.emit_coalesced("response_headers_failed", line);
    let mut resp = (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
    apply_fixed(&mut resp);
    resp
}

async fn run(State(log): State<Logger>, mut req: Request, next: Next, draw: Draw) -> Response {
    let id = req.extensions().get::<RequestId>().copied();
    let mut raw = [0u8; 16];
    if let Err(e) = draw(&mut raw) {
        return fail(
            &log,
            id,
            format!("cannot draw a CSP nonce from the OS: {e}"),
        );
    }
    let nonce = URL_SAFE_NO_PAD.encode(raw);
    req.extensions_mut().insert(CspNonce(nonce.clone()));
    let mut resp = next.run(req).await;
    let html = is_html(&resp);
    let policy = if html {
        let extra = resp.extensions().get::<CspExtra>();
        match HeaderValue::from_str(&csp(&nonce, extra)) {
            Ok(v) => Some(v),
            Err(e) => return fail(&log, id, format!("the CSP cannot be encoded: {e}")),
        }
    } else {
        None
    };
    apply_fixed(&mut resp);
    if let Some(v) = policy {
        resp.headers_mut().insert("content-security-policy", v);
    }
    resp
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::mw::request_id;
    use axum::body::Body;
    use axum::extract::Extension;
    use axum::http::Request as HttpRequest;
    use axum::response::Html;
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    async fn html(Extension(n): Extension<CspNonce>) -> Response {
        Html(format!("<script nonce=\"{}\"></script>", n.0)).into_response()
    }

    async fn html_extra() -> Response {
        let mut r = Html("<p>x</p>").into_response();
        r.extensions_mut().insert(CspExtra {
            form_action: Some(Origin::parse("https://app.example.com").unwrap()),
            img_src: Some(Origin::parse("https://auth.example.com:8443").unwrap()),
        });
        r
    }

    fn router(log: Logger) -> Router {
        Router::new()
            .route("/html", get(html))
            .route("/extra", get(html_extra))
            .route(
                "/html403",
                get(|| async { (StatusCode::FORBIDDEN, Html("no")) }),
            )
            .route(
                "/json",
                get(|| async { ([("content-type", "application/json")], "{}") }),
            )
            .route("/empty403", get(|| async { StatusCode::FORBIDDEN }))
            .route(
                "/cc",
                get(|| async { ([("cache-control", "public, max-age=99")], "x") }),
            )
            .route(
                "/cacheable",
                get(|| async {
                    let mut r = "{}".into_response();
                    r.extensions_mut().insert(Cacheable);
                    r
                }),
            )
            .layer(layer(log.clone()))
            .layer(request_id::layer(log))
    }

    async fn call(uri: &str) -> Response {
        let (log, _) = Logger::capture();
        router(log)
            .oneshot(HttpRequest::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    fn hdr(r: &Response, k: &str) -> Option<String> {
        r.headers().get(k).map(|v| v.to_str().unwrap().to_owned())
    }

    #[tokio::test]
    async fn security_headers_on_every_response() {
        for (uri, status) in [
            ("/json", 200),
            ("/missing", 404),
            ("/empty403", 403),
            ("/html", 200),
        ] {
            let r = call(uri).await;
            assert_eq!(r.status().as_u16(), status, "{uri}");
            assert_eq!(hdr(&r, "referrer-policy").as_deref(), Some("no-referrer"));
            assert_eq!(
                hdr(&r, "x-content-type-options").as_deref(),
                Some("nosniff")
            );
            assert_eq!(
                hdr(&r, "cross-origin-opener-policy").as_deref(),
                Some("same-origin")
            );
            assert_eq!(hdr(&r, "x-frame-options").as_deref(), Some("DENY"));
            assert_eq!(
                hdr(&r, "cache-control").as_deref(),
                Some("no-store"),
                "{uri}"
            );
        }
        let r = call("/cacheable").await;
        assert_eq!(hdr(&r, "cache-control"), None);
        assert_eq!(hdr(&r, "x-frame-options").as_deref(), Some("DENY"));
    }

    #[tokio::test]
    async fn handler_cache_control_is_overridden() {
        let r = call("/cc").await;
        assert_eq!(hdr(&r, "cache-control").as_deref(), Some("no-store"));
    }

    #[tokio::test]
    async fn csp_only_on_html_with_request_nonce() {
        let r = call("/html").await;
        let csp_h = hdr(&r, "content-security-policy").unwrap();
        let body = String::from_utf8(
            axum::body::to_bytes(r.into_body(), 4096)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let nonce = body.split('"').nth(1).unwrap();
        assert_eq!(nonce.len(), 22, "a non-empty nonce");
        assert_eq!(
            csp_h,
            format!(
                "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; \
                 img-src 'self' data:; connect-src 'self'; form-action 'self'; \
                 frame-ancestors 'none'; base-uri 'none'"
            )
        );
        let other = hdr(&call("/html").await, "content-security-policy").unwrap();
        assert_ne!(other, csp_h, "a fresh nonce per response");
        assert_eq!(hdr(&call("/json").await, "content-security-policy"), None);
        assert_eq!(
            hdr(&call("/empty403").await, "content-security-policy"),
            None
        );
    }

    #[tokio::test]
    async fn error_html_carries_csp() {
        let r = call("/html403").await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let c = hdr(&r, "content-security-policy").unwrap();
        assert!(
            c.contains("script-src 'nonce-") && !c.contains("'nonce-'"),
            "{c}"
        );
    }

    #[tokio::test]
    async fn csp_extra_origin_added() {
        let c = hdr(&call("/extra").await, "content-security-policy").unwrap();
        assert!(
            c.contains("form-action 'self' https://app.example.com; "),
            "{c}"
        );
        assert!(
            c.contains("img-src 'self' data: https://auth.example.com:8443; "),
            "{c}"
        );
    }

    #[test]
    fn bad_origins_refused_at_construction() {
        for s in [
            "http://a.example.com",
            "https://",
            "https://a.example.com/",
            "https://a.example.com/p",
            "https://a.example.com?x=1",
            "https://a.example.com; script-src *",
            "https://a.example.com 'unsafe-inline'",
            "https://a.example.com'",
            "https://A.example.com",
            "https://a.example.com:",
            "https://a.example.com:0",
            "https://a.example.com:99999",
            "https://a.example.com:80a",
            "https://-a.example.com",
            "https://a..example.com",
            "https://user@a.example.com",
            "https://[::1]",
            "https://192.0.2.1",
            "https://192.0.2.1:8443",
            "https://*.example.com",
            "",
        ] {
            assert!(Origin::parse(s).is_err(), "{s:?}");
        }
        for s in ["https://example.com", "https://a-b.example.com:8443"] {
            assert_eq!(Origin::parse(s).unwrap().as_str(), s);
        }
    }

    async fn failing(s: State<Logger>, r: Request, n: Next) -> Response {
        run(s, r, n, |_| Err(getrandom::Error::UNSUPPORTED)).await
    }

    #[tokio::test]
    async fn nonce_failure_is_a_loud_500_with_headers() {
        let (log, cap) = Logger::capture();
        let app = Router::new()
            .route("/html", get(html))
            .layer(from_fn_with_state(log, failing));
        let r = app
            .oneshot(
                HttpRequest::builder()
                    .uri("/html")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(hdr(&r, "x-frame-options").as_deref(), Some("DENY"));
        assert_eq!(cap.lines()[0]["event"], "response_headers_failed");
    }
}
