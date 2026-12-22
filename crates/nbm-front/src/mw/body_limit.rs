//! Fourth layer: request bodies are capped at 64 KiB.
use crate::http::api_error::{wants_json, ApiError, PageCode};
use crate::http::page;
use crate::mw::headers::{self, CspNonce};
use axum::body::Body;
use axum::extract::Request;
use axum::http::header::CONTENT_LENGTH;
use axum::http::StatusCode;
use axum::middleware::{from_fn, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::Route;
use http_body_util::Limited;
use std::convert::Infallible;
use tower_layer::Layer;
use tower_service::Service;

/// The largest request body, in bytes.
pub const MAX_BODY: usize = 65_536;
const MAX_BODY_DECLARED: u64 = 65_536;

/// Refuses a declared `Content-Length` over the cap with `413`, and fails any body that turns
/// out longer than the cap when it is read.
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
    from_fn(middleware)
}

/// A refusal in the caller's terms: the JSON error for a JSON caller, otherwise the error
/// page. The page needs the CSP nonce the headers layer sets; without one (a stack wired
/// without that layer) only the status is sent.
fn refusal(req: &Request, status: StatusCode) -> Response {
    let mut resp = if wants_json(req.headers()) {
        ApiError::of(PageCode::BadRequest).into_response(status)
    } else if let Some(nonce) = req.extensions().get::<CspNonce>() {
        page::error(status, nonce)
    } else {
        status.into_response()
    };
    headers::apply_fixed(&mut resp);
    resp
}

async fn middleware(req: Request, next: Next) -> Response {
    let refuse = |status: StatusCode| refusal(&req, status);
    if let Some(v) = req.headers().get(CONTENT_LENGTH) {
        match v.to_str().ok().and_then(|v| v.trim().parse::<u64>().ok()) {
            None => return refuse(StatusCode::BAD_REQUEST),
            Some(n) if n > MAX_BODY_DECLARED => return refuse(StatusCode::PAYLOAD_TOO_LARGE),
            Some(_) => {}
        }
    }
    let (parts, body) = req.into_parts();
    let req = Request::from_parts(parts, Body::new(Limited::new(body, MAX_BODY)));
    next.run(req).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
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
}
