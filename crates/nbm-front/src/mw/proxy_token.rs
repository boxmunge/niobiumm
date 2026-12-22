//! Third layer: every request but `GET /healthz` must carry the proxy token.
use crate::mw::headers;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::Route;
use nbm_types::NbmError;
use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tower_layer::Layer;
use tower_service::Service;
use zeroize::Zeroizing;

const TOKEN_LEN: usize = 64;

/// The shared secret the reverse proxy sends in `X-Idp-Proxy`. Its bytes are zeroized when the
/// last copy is dropped.
#[derive(Clone)]
pub struct ProxyToken(Arc<Zeroizing<Vec<u8>>>);

impl std::fmt::Debug for ProxyToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProxyToken(..)")
    }
}

impl ProxyToken {
    /// Reads the token file: exactly 64 lowercase hex characters, optionally followed by one
    /// `\n`.
    ///
    /// # Errors
    /// `invalid_value` naming the path if the file cannot be read or has any other shape.
    pub fn load(path: &Path) -> Result<Self, NbmError> {
        let shown = path.display();
        let raw = Zeroizing::new(std::fs::read(path).map_err(|e| {
            NbmError::invalid(
                format!("cannot read the proxy token file {shown}: {e}"),
                "Create the file with 64 lowercase hex characters.",
            )
        })?);
        let body = raw.strip_suffix(b"\n").unwrap_or(&raw);
        let hex = |c: &u8| c.is_ascii_digit() || (b'a'..=b'f').contains(c);
        if body.len() != TOKEN_LEN || !body.iter().all(hex) {
            return Err(NbmError::invalid(
                format!("the proxy token file {shown} is not 64 lowercase hex characters"),
                "Rewrite the file as exactly 64 lowercase hex characters and one optional newline.",
            ));
        }
        Ok(Self(Arc::new(Zeroizing::new(body.to_vec()))))
    }

    /// True when `headers` holds exactly one `X-Idp-Proxy` equal to the token.
    fn accepts(&self, headers: &axum::http::HeaderMap) -> bool {
        let mut it = headers.get_all("x-idp-proxy").iter();
        match (it.next(), it.next()) {
            (Some(v), None) => {
                let got = v.as_bytes();
                got.len() == self.0.len() && bool::from(got.ct_eq(self.0.as_slice()))
            }
            _ => false,
        }
    }
}

/// True for the one request that needs neither the token nor the forwarding headers.
pub(crate) fn is_healthz(req: &Request) -> bool {
    req.method() == Method::GET && req.uri().path() == "/healthz"
}

/// Refuses requests without the proxy token with `403` and an empty body.
pub fn layer(
    token: ProxyToken,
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
    from_fn_with_state(token, middleware)
}

async fn middleware(State(token): State<ProxyToken>, req: Request, next: Next) -> Response {
    if is_healthz(&req) || token.accepts(req.headers()) {
        return next.run(req).await;
    }
    let mut resp = StatusCode::FORBIDDEN.into_response();
    headers::apply_fixed(&mut resp);
    resp
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{HeaderValue, Request as HttpRequest};
    use axum::routing::{get, post};
    use axum::Router;
    use tower::ServiceExt;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn app() -> Router {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("tok");
        std::fs::write(&p, format!("{TOKEN}\n")).unwrap();
        Router::new()
            .route("/x", get(|| async { "ok" }))
            .route("/healthz", get(|| async { "ok" }).post(|| async { "ok" }))
            .route("/p", post(|| async { "ok" }))
            .layer(layer(ProxyToken::load(&p).unwrap()))
    }

    async fn call(method: &str, uri: &str, tokens: &[&[u8]]) -> Response {
        let mut b = HttpRequest::builder().method(method).uri(uri);
        for t in tokens {
            b = b.header("x-idp-proxy", HeaderValue::from_bytes(t).unwrap());
        }
        app().oneshot(b.body(Body::empty()).unwrap()).await.unwrap()
    }

    async fn refused(r: Response) -> bool {
        let s = r.status() == StatusCode::FORBIDDEN && r.headers()["x-frame-options"] == "DENY";
        let body = axum::body::to_bytes(r.into_body(), 1024).await.unwrap();
        s && body.is_empty()
    }

    #[tokio::test]
    async fn proxy_token_compare() {
        assert_eq!(call("GET", "/x", &[TOKEN.as_bytes()]).await.status(), 200);
        assert!(refused(call("GET", "/x", &[]).await).await);
        assert!(refused(call("GET", "/x", &[&[b'a'; 64]]).await).await);
        assert!(refused(call("GET", "/x", &[&TOKEN.as_bytes()[..63]]).await).await);
        let long = format!("{TOKEN}0");
        assert!(refused(call("GET", "/x", &[long.as_bytes()]).await).await);
        let two = [TOKEN.as_bytes(), TOKEN.as_bytes()];
        assert!(refused(call("GET", "/x", &two).await).await);
        assert_eq!(call("GET", "/healthz", &[]).await.status(), 200);
        assert!(refused(call("POST", "/healthz", &[]).await).await);
    }

    #[tokio::test]
    async fn malformed_token_header_refused_cleanly() {
        assert!(refused(call("GET", "/x", &[&[0xff, 0xfe, 0x80]]).await).await);
    }

    #[test]
    fn proxy_token_file_shape() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("tok");
        let try_it = |content: &str| {
            std::fs::write(&p, content).unwrap();
            ProxyToken::load(&p)
        };
        assert!(try_it(TOKEN).is_ok());
        assert!(try_it(&format!("{TOKEN}\n")).is_ok());
        for bad in [
            TOKEN.to_uppercase(),
            TOKEN.chars().take(63).collect::<String>(),
            format!("{TOKEN}\r\n"),
            format!("{TOKEN} "),
            format!("{TOKEN}\n\n"),
        ] {
            let e = try_it(&bad).unwrap_err();
            assert!(e.to_string().contains(&p.display().to_string()), "{e}");
        }
        let e = ProxyToken::load(&dir.path().join("missing")).unwrap_err();
        assert!(e.to_string().contains("missing"));
    }
}
