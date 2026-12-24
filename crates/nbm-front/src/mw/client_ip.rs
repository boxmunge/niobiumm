//! Fifth layer: the client address from the proxy's single `X-Forwarded-For` entry, and the
//! `https` check on `X-Forwarded-Proto`. A header the proxy should have set but didn't is a
//! misconfiguration to refuse, never something to guess around. These headers are trusted only
//! because the proxy-token layer runs outside this one; the wiring must keep that order.
use crate::log::{Level, Line, Logger};
use crate::mw::headers::{self, CspNonce};
use crate::mw::proxy_token::is_healthz;
pub use crate::mw::request_id::ClientIp;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::Route;
use std::convert::Infallible;
use std::net::IpAddr;
use tower_layer::Layer;
use tower_service::Service;

/// The address a rate limit counts under. Only [`ClientIp::rate_key`] makes one, so a limit is
/// never keyed by a string taken from the request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IpRateKey(String);

impl IpRateKey {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl ClientIp {
    /// The key rate limits count under: the address for IPv4, the `/64` prefix for IPv6.
    #[must_use]
    pub fn rate_key(&self) -> IpRateKey {
        IpRateKey(match self.0 {
            IpAddr::V4(a) => a.to_string(),
            IpAddr::V6(a) => {
                let s = a.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        })
    }
}

impl ClientIp {
    /// The wider key some limits also count under: the `/48` prefix for IPv6, which one site
    /// or customer usually holds whole; `None` for IPv4, whose rate key is one address.
    #[must_use]
    pub fn wide_rate_key(&self) -> Option<IpRateKey> {
        match self.0 {
            IpAddr::V4(_) => None,
            IpAddr::V6(a) => {
                let s = a.segments();
                Some(IpRateKey(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])))
            }
        }
    }
}

impl ClientIp {
    /// The network the address belongs to, as the shared counts of a full limiter table tell
    /// sources apart: the `/24` for IPv4, the `/48` for IPv6.
    #[must_use]
    pub fn network_key(&self) -> IpRateKey {
        match self.0 {
            IpAddr::V4(a) => {
                let o = a.octets();
                IpRateKey(format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
            }
            IpAddr::V6(a) => {
                let s = a.segments();
                IpRateKey(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
            }
        }
    }
}

/// The single value of header `name`, or `None` if it is absent, repeated or not UTF-8.
fn single<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut it = h.get_all(name).iter();
    match (it.next(), it.next()) {
        (Some(v), None) => v.to_str().ok(),
        _ => None,
    }
}

/// Exactly one address, no list, no port; IPv4-mapped IPv6 becomes IPv4.
pub(crate) fn parse_forwarded_for(h: &HeaderMap) -> Option<IpAddr> {
    let v = single(h, "x-forwarded-for")?.trim();
    if v.contains(',') {
        return None;
    }
    let ip: IpAddr = v.parse().ok()?;
    Some(match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    })
}

/// Renders the gate's refusal page (contract §5.1 row 2). The router passes the gate's own,
/// so this layer does not depend on the gate.
pub type GateRefusal = fn(&CspNonce) -> Response;

#[derive(Clone)]
struct Ctx {
    log: Logger,
    gate_refusal: GateRefusal,
}

/// Resolves the client address for every request except `GET /healthz`, which the container
/// healthcheck sends without the forwarding headers. A gate path's refusal is `gate_refusal`.
pub fn layer(
    logger: Logger,
    gate_refusal: GateRefusal,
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
    from_fn_with_state(
        Ctx {
            log: logger,
            gate_refusal,
        },
        middleware,
    )
}

fn on_gate(path: &str) -> bool {
    path == "/gate/check" || path.starts_with("/__boxmunge/gate/")
}

async fn middleware(State(ctx): State<Ctx>, mut req: Request, next: Next) -> Response {
    let log = &ctx.log;
    if is_healthz(&req) {
        return next.run(req).await;
    }
    let ip = parse_forwarded_for(req.headers());
    let proto_ok = single(req.headers(), "x-forwarded-proto") == Some("https");
    let Some(ip) = ip.filter(|_| proto_ok) else {
        let gate = on_gate(req.uri().path());
        let status = if gate {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::BAD_REQUEST
        };
        let what = if ip.is_none() {
            "X-Forwarded-For is not exactly one address"
        } else {
            "X-Forwarded-Proto is not exactly one `https`"
        };
        let mut line = Line::new(
            Level::Error,
            "proxy_misconfigured",
            format!("the reverse proxy is misconfigured: {what}; set it with header_up and overwrite any client copy"),
        )
        .status(status.as_u16());
        if let Some(ip) = ip {
            line = line.ip(ip);
        }
        log.emit_coalesced("proxy_misconfigured", line);
        // The gate's refusal is a page for the person at the browser (contract §5.1 row 2).
        let mut resp = match (gate, req.extensions().get::<CspNonce>()) {
            (true, Some(nonce)) => (ctx.gate_refusal)(nonce),
            (true, None) => {
                log.emit(
                    Line::new(
                    Level::Error,
                    "wiring_bug",
                    "the CSP nonce is missing from the request: the headers layer must run outside the client-IP layer",
                    )
                    .status(500),
                );
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
            (false, _) => status.into_response(),
        };
        headers::apply_fixed(&mut resp);
        if let Some(ip) = ip {
            resp.extensions_mut().insert(ClientIp(ip));
        }
        return resp;
    };
    req.extensions_mut().insert(ClientIp(ip));
    let mut resp = next.run(req).await;
    resp.extensions_mut().insert(ClientIp(ip));
    resp
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::Extension;
    use axum::http::{HeaderValue, Request as HttpRequest};
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    async fn who(Extension(ip): Extension<ClientIp>) -> String {
        ip.rate_key().as_str().to_owned()
    }

    fn app(log: Logger) -> Router {
        Router::new()
            .route("/r/x", get(who))
            .route("/__boxmunge/gate/x", get(who))
            .route("/gate/check", get(who))
            .route("/healthz", get(|| async { "ok" }))
            .layer(layer(log.clone(), crate::gate::misconfigured))
            .layer(headers::layer(log))
    }

    async fn call(uri: &str, hdrs: &[(&str, &[u8])]) -> Response {
        let mut b = HttpRequest::builder().uri(uri);
        for (k, v) in hdrs {
            b = b.header(*k, HeaderValue::from_bytes(v).unwrap());
        }
        let (log, _) = Logger::capture();
        app(log)
            .oneshot(b.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn body(r: Response) -> String {
        let b = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    }

    const PATHS: [(&str, u16); 3] = [
        ("/r/x", 400),
        ("/__boxmunge/gate/x", 503),
        ("/gate/check", 503),
    ];

    fn assert_refused_everywhere(hdrs: &[(&str, &[u8])]) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for (p, want) in PATHS {
            let r = rt.block_on(call(p, hdrs));
            assert_eq!(r.status().as_u16(), want, "{p} {hdrs:?}");
            assert_eq!(r.headers()["x-frame-options"], "DENY");
        }
    }

    #[test]
    fn xff_rules() {
        let p = ("x-forwarded-proto", b"https".as_slice());
        assert_refused_everywhere(&[p]);
        assert_refused_everywhere(&[p, ("x-forwarded-for", b"")]);
        assert_refused_everywhere(&[p, ("x-forwarded-for", b"192.0.2.1, 192.0.2.2")]);
        assert_refused_everywhere(&[
            p,
            ("x-forwarded-for", b"192.0.2.1"),
            ("x-forwarded-for", b"192.0.2.2"),
        ]);
        assert_refused_everywhere(&[p, ("x-forwarded-for", b"1.2.3.4:80")]);
        assert_refused_everywhere(&[p, ("x-forwarded-for", b"nonsense")]);
        for bad in [b"[::1]".as_slice(), b"fe80::1%eth0", b"01.2.3.4"] {
            assert_refused_everywhere(&[p, ("x-forwarded-for", bad)]);
        }
    }

    #[tokio::test]
    async fn xff_accepted_forms() {
        let p = ("x-forwarded-proto", b"https".as_slice());
        let r = call("/r/x", &[p, ("x-forwarded-for", b"2001:db8:1:2:3:4:5:6")]).await;
        assert_eq!(r.status(), 200);
        assert_eq!(
            r.extensions().get::<ClientIp>().unwrap().0.to_string(),
            "2001:db8:1:2:3:4:5:6"
        );
        assert_eq!(body(r).await, "2001:db8:1:2::/64");
        let r = call("/r/x", &[p, ("x-forwarded-for", b"::ffff:192.0.2.1")]).await;
        assert_eq!(body(r).await, "192.0.2.1");
    }

    #[test]
    fn proto_must_be_https() {
        let f = ("x-forwarded-for", b"192.0.2.1".as_slice());
        assert_refused_everywhere(&[f, ("x-forwarded-proto", b"http")]);
        assert_refused_everywhere(&[f]);
        assert_refused_everywhere(&[
            f,
            ("x-forwarded-proto", b"https"),
            ("x-forwarded-proto", b"https"),
        ]);
    }

    #[test]
    fn malformed_headers_refused_cleanly() {
        let p = ("x-forwarded-proto", b"https".as_slice());
        assert_refused_everywhere(&[p, ("x-forwarded-for", &[0xff, 0xfe])]);
        assert_refused_everywhere(&[
            ("x-forwarded-for", b"192.0.2.1"),
            ("x-forwarded-proto", &[0x80]),
        ]);
    }

    #[tokio::test]
    async fn refusal_response_carries_parsed_ip_and_is_logged() {
        let (log, cap) = Logger::capture();
        let req = HttpRequest::builder()
            .uri("/r/x")
            .header("x-forwarded-for", "192.0.2.9")
            .header("x-forwarded-proto", "http")
            .body(Body::empty())
            .unwrap();
        let r = app(log).oneshot(req).await.unwrap();
        assert_eq!(r.status(), 400);
        assert_eq!(
            r.extensions().get::<ClientIp>().unwrap().0.to_string(),
            "192.0.2.9"
        );
        assert_eq!(cap.lines()[0]["event"], "proxy_misconfigured");
    }

    #[tokio::test]
    async fn gate_misconfigured_is_a_page() {
        for path in ["/gate/check", "/__boxmunge/gate/callback"] {
            let r = call(path, &[]).await;
            assert_eq!(r.status(), 503, "{path}");
            assert_eq!(r.headers()["content-type"], "text/html; charset=utf-8");
            assert_eq!(r.headers()["cache-control"], "no-store");
            assert!(r.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("'nonce-"));
            let b = body(r).await;
            assert!(b.contains("data-page=\"gate-misconfigured\""), "{path}");
            assert!(
                b.contains("This page&#39;s sign-in check is misconfigured."),
                "{path}: {b}"
            );
        }
        let r = call("/r/x", &[]).await;
        assert_eq!(r.status(), 400);
        assert!(body(r).await.is_empty());
    }

    #[tokio::test]
    async fn gate_refusal_without_nonce_is_a_loud_500() {
        let (log, cap) = Logger::capture();
        let app = Router::new()
            .route("/gate/check", get(who))
            .layer(layer(log, crate::gate::misconfigured));
        let req = HttpRequest::builder()
            .uri("/gate/check")
            .body(Body::empty())
            .unwrap();
        let r = app.oneshot(req).await.unwrap();
        assert_eq!(r.status(), 500);
        let lines = cap.lines();
        assert_eq!(lines.last().unwrap()["event"], "wiring_bug");
        assert_eq!(lines.last().unwrap()["status"], 500);
    }

    #[tokio::test]
    async fn healthz_needs_no_forwarding_headers() {
        assert_eq!(call("/healthz", &[]).await.status(), 200);
    }
}
