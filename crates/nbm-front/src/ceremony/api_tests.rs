#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::*;
use crate::ceremony::harness::{form_token, Front};
use crate::http::test_env::{body, proxied, AUTH};
use crate::session::cookie;
use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value};
use tower::ServiceExt;

#[tokio::test]
async fn throttled_sets_retry_after() {
    let resp = throttled(37);
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.headers()["retry-after"], "37");
    let v: Value = serde_json::from_str(&body(resp).await).unwrap();
    assert_eq!(v["error"]["code"], "throttled");
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Shape {
    token: String,
    n: u32,
}

fn parse_err(raw: &str) -> (StatusCode, Value) {
    let r = parse::<Shape>(&Bytes::from(raw.to_owned())).unwrap_err();
    let status = r.status();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    (status, serde_json::from_str(&rt.block_on(body(r))).unwrap())
}

#[test]
fn parse_names_only_known_fields() {
    let ok: Shape = parse(&Bytes::from_static(br#"{"token":"t","n":1}"#)).unwrap();
    assert_eq!((ok.token.as_str(), ok.n), ("t", 1));
    for (raw, field) in [
        (r#"{"token":5,"n":1}"#, json!("token")),
        (r#"{"token":"t","n":"x"}"#, json!("n")),
        (r#"{"n":1}"#, json!("token")),
        (r#"{"token":"t","n":1,"surprise":1}"#, Value::Null),
        (r#"{"token":"t","n":1,"<b>":1}"#, Value::Null),
        ("not json", Value::Null),
        ("[1,2]", Value::Null),
        ("", Value::Null),
    ] {
        let (status, v) = parse_err(raw);
        assert_eq!(status, StatusCode::BAD_REQUEST, "{raw}");
        assert_eq!(v["error"]["code"], "bad_request", "{raw}");
        assert_eq!(v["error"]["field"], field, "{raw}");
        let text = v.to_string();
        assert!(
            !text.contains("surprise") && !text.contains("<b>"),
            "{text}"
        );
    }
}

fn origin_headers(origin: Option<&str>, pre: Option<&str>) -> HeaderMap {
    let mut h = HeaderMap::new();
    if let Some(o) = origin {
        h.insert("origin", o.parse().unwrap());
    }
    if let Some(p) = pre {
        h.insert("cookie", format!("{}={p}", cookie::PRE).parse().unwrap());
    }
    h
}

#[tokio::test]
async fn guard_refuses_missing_origin_and_bad_token_identically() {
    let front = Front::new();
    let realm = front.realm().await;
    let mac = front.state.mac();
    let pre = cookie::new_secret().unwrap();
    let good = form_token(&front, FormPurpose::CeremonyStart, &pre);
    let origin = format!("https://{AUTH}");
    let ok = origin_headers(Some(&origin), Some(&pre));
    assert!(guard(
        mac,
        &realm,
        &ok,
        FormPurpose::CeremonyStart,
        Some(&pre),
        &good
    )
    .is_ok());
    let mut bodies = Vec::new();
    for (headers, purpose, bound, token) in [
        (
            origin_headers(None, Some(&pre)),
            FormPurpose::CeremonyStart,
            Some(pre.as_str()),
            good.as_str(),
        ),
        (
            origin_headers(Some("https://evil.example"), Some(&pre)),
            FormPurpose::CeremonyStart,
            Some(&pre),
            &good,
        ),
        (ok.clone(), FormPurpose::CeremonyStart, Some(&pre), "1.bad"),
        (ok.clone(), FormPurpose::CeremonyFinish, Some(&pre), &good),
        (ok.clone(), FormPurpose::CeremonyStart, None, &good),
        (ok.clone(), FormPurpose::CeremonyStart, Some("other"), &good),
    ] {
        let r = guard(mac, &realm, &headers, purpose, bound, token).unwrap_err();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        bodies.push(body(r).await);
    }
    assert!(bodies.windows(2).all(|w| w[0] == w[1]), "{bodies:?}");
    let v: Value = serde_json::from_str(&bodies[0]).unwrap();
    assert_eq!(v["error"]["code"], "forbidden");
    assert_eq!(v["error"]["field"], Value::Null);
}

/// Method, path, content type, body, expected status and expected field.
type Case<'a> = (
    &'a str,
    &'a str,
    Option<&'a str>,
    String,
    StatusCode,
    Option<&'a str>,
);

/// A request to the probe endpoint with a live pre cookie, `Origin` and the given parts.
fn raw(method: &str, path: &str, content_type: Option<&str>, b: Body, pre: &str) -> Request<Body> {
    let mut r = proxied(method, path, AUTH)
        .header("origin", format!("https://{AUTH}"))
        .header("cookie", format!("{}={pre}", cookie::PRE));
    if let Some(ct) = content_type {
        r = r.header("content-type", ct);
    }
    r.body(b).unwrap()
}

#[tokio::test]
async fn malformed_bodies_and_methods_refused_cleanly() {
    let front = Front::new();
    let app = front.browser().app_for_test();
    let pre = cookie::new_secret().unwrap();
    let token = form_token(&front, FormPurpose::CeremonyStart, &pre);
    let start = "/r/shop/probe/start";
    let json_ct = Some("application/json");
    let big = format!(
        r#"{{"token":"{token}","state":"{}"}}"#,
        "a".repeat(70 * 1024)
    );
    let cases: Vec<Case> = vec![
        (
            "POST",
            start,
            json_ct,
            "not json".into(),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            "POST",
            start,
            json_ct,
            r#"{"token":5,"state":"s"}"#.into(),
            StatusCode::BAD_REQUEST,
            Some("token"),
        ),
        (
            "POST",
            start,
            json_ct,
            format!(r#"{{"token":"{token}","state":"s","x":1}}"#),
            StatusCode::BAD_REQUEST,
            None,
        ),
        (
            "POST",
            start,
            json_ct,
            big,
            StatusCode::PAYLOAD_TOO_LARGE,
            None,
        ),
        (
            "POST",
            start,
            Some("application/x-www-form-urlencoded"),
            "token=a".into(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            None,
        ),
        (
            "POST",
            start,
            None,
            String::new(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            None,
        ),
        (
            "PUT",
            start,
            json_ct,
            "{}".into(),
            StatusCode::METHOD_NOT_ALLOWED,
            None,
        ),
    ];
    for (method, path, ct, b, want, field) in cases {
        let resp = app
            .clone()
            .oneshot(raw(method, path, ct, Body::from(b), &pre))
            .await
            .unwrap();
        assert_eq!(resp.status(), want, "{method} {ct:?}");
        if want == StatusCode::METHOD_NOT_ALLOWED {
            assert_eq!(resp.headers()["allow"], "POST");
        }
        assert_eq!(resp.headers()["content-type"], "application/json");
        let v: Value = serde_json::from_str(&body(resp).await).unwrap();
        assert_eq!(v["error"]["code"], "bad_request", "{method} {ct:?}");
        assert_eq!(v["error"]["field"], field.map_or(Value::Null, |f| json!(f)));
    }
    // A browser navigating to a POST-only route gets the error page.
    for method in ["GET", "HEAD"] {
        let resp = app
            .clone()
            .oneshot(raw(method, start, None, Body::empty(), &pre))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert_eq!(resp.headers()["allow"], "POST");
        assert!(resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html"));
        if method == "GET" {
            assert!(body(resp).await.contains("data-page=\"error\""));
        }
    }
    // The wrong host is still refused by the realm layer, before any method check.
    let resp = app
        .clone()
        .oneshot(
            proxied("GET", start, "other.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let events: Vec<_> = front
        .cap
        .lines()
        .iter()
        .map(|l| l["event"].clone())
        .collect();
    assert!(
        events
            .iter()
            .all(|e| e != "wiring_bug" && e != "request_rejected"),
        "{events:?}"
    );
    assert_eq!(front.query_i64("SELECT COUNT(*) FROM ceremonies"), 0);
}
