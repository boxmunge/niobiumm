//! `GET /authorize` refusals over HTTP: a branded page before the client and
//! redirect URI validate, an error redirect carrying `state` and `iss` after.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::params_tests::{base, plus, query, with};
use crate::ceremony::harness::Front;
use crate::oidc::harness::app_client;
use axum::http::{HeaderMap, StatusCode};
use nbm_types::ClientId;

const CB: &str = "https://shop.example.com/auth/callback";
const ISS: &str = "&iss=https%3A%2F%2Fauth.example.com%2Fr%2Fshop";
const GATE_CLIENT: &str = "cl_01jf0000000000000000000003";
type Pairs = Vec<(String, String)>;

const MALFORMED: &str = "The sign-in request is malformed: ";

struct Shop {
    front: Front,
    client: ClientId,
}

fn shop(label: &str) -> Shop {
    let front = Front::new();
    let (client, _) = app_client(&front, label, CB);
    Shop { front, client }
}

impl Shop {
    fn base(&self) -> Vec<(String, String)> {
        base(&self.client.to_string(), CB)
    }

    async fn raw(&self, q: &str) -> (StatusCode, String, HeaderMap) {
        self.front
            .browser()
            .get(&format!("/r/shop/authorize?{q}"))
            .await
    }

    async fn get(&self, pairs: &[(String, String)]) -> (StatusCode, String, HeaderMap) {
        self.raw(&query(pairs)).await
    }

    /// The query must draw the broken-redirect (or unknown-client) page: `400`, HTML, and no
    /// `Location`. Returns the body.
    async fn page(&self, pairs: &[(String, String)], what: &str) -> String {
        let (s, body, h) = self.get(pairs).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{what}");
        assert!(h.get("location").is_none(), "{what}: never redirects");
        assert!(body.contains("data-page=\"authorize-broken\""), "{what}");
        body
    }

    /// The query must draw an error redirect to the registered URI: returns its decoded query
    /// pairs after checking the `Location` shape.
    async fn redirect(&self, pairs: &[(String, String)], what: &str) -> Vec<(String, String)> {
        let (s, body, h) = self.get(pairs).await;
        assert_eq!(s, StatusCode::FOUND, "{what}");
        assert!(body.is_empty(), "{what}: nothing is reflected into a body");
        let loc = h["location"].to_str().unwrap();
        assert!(loc.starts_with(&format!("{CB}?")), "{what}: {loc}");
        assert!(loc.ends_with(ISS), "{what}: {loc}");
        let q = loc.split_once('?').unwrap().1;
        form_urlencoded::parse(q.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    }

    async fn error(
        &self,
        pairs: &[(String, String)],
        code: &str,
        what: &str,
    ) -> Vec<(String, String)> {
        let got = self.redirect(pairs, what).await;
        assert_eq!(value(&got, "error"), Some(code), "{what}");
        got
    }
}

fn value<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let mut hits = pairs.iter().filter(|(k, _)| k == name);
    let v = hits.next().map(|(_, v)| v.as_str());
    assert!(hits.next().is_none(), "{name} appears more than once");
    v
}

fn names(pairs: &[(String, String)]) -> Vec<&str> {
    pairs.iter().map(|(k, _)| k.as_str()).collect()
}

#[tokio::test]
async fn base_query_is_not_refused() {
    let s = shop("shop-app");
    let (status, _, h) = s.get(&s.base()).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        h["location"], "/r/shop/sign-in",
        "an anonymous request signs in"
    );
}

#[tokio::test]
async fn r06_plain_or_missing_pkce_refused_in_isolation() {
    let s = shop("shop-app");
    let (short, long) = ("a".repeat(42), "a".repeat(44));
    let not_b64 = format!("{short}+");
    let cases = [
        ("code_challenge_method", Some("plain")),
        ("code_challenge_method", None),
        ("code_challenge", None),
        ("code_challenge", Some(short.as_str())),
        ("code_challenge", Some(long.as_str())),
        ("code_challenge", Some(not_b64.as_str())),
    ];
    for (name, v) in cases {
        let what = format!("{name}={v:?}");
        let got = s
            .error(&with(s.base(), name, v), "invalid_request", &what)
            .await;
        assert_eq!(value(&got, "state"), Some("st"), "{what}");
        assert_eq!(
            value(&got, "error_description").unwrap(),
            format!("{MALFORMED}{name} is missing, repeated or invalid.")
        );
        assert_eq!(names(&got), ["error", "error_description", "state", "iss"]);
    }
}

#[tokio::test]
async fn r15_redirect_variants_never_redirect() {
    let s = shop("shop-app");
    for v in [
        "//evil.example/cb",
        "\\\\evil.example",
        "https:evil.example/cb",
        "/\\evil.example",
    ] {
        s.page(&with(s.base(), "redirect_uri", Some(v)), v).await;
    }
}

#[tokio::test]
async fn r17_redirect_match_is_exact() {
    let s = shop("shop-app");
    let cases = [
        "https://shop.example.com/auth/callback/",
        "https://SHOP.example.com/auth/callback",
        "https://shop.example.com/auth%2Fcallback",
        "https://shop.example.com/auth/callback?x=1",
        "https://shop.example.com/auth/callback#f",
        "https://shop.example.com/auth/call",
        "https://shop.example.com/auth/callbackx",
    ];
    for v in cases {
        s.page(&with(s.base(), "redirect_uri", Some(v)), v).await;
    }
    // Missing, repeated and over-long are the page too.
    s.page(&with(s.base(), "redirect_uri", None), "missing")
        .await;
    s.page(&plus(s.base(), "redirect_uri", CB), "repeated")
        .await;
    let long = format!("{CB}{}", "a".repeat(2_049));
    s.page(&with(s.base(), "redirect_uri", Some(&long)), "long")
        .await;
}

#[tokio::test]
async fn unknown_or_gate_client_is_a_page() {
    let s = shop("shop-app");
    let cases: Vec<(&str, Vec<(String, String)>)> = vec![
        (
            "unknown",
            with(s.base(), "client_id", Some("cl_01jf00000000000000000000zz")),
        ),
        ("malformed", with(s.base(), "client_id", Some("shop"))),
        ("gate", with(s.base(), "client_id", Some(GATE_CLIENT))),
        ("missing", with(s.base(), "client_id", None)),
        (
            "repeated",
            plus(s.base(), "client_id", &s.client.to_string()),
        ),
        (
            "long",
            with(s.base(), "client_id", Some(&"c".repeat(2_049))),
        ),
    ];
    for (what, pairs) in cases {
        let body = s.page(&pairs, what).await;
        assert!(
            body.contains("unknown app"),
            "{what}: the unknown-client copy"
        );
        assert!(!body.contains("evil"), "{what}");
    }
    // An unknown client with a bad redirect is still the unknown-client page.
    let pairs = with(
        with(s.base(), "client_id", Some(GATE_CLIENT)),
        "redirect_uri",
        Some("https://evil.example/cb"),
    );
    let body = s.page(&pairs, "gate + bad redirect").await;
    assert!(body.contains("unknown app"));
}

#[tokio::test]
async fn post_client_errors_redirect_with_state_and_iss() {
    let s = shop("shop-app");
    let b = || s.base();
    let cases: Vec<(&str, Pairs, &str)> = vec![
        (
            "response_type=token",
            with(b(), "response_type", Some("token")),
            "unsupported_response_type",
        ),
        (
            "no response_type",
            with(b(), "response_type", None),
            "invalid_request",
        ),
        (
            "no openid",
            with(b(), "scope", Some("profile email")),
            "invalid_scope",
        ),
        ("no scope", with(b(), "scope", None), "invalid_request"),
        (
            "request",
            with(b(), "request", Some("x")),
            "invalid_request",
        ),
        (
            "request_uri",
            with(b(), "request_uri", Some("x")),
            "invalid_request",
        ),
        ("claims", with(b(), "claims", Some("x")), "invalid_request"),
        (
            "registration",
            with(b(), "registration", Some("x")),
            "invalid_request",
        ),
        (
            "response_mode",
            with(b(), "response_mode", Some("fragment")),
            "invalid_request",
        ),
        (
            "prompt=consent",
            with(b(), "prompt", Some("consent")),
            "invalid_request",
        ),
        (
            "prompt=none login",
            with(b(), "prompt", Some("none login")),
            "invalid_request",
        ),
        (
            "max_age=-1",
            with(b(), "max_age", Some("-1")),
            "invalid_request",
        ),
        (
            "max_age=abc",
            with(b(), "max_age", Some("abc")),
            "invalid_request",
        ),
        (
            "max_age=+5",
            with(b(), "max_age", Some("+5")),
            "invalid_request",
        ),
        (
            "repeated scope",
            plus(b(), "scope", "openid"),
            "invalid_request",
        ),
        (
            "repeated nonce",
            plus(b(), "nonce", "n1"),
            "invalid_request",
        ),
        (
            "long nonce",
            with(b(), "nonce", Some(&"n".repeat(513))),
            "invalid_request",
        ),
        (
            "long scope",
            with(b(), "scope", Some(&format!("openid {}", "x".repeat(2_048)))),
            "invalid_request",
        ),
    ];
    for (what, pairs, code) in cases {
        let got = s.error(&pairs, code, what).await;
        assert_eq!(value(&got, "state"), Some("st"), "{what}");
        assert!(value(&got, "error_description").is_some(), "{what}");
    }
    let got = s
        .error(
            &with(b(), "response_type", Some("token")),
            "unsupported_response_type",
            "rt",
        )
        .await;
    assert_eq!(
        value(&got, "error_description"),
        Some("Only response_type=code is supported.")
    );
    let got = s
        .error(
            &with(b(), "scope", Some("profile")),
            "invalid_scope",
            "scope",
        )
        .await;
    assert_eq!(
        value(&got, "error_description"),
        Some("The scope must include openid.")
    );
    // A non-UTF-8 value of a parameter other than client_id and redirect_uri.
    let (st, _, h) = s.raw(&format!("{}&max_age=%FF", query(&b()))).await;
    assert_eq!(st, StatusCode::FOUND);
    assert!(h["location"]
        .to_str()
        .unwrap()
        .contains("error=invalid_request"));
}

#[tokio::test]
async fn hostile_state_never_breaks_redirect() {
    let s = shop("shop-app");
    for state in [
        "a&b=c",
        "x#frag",
        "line\nbreak\r\n",
        "\"><script>alert(1)</script>",
        "100% + sure?&iss=https://evil.example",
        "ünïcödé",
    ] {
        // Valid client, redirect and state, one other error: state round-trips exactly.
        let pairs = with(
            with(s.base(), "state", Some(state)),
            "response_type",
            Some("token"),
        );
        let got = s.error(&pairs, "unsupported_response_type", state).await;
        assert_eq!(value(&got, "state"), Some(state), "{state:?}");
        assert_eq!(value(&got, "iss"), Some("https://auth.example.com/r/shop"));
    }
    // A repeated or over-long state is itself the error, and is never echoed.
    let cases = [
        ("repeated", plus(s.base(), "state", "two")),
        ("513", with(s.base(), "state", Some(&"s".repeat(513)))),
        (
            "600 hostile",
            with(s.base(), "state", Some(&"&#\n\"><".repeat(100))),
        ),
    ];
    for (what, pairs) in cases {
        let got = s.error(&pairs, "invalid_request", what).await;
        assert!(value(&got, "state").is_none(), "{what}");
        assert_eq!(names(&got), ["error", "error_description", "iss"], "{what}");
        assert_eq!(
            value(&got, "error_description").unwrap(),
            format!("{MALFORMED}state is missing, repeated or invalid.")
        );
    }
    // A non-UTF-8 state is refused without echo too.
    let q = query(&with(s.base(), "state", None));
    let (st, _, h) = s.raw(&format!("{q}&state=%FF")).await;
    assert_eq!(st, StatusCode::FOUND);
    let loc = h["location"].to_str().unwrap();
    assert!(!loc.contains("state="), "{loc}");
}

#[tokio::test]
async fn broken_page_escapes_label() {
    let s = shop("a-b");
    let evil = "https://evil.example/cb?<b>x</b>";
    let body = s
        .page(&with(s.base(), "redirect_uri", Some(evil)), "evil")
        .await;
    assert!(
        body.contains(
            "This app&#39;s sign-in link is broken (unknown redirect address). \
             Tell whoever runs a-b."
        ),
        "{body}"
    );
    assert!(
        !body.contains("evil.example"),
        "the raw redirect_uri never appears"
    );
    assert!(
        !body.contains("<b>x"),
        "nothing request-derived is reflected"
    );
    assert!(
        !body.contains(&s.client.to_string()),
        "the client id is not echoed"
    );
}
