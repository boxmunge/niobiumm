//! Gate sign-out (contract §5; R29): GET confirms and writes nothing, POST acts.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use crate::ceremony::harness::Browser;
use crate::cookies::{BoundCookie, FormPurpose, FormToken};
use crate::gate::fixture::{assert_page, marker, Gated, Got, CLEARED, SITE, STAGING};
use crate::http::test_env::{body, TOKEN};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use nbm_types::Clock;
use tower::ServiceExt;

const PATH: &str = "/__boxmunge/gate/signout";
const OK_ORIGIN: &str = "https://site.example.com";

/// A browser request to protected host `host`, with `Origin` and a form body when given.
async fn send(
    g: &Gated,
    method: &str,
    host: &str,
    target: &str,
    cookie: Option<&str>,
    post: Option<(Option<&str>, &str)>,
) -> Got {
    let mut b = Request::builder()
        .method(method)
        .uri(target)
        .header("host", host)
        .header("x-idp-proxy", TOKEN)
        .header("x-forwarded-for", "192.0.2.10")
        .header("x-forwarded-proto", "https");
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    let mut data = String::new();
    if let Some((origin, form)) = post {
        b = b.header("content-type", "application/x-www-form-urlencoded");
        if let Some(o) = origin {
            b = b.header("origin", o);
        }
        data = form.to_owned();
    }
    let resp =
        g.s.app
            .clone()
            .oneshot(b.body(Body::from(data)).unwrap())
            .await
            .unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    (status, headers, body(resp).await)
}

fn jar(value: &str) -> String {
    format!("__Host-bm-gate={value}")
}

async fn get(g: &Gated, target: &str, cookie: Option<&str>) -> Got {
    send(g, "GET", SITE, target, cookie, None).await
}

/// The confirmation page's form token for gate cookie `value`.
async fn token(g: &Gated, value: &str) -> String {
    let got = get(g, PATH, Some(&jar(value))).await;
    assert_eq!(marker(&got), Some("gate-signout-confirm"), "{}", got.2);
    got.2
        .split_once("name=\"form_token\" value=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}

async fn post(g: &Gated, cookie: Option<&str>, origin: Option<&str>, form: &str) -> Got {
    send(g, "POST", SITE, PATH, cookie, Some((origin, form))).await
}

fn form(token: &str) -> String {
    format!("form_token={token}")
}

fn session_ended(g: &Gated) -> bool {
    g.s.front
        .query_i64("SELECT count(*) FROM sessions WHERE ended_at IS NOT NULL")
        > 0
}

#[tokio::test]
async fn signout_get_shows_confirm_and_writes_nothing() {
    let g = Gated::new().await;
    let value = g.seed_gate(SITE).await;
    let before = g.snapshot();
    let got = get(&g, PATH, Some(&jar(&value))).await;
    assert_eq!(got.0, StatusCode::OK, "{}", got.2);
    assert_eq!(marker(&got), Some("gate-signout-confirm"), "{}", got.2);
    assert_eq!(got.1["referrer-policy"], "same-origin");
    let csp = got.1["content-security-policy"].to_str().unwrap();
    // The 303 to `/` is followed by the proxy's check, which redirects to the auth host, and
    // `form-action` covers every hop: both origins are allowed, and no others.
    assert!(
        csp.contains("form-action 'self' https://auth.example.com;"),
        "{csp}"
    );
    assert!(
        csp.contains("img-src 'self' data: https://auth.example.com"),
        "{csp}"
    );
    assert!(got.1.get("set-cookie").is_none());
    assert!(!got.2.contains("<script"), "no script on the page");
    assert!(got.2.contains("<form method=\"post\""), "{}", got.2);
    assert_eq!(g.snapshot(), before);
}

#[tokio::test]
async fn signout_get_without_session_shows_notice() {
    let g = Gated::new().await;
    let staging = g.seed_gate(STAGING).await;
    let malformed = "x".repeat(10);
    let before = g.snapshot();
    for (what, cookie) in [
        ("no cookie", None),
        ("malformed", Some(jar(&malformed))),
        ("a staging row's cookie", Some(jar(&staging))),
    ] {
        let got = get(&g, PATH, cookie.as_deref()).await;
        assert_eq!(got.0, StatusCode::OK, "{what}: {}", got.2);
        assert_eq!(marker(&got), Some("gate-signout-none"), "{what}");
        assert!(got.2.contains("<a href=\"/\">"), "{what}: {}", got.2);
        assert!(got.1.get("set-cookie").is_none(), "{what}");
        assert!(!got.2.contains("form_token"), "{what}");
    }
    assert_eq!(g.snapshot(), before);
}

#[tokio::test]
async fn r29_cross_site_get_does_nothing() {
    let g = Gated::new().await;
    let value = g.seed_gate(SITE).await;
    let t = token(&g, &value).await;
    let before = g.snapshot();
    for q in ["?x=1", &format!("?form_token={t}"), "?a=1&a=2&form_token="] {
        let got = get(&g, &format!("{PATH}{q}"), Some(&jar(&value))).await;
        assert_eq!(got.0, StatusCode::OK, "{q}");
        assert_eq!(marker(&got), Some("gate-signout-confirm"), "{q}");
        assert!(got.1.get("set-cookie").is_none(), "{q}");
    }
    assert_eq!(g.snapshot(), before);
    assert_eq!(g.gate_rows(), 1);
    assert!(!session_ended(&g));
}

#[tokio::test]
async fn r29_cross_site_post_does_nothing() {
    let g = Gated::new().await;
    let value = g.seed_gate(SITE).await;
    let c = jar(&value);
    let t = token(&g, &value).await;

    // A token bound to another gate cookie.
    let other_browser: Browser = g.member(2).await;
    let other = g.seed_gate_for(&other_browser, SITE).await;
    let other_token = token(&g, &other).await;

    // A token of another purpose, bound to this cookie.
    let realm = g.s.front.realm().await;
    let end_session = FormToken::issue(
        g.s.front.state.mac(),
        FormPurpose::EndSession,
        &realm.realm_id,
        BoundCookie::new(&value).unwrap(),
        g.s.front.clock.now(),
    );
    let before = g.snapshot();
    let good = form(&t);
    let ok = Some(OK_ORIGIN);
    let cases: Vec<(&str, Option<&str>, String)> = vec![
        ("no origin", None, good.clone()),
        ("evil origin", Some("https://evil.example"), good.clone()),
        ("null origin", Some("null"), good.clone()),
        (
            "staging origin",
            Some("https://staging.site.example.com"),
            good.clone(),
        ),
        ("no token", ok, String::new()),
        ("empty token", ok, "form_token=".into()),
        ("duplicated token", ok, format!("{good}&{good}")),
        ("another cookie's token", ok, form(&other_token)),
        ("an end-session token", ok, form(&end_session)),
    ];
    for (what, origin, data) in &cases {
        let got = post(&g, Some(&c), *origin, data).await;
        assert_page(&got, StatusCode::FORBIDDEN, "error");
        assert!(got.1.get("set-cookie").is_none(), "{what}");
        assert_eq!(g.snapshot(), before, "{what} changed the store");
    }
    // No gate cookie at all.
    let got = post(&g, None, ok, &good).await;
    assert_page(&got, StatusCode::FORBIDDEN, "error");

    // An expired token.
    g.s.front.clock.advance(601);
    let got = post(&g, Some(&c), ok, &good).await;
    assert_page(&got, StatusCode::FORBIDDEN, "error");
    assert_eq!(g.snapshot(), before, "an expired token changed the store");
    assert_eq!(g.gate_rows(), 2);
    assert!(!session_ended(&g));
}

#[tokio::test]
async fn signout_post_with_another_hosts_cookie_leaves_that_row() {
    let g = Gated::new().await;
    let _site = g.seed_gate(SITE).await;
    let staging = g.seed_gate(STAGING).await;
    // A valid form token for the staging cookie, as its own host's page would issue it.
    let realm = g.s.front.realm().await;
    let t = FormToken::issue(
        g.s.front.state.mac(),
        FormPurpose::GateSignout,
        &realm.realm_id,
        BoundCookie::new(&staging).unwrap(),
        g.s.front.clock.now(),
    );
    let before = g.snapshot();
    let got = post(&g, Some(&jar(&staging)), Some(OK_ORIGIN), &form(&t)).await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{}", got.2);
    assert_eq!(g.gate_rows(), 2, "the staging row is untouched");
    assert_eq!(g.snapshot(), before, "nothing was written");
    assert!(!session_ended(&g));
    // The staging host still honours its cookie.
    let on_staging = send(&g, "GET", STAGING, PATH, Some(&jar(&staging)), None).await;
    assert_eq!(marker(&on_staging), Some("gate-signout-confirm"));
}

#[tokio::test]
async fn signout_post_ends_realm_session() {
    let mut g = Gated::new().await;
    let value = g.seed_gate(SITE).await;
    let _staging = g.seed_gate(STAGING).await;
    let bound = g.s.code("openid").await;
    let (s, v, _) = g.s.exchange(&bound).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let offline = g.s.code("openid offline_access").await;
    let (s, v, _) = g.s.exchange(&offline).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let t = token(&g, &value).await;
    let f = &g.s.front;
    let outbox = f.query_i64("SELECT count(*) FROM journal_outbox");

    let got = post(&g, Some(&jar(&value)), Some(OK_ORIGIN), &form(&t)).await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{}", got.2);
    assert_eq!(got.1["location"], "/");
    assert_eq!(got.1["cache-control"], "no-store");
    let cookies: Vec<_> = got.1.get_all("set-cookie").iter().collect();
    assert_eq!(cookies, [CLEARED], "{cookies:?}");

    assert_eq!(f.sql_text("SELECT end_reason FROM sessions"), "signed_out");
    assert_eq!(g.gate_rows(), 0, "both gate rows are gone");
    let live = |offline: i64| {
        f.query_i64(&format!(
            "SELECT count(*) FROM families WHERE offline = {offline} AND revoked_at IS NULL"
        ))
    };
    assert_eq!(live(0), 0, "the session-bound family ended");
    assert_eq!(live(1), 1, "the offline family survives");
    let audited = "SELECT count(*) FROM audit WHERE event = 'session.ended'";
    assert_eq!(f.query_i64(audited), 1);
    assert_eq!(
        f.sql_text("SELECT actor_kind FROM audit WHERE event = 'session.ended'"),
        "user"
    );
    assert_eq!(
        f.query_i64("SELECT count(*) FROM journal_outbox"),
        outbox + 1
    );
    assert!(!g.log_text().contains(&value), "the cookie was logged");

    // The gate cookie now opens nothing.
    let again = get(&g, PATH, Some(&jar(&value))).await;
    assert_eq!(marker(&again), Some("gate-signout-none"));
}

#[tokio::test]
async fn signout_post_with_stale_session_clears_cookie() {
    let g = Gated::new().await;
    let value = g.seed_gate(SITE).await;
    let t = token(&g, &value).await;
    g.s.front.sql("DELETE FROM gate_sessions");
    let before = g.snapshot();
    let got = post(&g, Some(&jar(&value)), Some(OK_ORIGIN), &form(&t)).await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{}", got.2);
    assert_eq!(got.1["location"], "/");
    let cookies: Vec<_> = got.1.get_all("set-cookie").iter().collect();
    assert_eq!(cookies, [CLEARED]);
    assert_eq!(g.snapshot(), before, "nothing was written or staged");
    assert!(!session_ended(&g));
}
