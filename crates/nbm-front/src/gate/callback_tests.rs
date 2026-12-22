//! The gate callback (contract §5.3). Every
//! flow follows real redirects: the check, then `/authorize` (silent sign-on), then here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use crate::gate::fixture::{assert_page, forwarded, set_cookies, Gated, Got, SITE, STAGING};
use crate::http::test_env::{body, TOKEN};
use crate::oidc::shop::{CB, CHALLENGE};
use crate::session::cookie::hash;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use nbm_store::{write_registry, Registry, RegistryState};
use nbm_types::Clock;
use tower::ServiceExt;

const ATTRS: &str = "Secure; HttpOnly; SameSite=Lax; Path=/";
const TXN_CLEARED: &str = "__Host-bm-gate-txn=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0";
const ISS: &str = "https://auth.example.com/r/shop";

/// One gate sign-in in flight: the transaction cookie and the authorize URL's parameters.
struct Started {
    txn: String,
    authorize: String,
    state: String,
    nonce: String,
}

fn param(url: &str, key: &str) -> String {
    let query = url.split_once('?').unwrap().1;
    form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == key)
        .unwrap()
        .1
        .into_owned()
}

/// A navigation on `host` at `uri` with no gate cookie: the check's sign-in redirect.
async fn start(g: &Gated, host: &str, uri: &str) -> Started {
    let mut h = forwarded(host, "GET", uri);
    h.push(("sec-fetch-mode".into(), "navigate".into()));
    let got = g.raw("GET", "/gate/check?route=web", &h).await;
    assert_eq!(got.0, StatusCode::FOUND, "{}", got.2);
    let loc = got.1["location"].to_str().unwrap();
    let txn = set_cookies(&got)[0]
        .strip_prefix("__Host-bm-gate-txn=")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    Started {
        txn,
        authorize: loc.strip_prefix("https://auth.example.com").unwrap().into(),
        state: param(loc, "state"),
        nonce: param(loc, "nonce"),
    }
}

/// The signed-in browser at `/authorize`: the callback path and query it is sent to.
async fn authorize(g: &mut Gated, path: &str, host: &str) -> String {
    let (s, text, h) = g.s.b.get(path).await;
    assert_eq!(s, StatusCode::FOUND, "{text}");
    let loc = h["location"].to_str().unwrap();
    let back = loc.strip_prefix(&format!("https://{host}")).unwrap();
    assert!(back.starts_with("/__boxmunge/gate/callback?"), "{back}");
    back.to_owned()
}

/// A browser request to `host` (a protected host) carrying `cookie`.
async fn site_get(g: &Gated, host: &str, target: &str, cookie: Option<&str>) -> Got {
    let mut b = Request::builder()
        .method("GET")
        .uri(target)
        .header("host", host)
        .header("x-idp-proxy", TOKEN)
        .header("x-forwarded-for", "192.0.2.10")
        .header("x-forwarded-proto", "https");
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    let resp =
        g.s.app
            .clone()
            .oneshot(b.body(Body::empty()).unwrap())
            .await
            .unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    (status, headers, body(resp).await)
}

async fn callback(g: &Gated, host: &str, target: &str, txn: Option<&str>) -> Got {
    let cookie = txn.map(|t| format!("__Host-bm-gate-txn={t}"));
    site_get(g, host, target, cookie.as_deref()).await
}

/// `target` with `key` replaced by `value` (or dropped when `None`).
fn with(target: &str, key: &str, value: Option<&str>) -> String {
    let (path, query) = target.split_once('?').unwrap();
    let mut q = form_urlencoded::Serializer::new(String::new());
    for (k, v) in form_urlencoded::parse(query.as_bytes()) {
        if k == key {
            if let Some(v) = value {
                q.append_pair(&k, v);
            }
        } else {
            q.append_pair(&k, &v);
        }
    }
    format!("{path}?{}", q.finish())
}

fn codes(g: &Gated) -> i64 {
    g.s.front.query_i64("SELECT count(*) FROM codes")
}

/// The failure page: `400`, "Try again" to `/`, the transaction cleared, nothing set.
fn assert_failed(got: &Got, what: &str) {
    assert_page(got, StatusCode::BAD_REQUEST, "gate-failed");
    assert!(
        got.2.contains("<a href=\"/\">Try again</a>"),
        "{what}: {}",
        got.2
    );
    assert!(got.2.contains("Sign-in didn"), "{what}");
    assert_eq!(set_cookies(got), [TXN_CLEARED], "{what}");
}

/// The failure page for a valid txn whose `state` is not this callback's:
/// the transaction is left alone.
fn assert_refused_kept(got: &Got, what: &str) {
    assert_page(got, StatusCode::BAD_REQUEST, "gate-failed");
    assert!(got.2.contains("<a href=\"/\">Try again</a>"), "{what}");
    assert!(got.1.get("set-cookie").is_none(), "{what}: the txn is kept");
}

/// A full sign-in on `host`; returns the gate cookie value.
async fn sign_in(g: &mut Gated, host: &str, uri: &str) -> String {
    let st = start(g, host, uri).await;
    let target = authorize(g, &st.authorize, host).await;
    let got = callback(g, host, &target, Some(&st.txn)).await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{}", got.2);
    set_cookies(&got)[0]
        .strip_prefix("__Host-bm-gate=")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn callback_creates_session_bound_to_host_realm_session() {
    let mut g = Gated::new().await;
    let st = start(&g, SITE, "/docs?x=1").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    assert_eq!(param(&target, "iss"), ISS);
    let f = &g.s.front;
    let session = hash(g.s.b.jar.get("__Host-nbm-s-shop").unwrap());
    let now = f.clock.now();
    let got = callback(&g, SITE, &target, Some(&st.txn)).await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{}", got.2);
    assert_eq!(got.1["location"], "/docs?x=1");
    assert_eq!(got.1["cache-control"], "no-store");

    let cookies = set_cookies(&got);
    assert_eq!(cookies.len(), 2, "{cookies:?}");
    let value = cookies[0]
        .strip_prefix("__Host-bm-gate=")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let absolute = f.query_i64("SELECT absolute_expires_at FROM sessions");
    assert_eq!(
        cookies[0],
        format!(
            "__Host-bm-gate={value}; {ATTRS}; Max-Age={}",
            absolute - now
        )
    );
    assert_eq!(cookies[1], TXN_CLEARED);

    assert_eq!(g.gate_rows(), 1);
    assert_eq!(f.sql_text("SELECT host FROM gate_sessions"), SITE);
    assert_eq!(
        f.sql_blobs("SELECT session_hash FROM gate_sessions"),
        [session.to_vec()]
    );
    assert_eq!(
        f.sql_blobs("SELECT cookie_hash FROM gate_sessions"),
        [hash(&value).to_vec()]
    );
    assert_eq!(f.query_i64("SELECT created_at FROM gate_sessions"), now);
    // The code is spent, and no family or token exists.
    assert_eq!(codes(&g), 0);
    assert_eq!(f.query_i64("SELECT count(*) FROM families"), 0);

    let next = g
        .check(
            SITE,
            "web",
            Some(&value),
            crate::gate::check::Nav::Navigation,
        )
        .await;
    assert_eq!(next.0, StatusCode::OK, "{}", next.2);
}

#[tokio::test]
async fn callback_refusals_set_no_session() {
    let mut g = Gated::new().await;

    // No transaction cookie.
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    assert_failed(&callback(&g, SITE, &target, None).await, "no txn");

    // A transaction sealed for the staging host, replayed at the site.
    let st = start(&g, STAGING, "/").await;
    let target = authorize(&mut g, &st.authorize, STAGING).await;
    assert_failed(
        &callback(&g, SITE, &target, Some(&st.txn)).await,
        "staging txn",
    );

    // A transaction 601 s old.
    let st = start(&g, SITE, "/").await;
    g.s.front.clock.advance(601);
    let target = authorize(&mut g, &st.authorize, SITE).await;
    let before = codes(&g);
    assert_failed(&callback(&g, SITE, &target, Some(&st.txn)).await, "old txn");
    assert_eq!(
        codes(&g),
        before,
        "the txn is checked before the code is taken"
    );

    // Wrong state, wrong iss, no code, an authorize error.
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    let wrong_state = "A".repeat(22);
    for (what, t) in [
        ("no state", with(&target, "state", None)),
        ("state", with(&target, "state", Some(&wrong_state))),
    ] {
        assert_refused_kept(&callback(&g, SITE, &t, Some(&st.txn)).await, what);
    }
    for (what, t) in [
        (
            "iss",
            with(&target, "iss", Some("https://auth.example.com/r/club")),
        ),
        ("no iss", with(&target, "iss", None)),
        ("code", with(&target, "code", None)),
        ("repeated", format!("{target}&state={}", st.state)),
        ("error", format!("{target}&error=access_denied")),
    ] {
        assert_failed(&callback(&g, SITE, &t, Some(&st.txn)).await, what);
    }
    let denied = format!(
        "/__boxmunge/gate/callback?error=access_denied&state={}&iss={ISS}",
        st.state
    );
    assert_failed(&callback(&g, SITE, &denied, Some(&st.txn)).await, "denied");

    // A code issued to the app client, with the transaction's own state.
    let st = start(&g, SITE, "/").await;
    let app = format!(
        "/r/shop/authorize?response_type=code&client_id={}&redirect_uri={CB}&scope=openid\
         &state={}&nonce={}&code_challenge={CHALLENGE}&code_challenge_method=S256",
        g.s.client, st.state, st.nonce
    );
    let (s, _, h) = g.s.b.get(&app).await;
    assert_eq!(s, StatusCode::FOUND);
    let code = param(h["location"].to_str().unwrap(), "code");
    let t = format!(
        "/__boxmunge/gate/callback?code={code}&state={}&iss={ISS}",
        st.state
    );
    assert_failed(&callback(&g, SITE, &t, Some(&st.txn)).await, "app code");

    // PKCE: the second sign-in's code with the first's transaction and state.
    let first = start(&g, SITE, "/").await;
    let second = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &second.authorize, SITE).await;
    let t = with(&target, "state", Some(&first.state));
    assert_failed(&callback(&g, SITE, &t, Some(&first.txn)).await, "pkce");

    // A nonce that differs from the transaction's (a forged code row).
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    g.s.front.sql("UPDATE codes SET nonce = 'forged'");
    assert_failed(&callback(&g, SITE, &target, Some(&st.txn)).await, "nonce");
    assert_eq!(g.gate_rows(), 0, "no refusal set a session");

    // A spent code, replayed.
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    let got = callback(&g, SITE, &target, Some(&st.txn)).await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{}", got.2);
    assert_eq!(g.gate_rows(), 1);
    assert_failed(&callback(&g, SITE, &target, Some(&st.txn)).await, "replay");
    assert_eq!(g.gate_rows(), 1, "the replay set nothing");
}

#[tokio::test]
async fn callback_txn_before_restore_epoch_refused() {
    let mut g = Gated::new().await;
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    let f = &g.s.front;
    f.sql(&format!(
        "UPDATE meta SET restore_epoch = {}",
        f.clock.now() + 1
    ));
    // The store's restore checks are cached against the witness: renew it.
    let witness = nbm_store::witness::witness_gen_path(&f.env.paths.witness_dir(), &f.env.id);
    std::fs::remove_file(&witness).unwrap();
    nbm_store::witness::write_gen(
        &f.env.paths.witness_dir(),
        &f.env.id,
        crate::http::test_env::GEN,
    )
    .unwrap();
    assert_eq!(f.realm().await.restore_epoch, Some(f.clock.now() + 1));
    assert_failed(&callback(&g, SITE, &target, Some(&st.txn)).await, "epoch");
    assert_eq!(codes(&g), 1, "refused before the code is taken");
    assert_eq!(g.gate_rows(), 0);
}

#[tokio::test]
async fn callback_after_session_ended_refused() {
    let mut g = Gated::new().await;
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    g.s.front.sql(&format!(
        "UPDATE sessions SET ended_at = {}",
        g.s.front.clock.now()
    ));
    assert_failed(&callback(&g, SITE, &target, Some(&st.txn)).await, "ended");
    assert_eq!(g.gate_rows(), 0);
    assert_eq!(codes(&g), 0, "the code is spent all the same");
}

#[tokio::test]
async fn two_tabs_last_gate_txn_wins() {
    let mut g = Gated::new().await;
    let older = start(&g, SITE, "/a").await;
    let newer = start(&g, SITE, "/b").await;
    // The browser keeps one transaction cookie: the newer replaced the older.
    let jar = newer.txn.clone();
    let older_target = authorize(&mut g, &older.authorize, SITE).await;
    let newer_target = authorize(&mut g, &newer.authorize, SITE).await;
    let got = callback(&g, SITE, &newer_target, Some(&jar)).await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{}", got.2);
    assert_eq!(got.1["location"], "/b");
    assert_eq!(g.gate_rows(), 1);
    // The older tab lands with the newer transaction (or none, once it was cleared).
    assert_refused_kept(
        &callback(&g, SITE, &older_target, Some(&jar)).await,
        "older",
    );
    assert_failed(&callback(&g, SITE, &older_target, None).await, "older");
    assert_eq!(g.gate_rows(), 1, "the older tab set nothing");
}

#[tokio::test]
async fn two_tabs_older_first_then_newer_completes() {
    let mut g = Gated::new().await;
    let older = start(&g, SITE, "/a").await;
    let newer = start(&g, SITE, "/b").await;
    let jar = newer.txn.clone();
    let older_target = authorize(&mut g, &older.authorize, SITE).await;
    let newer_target = authorize(&mut g, &newer.authorize, SITE).await;
    // The older tab arrives first: refused, and the newer transaction is left in place.
    assert_refused_kept(
        &callback(&g, SITE, &older_target, Some(&jar)).await,
        "older first",
    );
    assert_eq!(g.gate_rows(), 0);
    let got = callback(&g, SITE, &newer_target, Some(&jar)).await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{}", got.2);
    assert_eq!(got.1["location"], "/b");
    assert_eq!(set_cookies(&got)[1], TXN_CLEARED);
    assert_eq!(g.gate_rows(), 1);
}

#[tokio::test]
async fn callback_throttled_31st_per_minute() {
    let g = Gated::new().await;
    let target = "/__boxmunge/gate/callback";
    for _ in 0..30 {
        assert_failed(&callback(&g, SITE, target, None).await, "allowed");
    }
    let got = callback(&g, SITE, target, None).await;
    assert_page(&got, StatusCode::TOO_MANY_REQUESTS, "throttled");
    assert!(got.1.get("retry-after").is_some());
    assert!(got.1.get("set-cookie").is_none());
    let lines = g.s.front.cap.lines();
    assert!(
        lines.iter().all(|l| l["event"] != "throttled"),
        "a fixed limit logs no throttled line"
    );
}

#[tokio::test]
async fn callback_unknown_host_404() {
    let g = Gated::new().await;
    let got = callback(&g, "other.example.com", "/__boxmunge/gate/callback", None).await;
    assert_page(&got, StatusCode::NOT_FOUND, "error");
}

#[tokio::test]
async fn callback_awaiting_finalise_restoring() {
    let mut g = Gated::new().await;
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    let f = &g.s.front;
    let cfg = f.config();
    let mut reg = Registry::build(std::slice::from_ref(&*cfg), &[]).unwrap();
    for e in reg.slugs.values_mut() {
        e.state = RegistryState::AwaitingFinalise;
    }
    write_registry(&f.env.paths.config_dir(), &reg).unwrap();
    let got = callback(&g, SITE, &target, Some(&st.txn)).await;
    assert_page(&got, StatusCode::SERVICE_UNAVAILABLE, "gate-restoring");
    assert!(got.1.get("set-cookie").is_none());
    assert_eq!(codes(&g), 1);
    assert_eq!(g.gate_rows(), 0);
}

#[tokio::test]
async fn callback_signer_down_is_clear_page_and_code_unspent() {
    let mut g = Gated::new().await;
    let st = start(&g, SITE, "/docs").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    let health = g.s.front.state.signer_health().clone();
    health.force(Some(false));
    let got = callback(&g, SITE, &target, Some(&st.txn)).await;
    assert_page(&got, StatusCode::SERVICE_UNAVAILABLE, "gate-signer-down");
    assert_eq!(got.1["retry-after"], "5");
    assert!(got.1.get("set-cookie").is_none(), "the txn is kept");
    assert_eq!(g.gate_rows(), 0);
    assert_eq!(codes(&g), 1, "the code is unspent");

    // The real verdict, from a watcher pinging the harness signer.
    let watcher = crate::http::signer_health::spawn_watcher(g.s.front.state.clone());
    health.force(None);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !health.is_up() {
        assert!(
            std::time::Instant::now() < deadline,
            "the signer never came up"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let got = callback(&g, SITE, &target, Some(&st.txn)).await;
    watcher.abort();
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{}", got.2);
    assert_eq!(got.1["location"], "/docs");
    assert_eq!(g.gate_rows(), 1);
}

/// `?error=` or a repeated key with a wrong or absent state cannot end a live
/// sign-in; with the txn's own state they still clear it.
#[tokio::test]
async fn callback_error_or_repeat_without_state_keeps_txn() {
    let mut g = Gated::new().await;
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    let wrong = "A".repeat(22);
    let bare = "/__boxmunge/gate/callback";
    for (what, t) in [
        ("error, no state", format!("{bare}?error=access_denied")),
        (
            "error, wrong state",
            format!("{bare}?error=access_denied&state={wrong}"),
        ),
        ("repeat, no state", format!("{bare}?code=a&code=b")),
        (
            "repeat, wrong state",
            format!("{bare}?x=1&x=2&state={wrong}&iss={ISS}"),
        ),
        (
            "error on a real callback, state dropped",
            format!("{}&error=access_denied", with(&target, "state", None)),
        ),
    ] {
        assert_refused_kept(&callback(&g, SITE, &t, Some(&st.txn)).await, what);
    }
    assert_eq!(codes(&g), 1, "nothing was redeemed");
    assert_eq!(g.gate_rows(), 0);
    // The kept txn still completes the sign-in.
    let got = callback(&g, SITE, &target, Some(&st.txn)).await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{}", got.2);
}

/// A store error while creating the session: `503` in the realm's look, one logged line,
/// no secrets in it, and the transaction is kept.
#[tokio::test]
async fn callback_store_error_is_503_and_logged_without_secrets() {
    let mut g = Gated::new().await;
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    let code = param(&target, "code");
    g.s.front.sql("DROP TABLE gate_sessions");
    let got = callback(&g, SITE, &target, Some(&st.txn)).await;
    assert_page(&got, StatusCode::SERVICE_UNAVAILABLE, "maintenance");
    assert!(got.1.get("set-cookie").is_none());
    let log = g.log_text();
    assert!(log.contains("gate_callback_failed"), "{log}");
    for secret in [code.as_str(), st.txn.as_str(), st.state.as_str()] {
        assert!(!log.contains(secret), "{secret} leaked into the log");
    }
}

#[tokio::test]
async fn callback_never_logs_secrets() {
    let mut g = Gated::new().await;
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    let code = param(&target, "code");
    let got = callback(&g, SITE, &target, Some(&st.txn)).await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{}", got.2);
    let gate = set_cookies(&got)[0]
        .strip_prefix("__Host-bm-gate=")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    // A failure too: the replay.
    assert_failed(&callback(&g, SITE, &target, Some(&st.txn)).await, "replay");
    let denied = format!("{}&error=access_denied", with(&target, "code", None));
    assert_failed(&callback(&g, SITE, &denied, Some(&st.txn)).await, "denied");
    let other = sign_in(&mut g, SITE, "/").await;
    let log = g.log_text();
    assert!(
        log.contains("/__boxmunge/gate/callback"),
        "the access line names the route"
    );
    for secret in [
        "nbmac_",
        code.as_str(),
        st.txn.as_str(),
        gate.as_str(),
        other.as_str(),
        st.state.as_str(),
        st.nonce.as_str(),
    ] {
        assert!(!log.contains(secret), "{secret} leaked into the log");
    }
}

#[tokio::test]
async fn callback_tampered_code_is_503_and_consumed() {
    let mut g = Gated::new().await;
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    g.s.front.sql("UPDATE codes SET client_id = 'garbage'");
    let got = callback(&g, SITE, &target, Some(&st.txn)).await;
    // A tampered row is `RealmNotReady`: the realm goes out of service, as the check shows.
    assert_page(&got, StatusCode::SERVICE_UNAVAILABLE, "gate-restoring");
    assert!(got.1.get("set-cookie").is_none());
    assert_eq!(codes(&g), 0, "consumed all the same");
    assert_eq!(g.gate_rows(), 0);
}

/// A configuration without its gate client does not load: `503`, and the code is kept.
#[tokio::test]
async fn callback_unusable_config_is_503_and_code_unspent() {
    let mut g = Gated::new().await;
    let st = start(&g, SITE, "/").await;
    let target = authorize(&mut g, &st.authorize, SITE).await;
    let f = &g.s.front;
    let mut cfg = (*f.config()).clone();
    cfg.clients
        .retain(|c| c.kind != nbm_store::ClientKind::Gate);
    nbm_store::write_config(&f.env.paths.config_dir(), &cfg).unwrap();
    let got = callback(&g, SITE, &target, Some(&st.txn)).await;
    assert_page(&got, StatusCode::SERVICE_UNAVAILABLE, "maintenance");
    assert!(got.1.get("set-cookie").is_none());
    assert_eq!(codes(&g), 1);
    assert_eq!(g.gate_rows(), 0);
}
