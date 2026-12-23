#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::*;
use crate::cache::Unavailable;
use crate::http::page;
use crate::http::test_env::{body, proxied, req, Env, AUTH, GATE};
use crate::log::Captured;
use crate::mw::request_id::LogRealm;
use crate::realm_ctx::RealmCtx;
use axum::body::Body;
use axum::http::Request as HttpRequest;
use nbm_store::RegistryState;
use std::sync::Arc;
use tower::ServiceExt;

async fn send(state: &AppState, req: HttpRequest<Body>) -> Response {
    build(state.clone()).oneshot(req).await.unwrap()
}

fn realm_of(r: &Response) -> Option<String> {
    r.extensions()
        .get::<LogRealm>()
        .map(|l| l.0.as_str().to_owned())
}

fn count(cap: &Captured, event: &str) -> usize {
    cap.lines().iter().filter(|l| l["event"] == event).count()
}

#[tokio::test]
async fn realm_path_routes_by_slug_and_host() {
    let env = Env::new();
    let (state, cap) = env.state();
    let r = send(&state, req("/r/shop/x", AUTH)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(realm_of(&r).as_deref(), Some("shop"));
    let csp = r.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_owned();
    let page = body(r).await;
    assert!(page.contains("data-page=\"error\""), "{page}");
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap();
    assert!(page.contains(&format!("<style nonce=\"{nonce}\">")));
    let access = &cap.lines()[0];
    assert_eq!(access["realm"], "shop");
    assert_eq!(access["route"], "/r/{realm}/{*rest}");
    for (uri, host) in [
        ("/r/nope/x", AUTH),
        ("/r/Shop/x", AUTH),
        ("/r/sh%6fp/x", AUTH),
        ("/r/shop/x", "other.example.com"),
        ("/r/shop/x", GATE),
    ] {
        let r = send(&state, req(uri, host)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{uri} {host}");
        assert_eq!(realm_of(&r), None, "{uri} {host}");
        assert!(body(r).await.contains("data-page=\"error\""));
    }
    let r = send(&state, req("/nowhere", AUTH)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert!(body(r).await.contains("data-page=\"error\""));
}

#[tokio::test]
async fn host_case_and_port_refused() {
    let env = Env::new();
    let (state, _) = env.state();
    for host in [
        "Auth.Example.com",
        "AUTH.EXAMPLE.COM",
        "auth.example.com:443",
        "auth.example.com.",
    ] {
        let r = send(&state, req("/r/shop/x", host)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{host}");
        assert_eq!(realm_of(&r), None, "{host}");
    }
    let twice = proxied("GET", "/r/shop/x", AUTH)
        .header("host", AUTH)
        .body(Body::empty())
        .unwrap();
    assert_eq!(realm_of(&send(&state, twice).await), None);
    let bytes = proxied("GET", "/r/shop/x", AUTH);
    let mut req = bytes.body(Body::empty()).unwrap();
    req.headers_mut().insert(
        "host",
        axum::http::HeaderValue::from_bytes(b"auth.example.com\xff").unwrap(),
    );
    let r = send(&state, req).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn registry_config_disagreement_503() {
    let env = Env::new();
    env.registry_with_auth("old.example.com");
    let (state, cap) = env.state();
    for _ in 0..5 {
        let r = send(&state, req("/r/shop/x", "old.example.com")).await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(body(r).await.contains("data-page=\"error\""));
    }
    assert_eq!(count(&cap, "registry_disagrees"), 1);
    let line = cap
        .lines()
        .into_iter()
        .find(|l| l["event"] == "registry_disagrees")
        .unwrap();
    assert!(line["msg"].as_str().unwrap().contains("auth_host"));
    // The registry still routes by its own host: the configuration's host is not served.
    let r = send(&state, req("/r/shop/x", AUTH)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[test]
fn cross_check_names_the_field() {
    let env = Env::new();
    let reg = nbm_store::Registry::build(std::slice::from_ref(&env.config), &[]).unwrap();
    let slug = env.config.realm.slug.clone();
    let entry = reg.slugs[&slug].clone();
    assert_eq!(realm::cross_check(&entry, &slug, &env.config), Ok(()));
    let mut other = env.config.clone();
    other.realm.auth_host = nbm_types::Host::parse("b.example.com").unwrap();
    assert_eq!(
        realm::cross_check(&entry, &slug, &other),
        Err((Unavailable::Disagrees, "auth_host"))
    );
    let other_slug = nbm_types::RealmSlug::parse("other").unwrap();
    assert_eq!(
        realm::cross_check(&entry, &other_slug, &env.config),
        Err((Unavailable::Disagrees, "slug"))
    );
    let mut moved = entry.clone();
    moved.realm_id = crate::cache::fixtures::realm(crate::cache::fixtures::REALM_B);
    assert_eq!(
        realm::cross_check(&moved, &slug, &env.config),
        Err((Unavailable::Disagrees, "realm_id"))
    );
}

#[tokio::test]
async fn not_ready_realm_serves_maintenance() {
    let env = Env::new();
    let (state, _) = env.state();
    std::fs::remove_file(nbm_store::witness::witness_gen_path(
        &env.paths.witness_dir(),
        &env.id,
    ))
    .unwrap();
    let r = send(&state, req("/r/shop/x", AUTH)).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(realm_of(&r).as_deref(), Some("shop"));
    assert!(r.headers().contains_key("content-security-policy"));
    assert!(body(r).await.contains("data-page=\"maintenance\""));
    // A registry state other than ready is maintenance too, before the store is touched.
    let env = Env::new();
    let mut reg = nbm_store::Registry::build(std::slice::from_ref(&env.config), &[]).unwrap();
    for e in reg.slugs.values_mut() {
        e.state = RegistryState::JournalTooNew;
    }
    nbm_store::write_registry(&env.paths.config_dir(), &reg).unwrap();
    let (state, _) = env.state();
    let r = send(&state, req("/r/shop/x", AUTH)).await;
    assert!(body(r).await.contains("data-page=\"maintenance\""));
    assert_eq!(state.stores().slot_count(), 0);
}

/// A rebuilt box before finalise: the registry says awaiting and no configuration exists yet.
/// That is maintenance (contract §9.1), with no error line; back-channel paths keep JSON.
#[tokio::test]
async fn awaiting_without_config_is_maintenance() {
    let env = Env::new();
    let mut reg = nbm_store::Registry::build(std::slice::from_ref(&env.config), &[]).unwrap();
    for e in reg.slugs.values_mut() {
        e.state = RegistryState::AwaitingFinalise;
    }
    nbm_store::write_registry(&env.paths.config_dir(), &reg).unwrap();
    let file = nbm_store::RealmConfig::file_name(&env.config.realm.realm_id);
    std::fs::remove_file(env.paths.config_dir().join(file)).unwrap();
    let (state, cap) = env.state();
    let r = send(&state, req("/r/shop/sign-in", AUTH)).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(body(r).await.contains("data-page=\"maintenance\""));
    let r = send(&state, req("/r/shop/token", AUTH)).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(body(r).await.contains("temporarily_unavailable"));
    assert_eq!(count(&cap, "config_missing"), 0);
}

/// The twin of the above: a ready realm with no configuration is a fault. Error page, and
/// one `config_missing` line however often it is asked.
#[tokio::test]
async fn ready_without_config_is_an_error() {
    let env = Env::new();
    let file = nbm_store::RealmConfig::file_name(&env.config.realm.realm_id);
    std::fs::remove_file(env.paths.config_dir().join(file)).unwrap();
    let (state, cap) = env.state();
    for _ in 0..3 {
        let r = send(&state, req("/r/shop/sign-in", AUTH)).await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(body(r).await.contains("data-page=\"error\""));
    }
    assert_eq!(count(&cap, "config_missing"), 1);
}

#[tokio::test]
async fn gate_path_needs_gate_host() {
    let env = Env::new();
    let (state, _) = env.state();
    for host in [AUTH, "other.example.com", "App.example.com"] {
        let r = send(&state, req("/__boxmunge/gate/x", host)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{host}");
        assert_eq!(realm_of(&r), None, "{host}");
    }
    let r = send(&state, req("/__boxmunge/gate/x", GATE)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        realm_of(&r).as_deref(),
        Some("shop"),
        "passed the host check"
    );
    assert!(body(r).await.contains("data-page=\"error\""));
}

#[tokio::test]
async fn gate_host_without_config_route_503() {
    let env = Env::new();
    let mut cfg = env.config.clone();
    cfg.gate_routes.clear();
    nbm_store::write_config(&env.paths.config_dir(), &cfg).unwrap();
    let (state, cap) = env.state();
    for _ in 0..5 {
        let r = send(&state, req("/__boxmunge/gate/x", GATE)).await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(body(r).await.contains("data-page=\"error\""));
    }
    assert_eq!(count(&cap, "registry_disagrees"), 1);
}

/// The realm and gate layers in front of probe handlers that read the context they set.
fn probes(state: &AppState) -> Router {
    async fn realm_probe(ctx: RealmCtx) -> String {
        format!(
            "{} {} {}",
            ctx.slug.as_str(),
            ctx.host.as_str(),
            ctx.realm_id
        )
    }
    async fn gate_probe(ctx: gate_host::GateHostCtx) -> String {
        format!(
            "{} {:?} {}",
            ctx.host.as_str(),
            ctx.state,
            ctx.config.is_some()
        )
    }
    async fn outside(_ctx: RealmCtx) -> &'static str {
        "unreachable"
    }
    let log = state.logger().clone();
    Router::new()
        .nest(
            "/r/{realm}",
            Router::new()
                .route("/{*rest}", get(realm_probe))
                .layer(from_fn_with_state(state.clone(), realm::layer)),
        )
        .nest(
            "/__boxmunge/gate",
            Router::new()
                .route("/{*rest}", get(gate_probe))
                .layer(from_fn_with_state(state.clone(), gate_host::layer)),
        )
        .route("/outside", get(outside))
        .layer(headers::layer(log.clone()))
        .layer(request_id::layer(log))
        .with_state(state.clone())
}

#[tokio::test]
async fn layers_hand_endpoints_their_context() {
    let env = Env::new();
    let (state, _) = env.state();
    let app = probes(&state);
    let r = app.clone().oneshot(req("/r/shop/a/b", AUTH)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(body(r).await, format!("shop {AUTH} {}", env.id));
    let r = app.oneshot(req("/__boxmunge/gate/cb", GATE)).await.unwrap();
    assert_eq!(body(r).await, format!("{GATE} Ready true"));
}

#[tokio::test]
async fn gate_ctx_carries_the_restore_verdict() {
    // The registry says ready, but front's own restore check fails: the gate context must
    // say maintenance, as the realm tree does.
    let env = Env::new();
    std::fs::remove_file(nbm_store::witness::witness_gen_path(
        &env.paths.witness_dir(),
        &env.id,
    ))
    .unwrap();
    let (state, _) = env.state();
    let app = probes(&state);
    let r = app
        .clone()
        .oneshot(req("/__boxmunge/gate/cb", GATE))
        .await
        .unwrap();
    assert_eq!(body(r).await, format!("{GATE} Maintenance true"));
    // A registry state other than ready is maintenance without touching the store.
    let env = Env::new();
    let mut reg = nbm_store::Registry::build(std::slice::from_ref(&env.config), &[]).unwrap();
    for e in reg.slugs.values_mut() {
        e.state = RegistryState::AwaitingFinalise;
    }
    nbm_store::write_registry(&env.paths.config_dir(), &reg).unwrap();
    let (state, _) = env.state();
    let r = probes(&state)
        .oneshot(req("/__boxmunge/gate/cb", GATE))
        .await
        .unwrap();
    assert_eq!(body(r).await, format!("{GATE} Maintenance true"));
    assert_eq!(state.stores().slot_count(), 0);
}

#[tokio::test]
async fn realm_ctx_outside_layer_is_500() {
    let env = Env::new();
    let (state, cap) = env.state();
    let r = probes(&state).oneshot(req("/outside", AUTH)).await.unwrap();
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body(r).await.contains("data-page=\"error\""));
    let bug = cap
        .lines()
        .into_iter()
        .find(|l| l["event"] == "wiring_bug")
        .expect("an error line");
    assert_eq!(bug["level"], "error");
    assert!(bug["msg"].as_str().unwrap().contains("realm context"));
    assert!(bug["request_id"].is_string());
}

/// R49 depends on this order: the forwarding headers are read only after the proxy token
/// passed, and the outer layers cover every refusal.
#[tokio::test]
async fn layer_order_keeps_xff_inside_the_token() {
    let env = Env::new();
    let (state, _) = env.state();
    let bad_xff = |token: &str, len: Option<&str>| {
        let mut b = HttpRequest::builder()
            .method("POST")
            .uri("/r/shop/x")
            .header("host", AUTH)
            .header("x-idp-proxy", token)
            .header("x-forwarded-for", "192.0.2.1, 192.0.2.2")
            .header("x-forwarded-proto", "https");
        if let Some(l) = len {
            b = b.header("content-length", l);
        }
        b.body(Body::empty()).unwrap()
    };
    let token = crate::http::test_env::TOKEN;
    let r = send(&state, bad_xff("0".repeat(64).as_str(), Some("70000"))).await;
    assert_eq!(
        r.status(),
        StatusCode::FORBIDDEN,
        "token before body and XFF"
    );
    assert!(r.headers().contains_key("x-request-id"));
    assert_eq!(r.headers()["x-frame-options"], "DENY");
    // The forwarded address is resolved before the source share and the body limit, so a
    // request without one gets the misconfiguration answer, never a share's 503.
    let r = send(&state, bad_xff(token, Some("70000"))).await;
    assert_eq!(
        r.status(),
        StatusCode::BAD_REQUEST,
        "XFF before the body limit"
    );
    assert!(r.headers().contains_key("x-request-id"));
    let r = send(&state, bad_xff(token, None)).await;
    assert_eq!(
        r.status(),
        StatusCode::BAD_REQUEST,
        "XFF before the source share"
    );
    let oversize = HttpRequest::builder()
        .method("POST")
        .uri("/r/shop/x")
        .header("host", AUTH)
        .header("x-idp-proxy", token)
        .header("x-forwarded-for", "192.0.2.1")
        .header("x-forwarded-proto", "https")
        .header("content-length", "70000")
        .body(Body::empty())
        .unwrap();
    let r = send(&state, oversize).await;
    assert_eq!(
        r.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "then the body limit"
    );
    let r = send(
        &state,
        HttpRequest::builder()
            .uri("/healthz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_ne!(r.status(), StatusCode::FORBIDDEN, "healthz needs no token");
    assert_ne!(r.status(), StatusCode::BAD_REQUEST, "healthz needs no XFF");
}

#[tokio::test]
async fn pages_carry_markers_and_retry_after() {
    let n = crate::mw::headers::CspNonce("bm9uY2U".into());
    let r = page::throttled(&n, 42);
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers()["retry-after"], "42");
    assert!(r.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/html"));
    assert!(body(r).await.contains("<main data-page=\"throttled\">"));
    let r = page::maintenance(&n);
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(body(r).await.contains("<style nonce=\"bm9uY2U\">"));
    assert!(page::throttle(crate::rate::Decision::Allowed, &n).is_ok());
    let r = page::throttle(crate::rate::Decision::Throttled { retry_after: 7 }, &n).unwrap_err();
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers()["retry-after"], "7");
}

/// The realm's context as the realm layer builds it.
async fn ctx_for(state: &AppState, uri: &str) -> RealmCtx {
    let slot = Arc::new(std::sync::Mutex::new(None));
    let seen = Arc::clone(&slot);
    let app = Router::new()
        .nest(
            "/r/{realm}",
            Router::new()
                .route(
                    "/{*rest}",
                    get(move |ctx: RealmCtx| async move {
                        *seen.lock().unwrap() = Some(ctx);
                        "ok"
                    }),
                )
                .layer(from_fn_with_state(state.clone(), realm::layer)),
        )
        .layer(headers::layer(state.logger().clone()))
        .with_state(state.clone());
    let r = app.oneshot(req(uri, AUTH)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let ctx = slot.lock().unwrap().take().unwrap();
    ctx
}

fn with_cookie(v: &str) -> axum::http::HeaderMap {
    let mut h = axum::http::HeaderMap::new();
    h.insert("cookie", v.parse().unwrap());
    h
}

#[tokio::test]
async fn authz_cookie_is_read_by_the_served_realm_slug() {
    use crate::cookies::{TxnPayload, TxnPurpose};
    let env = Env::new();
    let (state, _) = env.state();
    let ctx = ctx_for(&state, "/r/shop/x").await;
    let now = ctx.clock.now();
    let payload = |purpose| TxnPayload {
        purpose,
        realm_id: env.id,
        host: ctx.host.clone(),
        id: TxnPayload::new_id().unwrap(),
        created_at: now,
        expires_at: now.saturating_add(600),
        data: serde_json::json!({}),
    };
    let sealed = state
        .mac()
        .seal(TxnPurpose::Authz, &payload(TxnPurpose::Authz))
        .unwrap();
    let ok = with_cookie(&format!("__Host-nbm-authz-shop={sealed}"));
    assert!(ctx.open_authz(state.mac(), &ok).is_some());
    // The same value under another realm's name, or twice, is no transaction.
    let other = with_cookie(&format!("__Host-nbm-authz-other={sealed}"));
    assert!(ctx.open_authz(state.mac(), &other).is_none());
    let twice = with_cookie(&format!(
        "__Host-nbm-authz-shop={sealed}; __Host-nbm-authz-shop={sealed}"
    ));
    assert!(ctx.open_authz(state.mac(), &twice).is_none());
    // A gate transaction placed under the authz name fails the purpose binding.
    let gate = state
        .mac()
        .seal(TxnPurpose::GateTxn, &payload(TxnPurpose::GateTxn))
        .unwrap();
    let wrong = with_cookie(&format!("__Host-nbm-authz-shop={gate}"));
    assert!(ctx.open_authz(state.mac(), &wrong).is_none());
}

#[tokio::test]
async fn form_token_needs_its_bound_cookie() {
    use crate::cookies::{BoundCookie, FormPurpose, FormToken};
    let env = Env::new();
    let (state, _) = env.state();
    let ctx = ctx_for(&state, "/r/shop/x").await;
    let purpose = FormPurpose::ALL[0];
    let token = FormToken::issue(
        state.mac(),
        purpose,
        &env.id,
        BoundCookie::new("pre-value").unwrap(),
        ctx.clock.now(),
    );
    let name = "__Host-nbm-pre";
    let ok = with_cookie("__Host-nbm-pre=pre-value");
    assert!(ctx.form_token_ok(state.mac(), &ok, purpose, name, &token));
    let none = axum::http::HeaderMap::new();
    assert!(!ctx.form_token_ok(state.mac(), &none, purpose, name, &token));
    let empty = with_cookie("__Host-nbm-pre=");
    assert!(!ctx.form_token_ok(state.mac(), &empty, purpose, name, &token));
    let other = with_cookie("__Host-nbm-pre=another");
    assert!(!ctx.form_token_ok(state.mac(), &other, purpose, name, &token));
}

fn csp_of(r: &Response) -> String {
    r.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn realm_404_page_is_branded() {
    let env = Env::new();
    let (state, _) = env.state();
    let r = send(&state, req("/r/shop/x", AUTH)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let page = body(r).await;
    assert!(page.contains("data-page=\"error\""), "{page}");
    assert!(page.contains("<title>Error – Shop</title>"), "{page}");
    assert!(page.contains("<img"), "{page}");
}

#[tokio::test]
async fn maintenance_page_branded_when_config_known() {
    let env = Env::new();
    let (state, _) = env.state();
    std::fs::remove_file(nbm_store::witness::witness_gen_path(
        &env.paths.witness_dir(),
        &env.id,
    ))
    .unwrap();
    let r = send(&state, req("/r/shop/x", AUTH)).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    let page = body(r).await;
    assert!(page.contains("data-page=\"maintenance\""), "{page}");
    assert!(page.contains("<img"), "{page}");
}

#[tokio::test]
async fn unknown_slug_uses_builtin_look() {
    let env = Env::new();
    let (state, _) = env.state();
    let r = send(&state, req("/r/nosuch/x", AUTH)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let page = body(r).await;
    assert!(!page.contains("<img"), "{page}");
    assert!(page.contains("<title>Error</title>"), "{page}");
}

#[tokio::test]
async fn gate_page_without_config_uses_builtin_look() {
    let env = Env::new();
    std::fs::write(env.paths.config(&env.id), b"not json").unwrap();
    let (state, _) = env.state();
    let r = send(&state, req("/__boxmunge/gate/x", GATE)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let csp = csp_of(&r);
    assert!(csp.contains("img-src 'self' data:; "), "{csp}");
    let page = body(r).await;
    assert!(!page.contains("https://auth.example.com"), "{page}");
    assert!(!page.contains("<img"), "{page}");
}

#[tokio::test]
async fn gate_catch_all_is_branded_with_absolute_images() {
    let env = Env::new();
    let (state, _) = env.state();
    let r = send(&state, req("/__boxmunge/gate/x", GATE)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let csp = csp_of(&r);
    assert!(
        csp.contains("img-src 'self' data: https://auth.example.com; "),
        "{csp}"
    );
    assert!(body(r).await.contains("<img"));
}

#[tokio::test]
async fn wrong_method_is_405_error_page() {
    let env = Env::new();
    let (state, _) = env.state();
    let app = build(state);
    let post = proxied("POST", "/r/shop/brand/abc", AUTH)
        .body(Body::empty())
        .unwrap();
    let r = app.oneshot(post).await.unwrap();
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(r.headers()["allow"].to_str().unwrap().contains("GET"));
    assert!(r.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/html"));
    let page = body(r).await;
    assert!(page.contains("data-page=\"error\""), "{page}");
    assert!(page.contains("<img"), "{page}");
}

#[tokio::test]
async fn top_level_wrong_method_is_405_error_page() {
    let env = Env::new();
    let (state, _) = env.state();
    let post = proxied("POST", "/healthz", AUTH)
        .body(Body::empty())
        .unwrap();
    let r = send(&state, post).await;
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(r.headers().contains_key("allow"));
    assert!(body(r).await.contains("data-page=\"error\""));
}

#[tokio::test]
async fn realm_extractor_rejection_is_branded() {
    let env = Env::new();
    let (state, _) = env.state();
    let app = assemble(
        state,
        Router::new().route(
            "/n/{id}",
            get(|axum::extract::Path(_): axum::extract::Path<(String, u32)>| async { "ok" }),
        ),
    );
    let r = app.oneshot(req("/r/shop/n/abc", AUTH)).await.unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let page = body(r).await;
    assert!(page.contains("data-page=\"error\""), "{page}");
    assert!(page.contains("<title>Error – Shop</title>"), "{page}");
    assert!(page.contains("<img"), "{page}");
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "built-in page failed to render")]
fn error_page_below_400_fails_loudly() {
    let n = crate::mw::headers::CspNonce("bm9uY2U".into());
    let _ = page::error(StatusCode::OK, &n);
}
