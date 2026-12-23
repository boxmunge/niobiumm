//! `/token` client authentication (R01, token half), its throttles and the form rules.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use super::{presented, Presented};
use crate::ceremony::harness::Front;
use crate::http::router;
use crate::http::state::AppState;
use crate::http::test_env::{body, proxied, AUTH};
use crate::mw::request_id::ClientIp;
use crate::oidc::harness::app_client;
use crate::oidc::token::{throttled_form, Form, ROUTE};
use crate::realm_ctx::RealmCtx;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use nbm_store::{write_config, ClientKind};
use nbm_types::{ClientId, Clock, Sha256Hex, Ulid};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const PATH: &str = "/r/shop/token";

/// The grant stand-in: `200 {}` once the request is admitted.
async fn probe(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ip: ClientIp,
    axum::Extension(ticket): axum::Extension<crate::mw::source_share::ShareTicket>,
    req: Request,
) -> Response {
    let admitted = match throttled_form(&state, &realm, &ip, &ticket, req).await {
        Ok((_, p)) => super::verify(&realm, &ip, ROUTE, &p).await.map(|_| ()),
        Err(r) => Err(r),
    };
    let mut resp = match admitted {
        Ok(()) => (StatusCode::OK, "{}").into_response(),
        Err(r) => r,
    };
    // Which share the request ended in, for the tests that ask.
    let share = if ticket.on_client_share() {
        "client"
    } else {
        "source"
    };
    resp.headers_mut()
        .insert("x-test-share", share.parse().unwrap());
    resp
}

fn probe_app(front: &Front) -> Router {
    router::assemble_for_tests(
        front.state.clone(),
        Router::new().route("/token", post(probe)),
    )
}

/// One request: `form` as the body, from `192.0.2.<ip>`, with `Authorization` when given.
struct Call<'a> {
    form: &'a str,
    basic: Option<String>,
    content_type: Option<&'a str>,
    ip: u8,
}

impl<'a> Call<'a> {
    fn form(form: &'a str) -> Self {
        Self {
            form,
            basic: None,
            content_type: Some("application/x-www-form-urlencoded"),
            ip: 10,
        }
    }
    fn basic(mut self, user: &str, pass: &str) -> Self {
        self.basic = Some(format!(
            "Basic {}",
            STANDARD.encode(format!("{user}:{pass}"))
        ));
        self
    }
    fn raw_auth(mut self, value: String) -> Self {
        self.basic = Some(value);
        self
    }
    fn from(mut self, ip: u8) -> Self {
        self.ip = ip;
        self
    }
    async fn send(self, app: &Router) -> (StatusCode, Value, HeaderMap) {
        let mut b = proxied("POST", PATH, AUTH);
        b.headers_mut().unwrap().insert(
            "x-forwarded-for",
            format!("192.0.2.{}", self.ip).parse().unwrap(),
        );
        if let Some(ct) = self.content_type {
            b = b.header("content-type", ct);
        }
        if let Some(a) = self.basic {
            b = b.header("authorization", a);
        }
        let req = b.body(Body::from(self.form.to_owned())).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let (status, headers) = (resp.status(), resp.headers().clone());
        let text = body(resp).await;
        (status, serde_json::from_str(&text).unwrap(), headers)
    }
}

fn post_form(id: &ClientId, secret: &str) -> String {
    format!("grant_type=probe&client_id={id}&client_secret={secret}")
}

fn assert_invalid_client(front: &Front, got: &(StatusCode, Value, HeaderMap)) {
    assert_eq!(got.0, StatusCode::UNAUTHORIZED, "{:?}", got.1);
    assert_eq!(got.1["error"], "invalid_client");
    let issuer = &front.config().realm.issuer;
    assert_eq!(
        got.2.get("www-authenticate").unwrap(),
        &format!("Basic realm=\"{issuer}\"")
    );
    assert_eq!(got.2.get("cache-control").unwrap(), "no-store");
    assert_eq!(got.2.get("pragma").unwrap(), "no-cache");
}

fn other_secret() -> String {
    format!("nbmcs_{}", URL_SAFE_NO_PAD.encode([7u8; 32]))
}

fn unknown_client(n: u8) -> ClientId {
    ClientId::parse(&format!("cl_{}", Ulid::from_bytes([n; 16]))).unwrap()
}

fn log_text(front: &Front) -> String {
    front
        .cap
        .lines()
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn r01_empty_or_missing_secret_refused() {
    let front = Front::new();
    let (id, secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let app = probe_app(&front);
    // Sanity: each method alone with the right secret is admitted.
    let ok = Call::form("grant_type=probe").basic(&id.to_string(), &secret);
    assert_eq!(ok.send(&app).await.0, StatusCode::OK);
    assert_eq!(
        Call::form(&post_form(&id, &secret)).send(&app).await.0,
        StatusCode::OK
    );
    let none = Call::form("grant_type=probe").send(&app).await;
    assert_invalid_client(&front, &none);
    let empty_basic = Call::form("grant_type=probe").basic(&id.to_string(), "");
    assert_invalid_client(&front, &empty_basic.send(&app).await);
    let empty_post = format!("grant_type=probe&client_id={id}&client_secret=");
    assert_invalid_client(&front, &Call::form(&empty_post).send(&app).await);
    let no_colon = Call::form("grant_type=probe")
        .raw_auth(format!("Basic {}", STANDARD.encode(id.to_string())));
    assert_invalid_client(&front, &no_colon.send(&app).await);
    let id_only = format!("grant_type=probe&client_id={id}");
    assert_invalid_client(&front, &Call::form(&id_only).send(&app).await);
    assert!(!log_text(&front).contains(&secret));
}

#[tokio::test]
async fn r01_gate_client_never_authenticates() {
    let front = Front::new();
    let gate = front
        .config()
        .clients
        .iter()
        .find(|c| c.kind == ClientKind::Gate)
        .unwrap()
        .client_id;
    let app = probe_app(&front);
    let got = Call::form("grant_type=probe")
        .basic(&gate.to_string(), &other_secret())
        .send(&app)
        .await;
    assert_invalid_client(&front, &got);
    let got = Call::form(&post_form(&gate, "anything")).send(&app).await;
    assert_invalid_client(&front, &got);
}

/// An app client with no redirect URIs is gate-only: a secret its configuration still holds
/// authenticates nowhere.
#[tokio::test]
async fn client_without_redirect_uris_never_authenticates() {
    let front = Front::new();
    let (id, secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let app = probe_app(&front);
    let ok = Call::form("grant_type=probe").basic(&id.to_string(), &secret);
    assert_eq!(ok.send(&app).await.0, StatusCode::OK);
    let mut cfg = (*front.config()).clone();
    let c = cfg.clients.iter_mut().find(|c| c.client_id == id).unwrap();
    c.redirect_uris.clear();
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    let basic = Call::form("grant_type=probe").basic(&id.to_string(), &secret);
    assert_invalid_client(&front, &basic.send(&app).await);
    assert_invalid_client(
        &front,
        &Call::form(&post_form(&id, &secret)).send(&app).await,
    );
}

#[tokio::test]
async fn both_methods_refused() {
    let front = Front::new();
    let (id, secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let app = probe_app(&front);
    let got = Call::form(&format!("grant_type=probe&client_secret={secret}"))
        .basic(&id.to_string(), &secret)
        .send(&app)
        .await;
    assert_invalid_client(&front, &got);
}

#[tokio::test]
async fn form_client_id_must_equal_basic_user() {
    let front = Front::new();
    let (a, secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let (b, _) = app_client(&front, "blog", "https://b.example.com/cb");
    let app = probe_app(&front);
    let (with_b, with_a) = (
        format!("grant_type=probe&client_id={b}"),
        format!("grant_type=probe&client_id={a}"),
    );
    let other = Call::form(&with_b).basic(&a.to_string(), &secret);
    assert_invalid_client(&front, &other.send(&app).await);
    let same = Call::form(&with_a).basic(&a.to_string(), &secret);
    assert_eq!(same.send(&app).await.0, StatusCode::OK);
}

/// Rotates `id`'s secret as `client.rotate` would: the old hash becomes the previous one,
/// valid until `now + 3600`. Returns the new secret and that deadline.
fn rotate(front: &Front, id: ClientId) -> (String, u64) {
    let secret = format!("nbmcs_{}", URL_SAFE_NO_PAD.encode([9u8; 32]));
    let hash: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
    let until = u64::try_from(front.clock.now() + 3_600).unwrap();
    let mut cfg = (*front.config()).clone();
    let c = cfg.clients.iter_mut().find(|c| c.client_id == id).unwrap();
    c.prev_secret_hash = c.secret_hash.take();
    c.secret_hash = Some(Sha256Hex::from_bytes(&hash));
    c.prev_valid_until = Some(until);
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    (secret, until)
}

#[tokio::test]
async fn previous_secret_valid_only_within_grace() {
    let front = Front::new();
    let (id, old) = app_client(&front, "mobile", "https://m.example.com/cb");
    let (new, until) = rotate(&front, id);
    let app = probe_app(&front);
    front.clock.set(i64::try_from(until).unwrap() - 1);
    assert_eq!(
        Call::form(&post_form(&id, &old)).send(&app).await.0,
        StatusCode::OK
    );
    assert_eq!(
        Call::form(&post_form(&id, &new)).send(&app).await.0,
        StatusCode::OK
    );
    front.clock.set(i64::try_from(until).unwrap());
    assert_invalid_client(&front, &Call::form(&post_form(&id, &old)).send(&app).await);
    assert_eq!(
        Call::form(&post_form(&id, &new)).send(&app).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn invalidated_secrets_fail_and_log_fix() {
    let front = Front::new();
    let (id, secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let mut cfg = (*front.config()).clone();
    cfg.clients
        .iter_mut()
        .find(|c| c.client_id == id)
        .unwrap()
        .secrets_invalidated = true;
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    let app = probe_app(&front);
    let got = Call::form("grant_type=probe").basic(&id.to_string(), &secret);
    assert_invalid_client(&front, &got.send(&app).await);
    let lines = front.cap.lines();
    let fix = lines
        .iter()
        .find(|l| l["event"] == "client_secrets_invalidated")
        .expect("the operator line");
    let msg = fix["msg"].as_str().unwrap();
    assert!(msg.contains("Rotate this client's secret with client.rotate."));
    assert!(msg.contains(&id.to_string()));
    let failed = lines
        .iter()
        .find(|l| l["event"] == "client_auth_failed")
        .expect("the failure line");
    assert_eq!(failed["route"], "/r/{realm}/token");
    let text = log_text(&front);
    assert!(!text.contains(&secret) && !text.contains("nbmcs_"));
    assert!(!text.to_lowercase().contains("basic "));
}

#[test]
fn basic_halves_are_form_decoded() {
    let id = unknown_client(1);
    let mut headers = HeaderMap::new();
    let pair = format!("{id}:a%2Bb+c%3A");
    let value = format!("Basic {}", STANDARD.encode(pair));
    headers.insert("authorization", HeaderValue::try_from(value).unwrap());
    let Presented { client_id, secret } = presented(&headers, &Form::default()).unwrap();
    assert_eq!(client_id, id);
    assert_eq!(secret, "a+b c:");
}

#[tokio::test]
async fn basic_halves_are_form_decoded_end_to_end() {
    let front = Front::new();
    let (id, secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let app = probe_app(&front);
    let escaped: String = secret.bytes().map(|b| format!("%{b:02X}")).collect();
    let got = Call::form("grant_type=probe").basic(&id.to_string(), &escaped);
    assert_eq!(got.send(&app).await.0, StatusCode::OK);
}

#[tokio::test]
async fn client_auth_failures_throttle_wrong_secrets_never_the_right_one() {
    let front = Front::new();
    let (a, a_secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let (b, b_secret) = app_client(&front, "blog", "https://b.example.com/cb");
    let app = probe_app(&front);
    // Per client: five failures, then a wrong secret from anywhere is throttled.
    for _ in 0..5 {
        let got = Call::form(&post_form(&a, &other_secret())).send(&app).await;
        assert_invalid_client(&front, &got);
    }
    let sixth = Call::form(&post_form(&a, &other_secret()))
        .from(11)
        .send(&app)
        .await;
    assert_eq!(sixth.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(sixth.2.get("retry-after").unwrap(), "60");
    // The right secret still authenticates: failures by others never lock the client out.
    let right = Call::form(&post_form(&a, &a_secret))
        .from(12)
        .send(&app)
        .await;
    assert_eq!(right.0, StatusCode::OK);
    // Per IP: twenty failures across clients from one address.
    for n in 0..20 {
        let got = Call::form(&post_form(&unknown_client(n + 1), &other_secret()))
            .from(20)
            .send(&app)
            .await;
        assert_invalid_client(&front, &got);
    }
    let blocked = Call::form(&post_form(&b, &other_secret()))
        .from(20)
        .send(&app)
        .await;
    assert_eq!(blocked.0, StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.2.get("retry-after").is_some());
    // The right secret from the same address still authenticates.
    let shared = Call::form(&post_form(&b, &b_secret))
        .from(20)
        .send(&app)
        .await;
    assert_eq!(shared.0, StatusCode::OK);
    let elsewhere = Call::form(&post_form(&b, &b_secret))
        .from(30)
        .send(&app)
        .await;
    assert_eq!(elsewhere.0, StatusCode::OK);
    assert!(!log_text(&front).contains(&a_secret));
}

#[tokio::test]
async fn token_wrong_content_type_or_repeated_param_refused() {
    let front = Front::new();
    let (id, secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let app = router::build(front.state.clone());
    let invalid_request = |got: &(StatusCode, Value, HeaderMap)| {
        assert_eq!(got.0, StatusCode::BAD_REQUEST, "{:?}", got.1);
        assert_eq!(got.1["error"], "invalid_request");
        assert_eq!(got.2.get("cache-control").unwrap(), "no-store");
    };
    let form = post_form(&id, &secret);
    let mut json = Call::form(&form);
    json.content_type = Some("application/json");
    invalid_request(&json.send(&app).await);
    let mut bare = Call::form(&form);
    bare.content_type = None;
    invalid_request(&bare.send(&app).await);
    let twice = format!("{form}&grant_type=authorization_code");
    invalid_request(&Call::form(&twice).send(&app).await);
    let id_twice = format!("{form}&client_id={id}");
    invalid_request(&Call::form(&id_twice).send(&app).await);
    let mut charset = Call::form(&form);
    charset.content_type = Some("Application/X-WWW-Form-Urlencoded; charset=UTF-8");
    let got = charset.send(&app).await;
    assert_eq!(got.1["error"], "unsupported_grant_type", "{:?}", got.1);
}

#[tokio::test]
async fn token_route_authenticates_before_the_grant() {
    let front = Front::new();
    let (id, secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let app = router::build(front.state.clone());
    let bad = Call::form(&post_form(&id, &other_secret()))
        .send(&app)
        .await;
    assert_invalid_client(&front, &bad);
    let ok = Call::form(&post_form(&id, &secret)).send(&app).await;
    assert_eq!(ok.0, StatusCode::BAD_REQUEST);
    assert_eq!(ok.1["error"], "unsupported_grant_type");
    let missing = format!("client_id={id}&client_secret={secret}");
    let got = Call::form(&missing).send(&app).await;
    assert_eq!(got.1["error"], "invalid_request");
    let lines = front.cap.lines();
    assert!(lines.iter().all(|l| l["event"] != "request_rejected"));
}

#[tokio::test]
async fn unknown_client_ids_count_only_per_ip() {
    let front = Front::new();
    let (a, a_secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let app = probe_app(&front);
    let realm_id = front.env.id;
    let volume_keys = || front.state.volume().token_per_client.keys(&realm_id);
    // One fabricated id from six addresses: never throttled per client, never a volume key.
    let ghost = unknown_client(1);
    for ip in 40..46 {
        let got = Call::form(&post_form(&ghost, &other_secret()))
            .from(ip)
            .send(&app)
            .await;
        assert_invalid_client(&front, &got);
    }
    assert_eq!(front.query_i64("SELECT COUNT(*) FROM rate_buckets"), 6);
    assert_eq!(volume_keys(), 0);
    // A registered client gets both per-client counters.
    let got = Call::form(&post_form(&a, &other_secret()))
        .from(50)
        .send(&app)
        .await;
    assert_invalid_client(&front, &got);
    assert_eq!(front.query_i64("SELECT COUNT(*) FROM rate_buckets"), 8);
    // A wrong secret never uses up the client's own request volume.
    assert_eq!(volume_keys(), 0);
    assert_eq!(
        Call::form(&post_form(&a, &a_secret))
            .from(51)
            .send(&app)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(volume_keys(), 1);
}

/// A body that arrives when its sender sends it.
struct Held(Option<tokio::sync::oneshot::Receiver<axum::body::Bytes>>);

impl axum::body::HttpBody for Held {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use std::future::Future as _;
        let Some(rx) = self.0.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        match std::pin::Pin::new(rx).poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(got) => {
                self.0 = None;
                std::task::Poll::Ready(got.ok().map(|b| Ok(hyper::body::Frame::data(b))))
            }
        }
    }
}

#[tokio::test]
async fn a_body_sent_late_is_judged_by_the_configuration_when_it_arrives() {
    let front = Front::new();
    let (id, secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let app = probe_app(&front);
    let (send, held) = tokio::sync::oneshot::channel();
    let mut b = proxied("POST", PATH, AUTH);
    b.headers_mut()
        .unwrap()
        .insert("x-forwarded-for", "192.0.2.1".parse().unwrap());
    let req = b
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::new(Held(Some(held))))
        .unwrap();
    let pending = tokio::spawn(app.clone().oneshot(req));
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    // While the body is held, the secret is replaced with no grace for the old one.
    let mut cfg = (*front.config()).clone();
    let c = cfg.clients.iter_mut().find(|c| c.client_id == id).unwrap();
    c.secret_hash = Some(Sha256Hex::from_bytes(&[3u8; 32]));
    c.prev_secret_hash = None;
    c.prev_valid_until = None;
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    send.send(post_form(&id, &secret).into()).unwrap();
    let resp = pending.await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let got: Value = serde_json::from_str(&body(resp).await).unwrap();
    assert_eq!(got["error"], "invalid_client");
}

/// Only a request whose secret verifies moves to its client's share; a wrong secret, even
/// one naming a real client, stays in its address's share.
#[tokio::test]
async fn only_a_verified_secret_reaches_the_client_share() {
    let front = Front::new();
    let (id, secret) = app_client(&front, "shop-app", "https://app.example.com/cb");
    let app = probe_app(&front);
    let got = Call::form(&post_form(&id, &secret)).send(&app).await;
    assert_eq!(got.0, StatusCode::OK, "{:?}", got.1);
    assert_eq!(got.2["x-test-share"], "client");
    let got = Call::form(&post_form(&id, &other_secret()))
        .send(&app)
        .await;
    assert_invalid_client(&front, &got);
    assert_eq!(got.2["x-test-share"], "source");
}
