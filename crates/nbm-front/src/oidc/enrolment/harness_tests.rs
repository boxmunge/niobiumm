//! The enrolment test harness: app clients with `enrolment`, enrolments written straight to the
//! store, and a browser that walks authorize, the enrolment page and its ceremony.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::harness::{Browser, Front};
use crate::http::router;
use crate::http::test_env::{body, proxied, AUTH};
use crate::oidc::harness::app_client;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_store::enrolments::{self, NewEnrolment};
use nbm_store::{write_config, EnrolmentCfg, RealmConfig, RoleEntry, RoleState};
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_types::{ClientId, Clock, InviteId, RoleName};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

pub const CB: &str = "https://shop.example.com/cb";
pub const ORIGIN: &str = "https://auth.example.com";
pub const AUTHZ: &str = "__Host-nbm-authz-shop";
pub const PAGE: &str = "/r/shop/enrolment";
pub const VERIFIER: &str = "dBjftJeZ4CVP-mJ92K9qqUMuRoHf3VUnnl8kqo7XvRg";
/// `base64url(sha256(VERIFIER))`.
pub const CHALLENGE: &str = "qmNrTrZj6rqt1FbRXebkS2SRmGFoBowudXHd-Om_YHo";
pub const REFUSED: &str = "The sign-up link has expired or was already used.";

pub fn role(n: &str) -> RoleName {
    RoleName::parse(n).unwrap()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

/// Edits the realm configuration on disk; the front's cache re-reads it.
pub fn edit(front: &Front, f: impl FnOnce(&mut RealmConfig)) {
    let mut cfg = (*front.config()).clone();
    f(&mut cfg);
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
}

/// The realm gains the active roles `member` and `admin` beside `staff`.
pub fn with_roles(front: &Front) {
    edit(front, |cfg| {
        for name in ["member", "admin"] {
            cfg.roles.push(RoleEntry {
                name: role(name),
                state: RoleState::Active,
                disabled_at: None,
                created_at: 1,
            });
        }
    });
}

/// An app client redirecting to `cb`, allowed `staff` and `member`, whose `enrolment` grants
/// `roles`.
pub fn enrolling(front: &Front, label: &str, cb: &str, roles: &[&str]) -> (ClientId, String) {
    let (id, secret) = app_client(front, label, cb);
    edit(front, |cfg| {
        let c = cfg.clients.iter_mut().find(|c| c.client_id == id).unwrap();
        c.allowed_roles = vec![role("staff"), role("member")];
        c.enrolment = Some(EnrolmentCfg {
            roles: roles.iter().map(|r| role(r)).collect(),
            name_hint: true,
        });
    });
    (id, secret)
}

/// A fresh enrolment token's text.
pub fn new_token() -> String {
    format!("nbmen_{}", URL_SAFE_NO_PAD.encode(random::<32>()))
}

/// Writes an enrolment for `client` with `token`, expiring at `expires_at`.
pub async fn enrolment_with(
    front: &Front,
    client: ClientId,
    token: &str,
    roles: &[&str],
    hint: Option<&str>,
    expires_at: i64,
) -> InviteId {
    let invite_id = nbm_store::invite_token::new_invite_id().unwrap();
    let row = NewEnrolment {
        invite_id,
        token_hash: Sha256::digest(token.as_bytes()).into(),
        client_id: client,
        roles: roles.iter().map(|r| role(r)).collect(),
        name_hint: hint.map(str::to_owned),
        created_at: front.clock.now() - 10,
        expires_at,
    };
    front
        .realm()
        .await
        .store
        .write(move |tx| enrolments::insert(tx, &row))
        .await
        .unwrap();
    invite_id
}

/// A live enrolment for `client` (fifteen minutes), returning its token and id.
pub async fn enrolment(
    front: &Front,
    client: ClientId,
    roles: &[&str],
    hint: Option<&str>,
) -> (String, InviteId) {
    let token = new_token();
    let at = front.clock.now() + 900;
    let id = enrolment_with(front, client, &token, roles, hint, at).await;
    (token, id)
}

/// Whether the enrolment is still unconsumed and unvoided.
pub fn live(front: &Front, id: &InviteId) -> bool {
    front.query_i64(&format!(
        "SELECT count(*) FROM invites WHERE invite_id = '{id}' AND consumed_at IS NULL \
         AND voided_at IS NULL"
    )) == 1
}

/// The authorize query for `client` and `cb` with `state`, then `extra` pairs.
pub fn query(client: &ClientId, cb: &str, state: &str, extra: &[(&str, &str)]) -> String {
    let client = client.to_string();
    let base = [
        ("response_type", "code"),
        ("client_id", client.as_str()),
        ("redirect_uri", cb),
        ("scope", "openid"),
        ("state", state),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ];
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(base.iter().chain(extra.iter()))
        .finish()
}

/// `GET /authorize` with `enrolment=token` and `state`.
pub async fn authorize(
    b: &mut Browser,
    client: &ClientId,
    cb: &str,
    token: &str,
    state: &str,
) -> (StatusCode, HeaderMap) {
    let q = query(client, cb, state, &[("enrolment", token)]);
    let (s, _, h) = b.get(&format!("/r/shop/authorize?{q}")).await;
    (s, h)
}

pub fn attr(html: &str, name: &str) -> String {
    html.split(&format!("{name}=\""))
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or_else(|| panic!("no {name} in {html}"))
        .to_owned()
}

/// The enrolment page, which must render.
pub async fn page(b: &mut Browser) -> String {
    let (status, html, _) = b.get(PAGE).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    html
}

/// Loads the page and starts its ceremony; returns the page and the start answer.
pub async fn start(b: &mut Browser) -> (String, Value) {
    let html = page(b).await;
    let (status, v, _) = b
        .post_json(
            &attr(&html, "data-start-url"),
            json!({"form_token": attr(&html, "data-start-token"), "txn": attr(&html, "data-txn")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    (html, v)
}

/// The finish body for a started ceremony: `auth` creates the passkey.
pub fn finish_body(html: &str, started: &Value, auth: &mut TestAuthenticator) -> Value {
    let cred = auth.register(&started["options"], ORIGIN, &Knobs::default());
    json!({"form_token": attr(html, "data-finish-token"), "ceremony": started["ceremony"],
           "credential": cred, "display_name": "Dee", "txn": attr(html, "data-txn")})
}

/// Starts and finishes the create path; returns the finish answer.
pub async fn create(b: &mut Browser, auth: &mut TestAuthenticator) -> (StatusCode, Value) {
    let (html, started) = start(b).await;
    let body = finish_body(&html, &started, auth);
    let (s, v, _) = b.post_json(&attr(&html, "data-finish-url"), body).await;
    (s, v)
}

/// The decoded query of a redirect to `cb`.
pub fn redirect(h: &HeaderMap, cb: &str) -> Vec<(String, String)> {
    let loc = h["location"].to_str().unwrap();
    let q = loc
        .strip_prefix(&format!("{cb}?"))
        .unwrap_or_else(|| panic!("{loc}"));
    form_urlencoded::parse(q.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

pub fn value<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// Whether `h` removes the transaction cookie.
pub fn clears_authz(h: &HeaderMap) -> bool {
    h.get_all("set-cookie").iter().any(|v| {
        let v = v.to_str().unwrap();
        v.starts_with(&format!("{AUTHZ}=;")) && v.ends_with("Max-Age=0")
    })
}

/// The staged journal events, by name, in order.
pub fn staged(front: &Front) -> Vec<String> {
    front
        .sql_blobs("SELECT event_json FROM journal_outbox ORDER BY staging_id")
        .iter()
        .map(|b| {
            let v: Value = serde_json::from_slice(b).unwrap();
            v["event"].as_str().unwrap().to_owned()
        })
        .collect()
}

/// Loads the page, then starts and finishes its sign-in for an existing member with `auth`'s
/// passkey; returns the finish answer.
pub async fn claim(b: &mut Browser, auth: &mut TestAuthenticator) -> (StatusCode, Value) {
    let html = page(b).await;
    let txn = attr(&html, "data-txn");
    let (status, started, _) = b
        .post_json(
            &attr(&html, "data-claim-start"),
            json!({"form_token": attr(&html, "data-start-token"), "txn": txn}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let cred = auth.authenticate(&started["options"], ORIGIN, &Knobs::default());
    let (s, v, _) = b
        .post_json(
            &attr(&html, "data-claim-finish"),
            json!({"form_token": attr(&html, "data-finish-token"),
                   "ceremony": started["ceremony"], "credential": cred, "txn": txn}),
        )
        .await;
    (s, v)
}

/// Exchanges `code` at `/token` for `client`; returns the `200` body.
pub async fn exchange(front: &Front, client: &ClientId, secret: &str, code: &str) -> Value {
    let form = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", CB),
            ("code_verifier", VERIFIER),
            ("client_id", &client.to_string()),
            ("client_secret", secret),
        ])
        .finish();
    let req = proxied("POST", "/r/shop/token", AUTH)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let resp = router::build(front.state.clone())
        .oneshot(req)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    serde_json::from_str(&body(resp).await).unwrap()
}
