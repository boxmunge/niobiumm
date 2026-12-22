//! OIDC scenario helpers for the end-to-end tests of the token tail: a realm with one app
//! client, an enrolled member, grants, `/token`, `/revoke`, userinfo and the journal.
use super::browser::{invite, query_param, Browser, AUTH, PROXY_TOKEN};
use base64::Engine as _;
use nbm_testkit::http::{Req, Resp};
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::Harness;
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const CB: &str = "https://shop.example.com/auth/callback";
pub const SIGNED_OUT: &str = "https://shop.example.com/signed-out";
const VERIFIER: &str = "dBjftJeZ4CVP-mJ92K9qqUMuRoHf3VUnnl8kqo7XvRg";
/// `base64url(sha256(VERIFIER))`.
const CHALLENGE: &str = "qmNrTrZj6rqt1FbRXebkS2SRmGFoBowudXHd-Om_YHo";

/// A realm's app client labelled `shop`, as `realm.apply` minted it.
pub struct App {
    pub realm: String,
    pub id: String,
    pub secret: String,
}

/// Creates realm `slug` with one app client `shop`, registered for [`CB`] and [`SIGNED_OUT`].
pub fn realm(h: &Harness, slug: &str) -> App {
    realm_with_routes(h, slug, json!([]))
}

/// [`realm`], with `routes` as the `shop` client's gate routes.
pub fn realm_with_routes(h: &Harness, slug: &str, routes: Value) -> App {
    let mut shop = super::client("shop", "shop.example.com", &["member"], routes);
    shop["post_logout_redirect_uris"] = json!([SIGNED_OUT]);
    let spec = json!({
        "auth_host": AUTH, "display_name": slug, "roles": ["member"], "clients": [shop],
    });
    let r = h.admin(
        "realm.apply",
        super::apply_args(slug, 0, spec, Some("shop")),
    );
    let secret = r["secret"]["client_secret"].as_str().unwrap().to_owned();
    h.note_secret(&secret);
    App {
        realm: slug.to_owned(),
        id: r["secret"]["client_id"].as_str().unwrap().to_owned(),
        secret,
    }
}

/// Creates realm `slug` and enrols `br` in it as a member called `name`.
pub fn enrolled<'h>(
    h: &'h Harness,
    br: &mut Browser<'h>,
    slug: &str,
    name: &str,
) -> (App, TestAuthenticator) {
    let app = realm(h, slug);
    let mut auth = TestAuthenticator::new();
    let (status, v) = br.enrol(&invite(h, slug), &mut auth, name);
    assert_eq!(status, 200, "{v}");
    (app, auth)
}

/// The authorize parameters for `app`.
fn params(app: &App) -> Vec<(&str, &str)> {
    vec![
        ("response_type", "code"),
        ("client_id", app.id.as_str()),
        ("redirect_uri", CB),
        ("scope", "openid profile"),
        ("state", "st-1"),
        ("nonce", "n-1"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]
}

/// Form-posts to `/r/<realm>/<path>` with `app`'s credentials as Basic auth.
fn post(h: &Harness, realm: &str, path: &str, app: &App, form: &[(&str, &str)]) -> Resp {
    let basic =
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", app.id, app.secret));
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    h.send(
        &Req::new("POST", &format!("/r/{realm}/{path}"))
            .proxied(AUTH, PROXY_TOKEN)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Authorization", format!("Basic {basic}"))
            .body(body),
    )
}

/// `POST /r/<realm>/token` as `app`: the status and JSON body. Every token in it is noted.
pub fn token(h: &Harness, realm: &str, app: &App, form: &[(&str, &str)]) -> (u16, Value) {
    let r = post(h, realm, "token", app, form);
    assert_eq!(r.header("cache-control"), Some("no-store"));
    let v: Value = serde_json::from_str(&r.text()).unwrap();
    for name in ["id_token", "access_token", "refresh_token"] {
        if let Some(t) = v[name].as_str() {
            h.note_secret(t);
        }
    }
    (r.status, v)
}

pub fn refresh(h: &Harness, realm: &str, app: &App, refresh_token: &str) -> (u16, Value) {
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    token(h, realm, app, &form)
}

pub fn assert_error(got: &(u16, Value), status: u16, error: &str) {
    assert_eq!(got.0, status, "{}", got.1);
    assert_eq!(got.1["error"], error, "{}", got.1);
}

/// The authorize path for `app`, with PKCE.
pub fn authorize_path(app: &App) -> String {
    let q = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params(app))
        .finish();
    format!("/r/{}/authorize?{q}", app.realm)
}

/// A code for `br`'s session at `app` (silent sign-on), not exchanged; `follow` notes it.
pub fn code(br: &mut Browser<'_>, app: &App) -> String {
    let resp = br.follow(&authorize_path(app));
    assert_eq!(resp.status, 302, "{}", resp.text());
    query_param(resp.header("location").unwrap(), "code").expect("a code")
}

/// Exchanges `code` at `/token` as `app`.
pub fn exchange(h: &Harness, app: &App, code: &str) -> (u16, Value) {
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", CB),
        ("code_verifier", VERIFIER),
    ];
    token(h, &app.realm, app, &form)
}

/// A grant for `br`'s session at `app`: authorize (silent sign-on) and exchange the code.
pub fn grant(h: &Harness, br: &mut Browser<'_>, app: &App) -> Value {
    let c = code(br, app);
    let (status, v) = exchange(h, app, &c);
    assert_eq!(status, 200, "{v}");
    v
}

/// `POST /r/<realm>/revoke` as `app`, with an optional `token_type_hint`.
pub fn revoke(h: &Harness, realm: &str, app: &App, tok: &str, hint: Option<&str>) -> Resp {
    let mut form = vec![("token", tok)];
    form.extend(hint.map(|v| ("token_type_hint", v)));
    post(h, realm, "revoke", app, &form)
}

/// `GET /r/<realm>/userinfo`, with a bearer token when given.
pub fn userinfo(h: &Harness, realm: &str, bearer: Option<&str>) -> Resp {
    let mut req = Req::get(&format!("/r/{realm}/userinfo")).proxied(AUTH, PROXY_TOKEN);
    if let Some(t) = bearer {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    h.send(&req)
}

/// The claims of `jws`, unverified (the main flow test verifies signatures).
pub fn claims(jws: &str) -> Value {
    let payload = jws.split('.').nth(1).expect("a JWS payload");
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    serde_json::from_slice(&raw).unwrap()
}

/// Every line of the box's one realm journal, once `admin` has flushed it.
pub fn journal(h: &Harness) -> Vec<Value> {
    super::wait_flushed(h);
    let id = h.admin("health", json!({}))["realms"][0]["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let text = std::fs::read_to_string(h.lib(&format!("journal/{id}.jsonl"))).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The lines of `journal` for `event`.
pub fn events<'a>(lines: &'a [Value], event: &str) -> Vec<&'a Value> {
    lines.iter().filter(|l| l["event"] == event).collect()
}

/// `GET /r/<realm>/jwks`.
pub fn jwks(h: &Harness, realm: &str) -> Value {
    let r = h.send(&Req::get(&format!("/r/{realm}/jwks")).proxied(AUTH, PROXY_TOKEN));
    assert_eq!(r.status, 200, "{}", r.text());
    serde_json::from_str(&r.text()).unwrap()
}

/// The `kid`s of a JWKS.
pub fn kids(jwks: &Value) -> BTreeSet<String> {
    (jwks["keys"].as_array().unwrap().iter())
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect()
}

/// Verifies `jws` (ES256) against `jwks` with `iss` and `aud`: the claims, or why not.
pub fn verify_with(jwks: &Value, jws: &str, issuer: &str, aud: &str) -> Result<Value, String> {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation};
    let header = jsonwebtoken::decode_header(jws).map_err(|e| format!("header: {e}"))?;
    let kid = header.kid.ok_or("no kid")?;
    let key = (jwks["keys"].as_array().unwrap().iter())
        .find(|k| k["kid"] == kid.as_str())
        .ok_or_else(|| format!("no key for kid {kid}"))?;
    let decoding =
        DecodingKey::from_ec_components(key["x"].as_str().unwrap(), key["y"].as_str().unwrap())
            .map_err(|e| format!("key: {e}"))?;
    let mut v = Validation::new(Algorithm::ES256);
    v.set_issuer(&[issuer]);
    v.set_audience(&[aud]);
    jsonwebtoken::decode::<Value>(jws, &decoding, &v)
        .map(|d| d.claims)
        .map_err(|e| format!("bad token: {e}"))
}

/// A token [`verify_with`] refuses because its key is gone, not for its audience or expiry.
pub fn assert_no_key(r: Result<Value, String>) {
    let e = r.expect_err("the token verifies");
    assert!(e.starts_with("no key for kid"), "{e}");
}
