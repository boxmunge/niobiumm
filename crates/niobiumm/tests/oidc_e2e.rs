#![allow(
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! The OIDC core end to end against the real binary: discovery, the JWKS, authorize through a
//! passkey sign-in and silent sign-on, the code grant with both client authentication methods,
//! and cross-realm isolation on one auth host (R19, authorize half: colliding user ids, credential
//! ids, client labels, codes, session and authorization cookies; gate route ids are tested with the gate).
//! Every code, token and cookie value is noted, and each test ends with the secret scan; the
//! code flow's journals are checked against contract v2's line schema.
mod support;
use base64::Engine as _;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use nbm_testkit::http::{Req, Resp};
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use support::browser::{invite, query_param, Browser, AUTH, PROXY_TOKEN};

const CB: &str = "https://shop.example.com/auth/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mJ92K9qqUMuRoHf3VUnnl8kqo7XvRg";
/// `base64url(sha256(VERIFIER))`.
const CHALLENGE: &str = "qmNrTrZj6rqt1FbRXebkS2SRmGFoBowudXHd-Om_YHo";

/// A realm's app client labelled `shop`, as `realm.apply` minted it.
struct App {
    realm: String,
    issuer: String,
    id: String,
    secret: String,
}

/// Creates realm `slug` on the shared auth host with one app client labelled `shop` (the same
/// label and redirect URI in every realm) and mints its secret.
fn realm(h: &Harness, slug: &str) -> App {
    let spec = json!({
        "auth_host": AUTH, "display_name": slug, "roles": ["member"],
        "clients": [support::client("shop", "shop.example.com", &["member"], json!([]))],
    });
    let r = h.admin(
        "realm.apply",
        support::apply_args(slug, 0, spec, Some("shop")),
    );
    let secret = r["secret"]["client_secret"].as_str().unwrap().to_owned();
    h.note_secret(&secret);
    App {
        realm: slug.to_owned(),
        issuer: r["issuer"].as_str().unwrap().to_owned(),
        id: r["secret"]["client_id"].as_str().unwrap().to_owned(),
        secret,
    }
}

/// The authorize parameters for `app` with `extra` appended.
fn params<'a>(app: &'a App, extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut p = vec![
        ("response_type", "code"),
        ("client_id", app.id.as_str()),
        ("redirect_uri", CB),
        ("scope", "openid profile"),
        ("state", "st-1"),
        ("nonce", "n-1"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ];
    p.extend_from_slice(extra);
    p
}

/// The code of an authorize `302` to `app`'s callback, after checking `state` and `iss`.
fn code_of(resp: &Resp, app: &App) -> String {
    assert_eq!(resp.status, 302, "{}", resp.text());
    let loc = resp.header("location").unwrap();
    assert!(loc.starts_with(&format!("{CB}?")), "{loc}");
    assert_eq!(query_param(loc, "state").as_deref(), Some("st-1"));
    assert_eq!(
        query_param(loc, "iss").as_deref(),
        Some(app.issuer.as_str())
    );
    query_param(loc, "code").expect("a code")
}

fn is_page(resp: &Resp, mode: &str) -> bool {
    resp.status == 200 && resp.text().contains(&format!("data-mode=\"{mode}\""))
}

fn get_json(h: &Harness, path: &str) -> Value {
    let r = h.send(&Req::get(path).proxied(AUTH, PROXY_TOKEN));
    assert_eq!(r.status, 200, "{path}: {}", r.text());
    serde_json::from_str(&r.text()).unwrap()
}

/// Client authentication at `/token`.
enum Auth<'a> {
    Basic(&'a str, &'a str),
    Post(&'a str, &'a str),
}

/// `POST /r/<realm>/token`: the status and JSON body. Every token in a `200` is noted.
fn token(h: &Harness, realm: &str, form: &[(&str, &str)], auth: &Auth) -> (u16, Value) {
    let mut pairs = form.to_vec();
    let mut req = Req::new("POST", &format!("/r/{realm}/token"))
        .proxied(AUTH, PROXY_TOKEN)
        .header("Content-Type", "application/x-www-form-urlencoded");
    match *auth {
        Auth::Basic(id, secret) => {
            let b = base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"));
            req = req.header("Authorization", format!("Basic {b}"));
        }
        Auth::Post(id, secret) => pairs.extend([("client_id", id), ("client_secret", secret)]),
    }
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let r = h.send(&req.body(body));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    let v: Value = serde_json::from_str(&r.text()).unwrap();
    for name in ["id_token", "access_token", "refresh_token"] {
        if let Some(t) = v[name].as_str() {
            h.note_secret(t);
        }
    }
    (r.status, v)
}

fn exchange(h: &Harness, realm: &str, code: &str, auth: &Auth) -> (u16, Value) {
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", CB),
        ("code_verifier", VERIFIER),
    ];
    token(h, realm, &form, auth)
}

fn assert_error(got: &(u16, Value), status: u16, error: &str) {
    assert_eq!(got.0, status, "{}", got.1);
    assert_eq!(got.1["error"], error, "{}", got.1);
}

/// Verifies `jws` with `jsonwebtoken` against the key `GET <realm>/jwks` names: ES256, header
/// `typ`, `iss` and `aud` as `app` expects, unexpired. Returns the claims.
fn verify(h: &Harness, app: &App, jws: &str, typ: &str) -> Value {
    let header = jsonwebtoken::decode_header(jws).unwrap();
    assert_eq!(header.alg, Algorithm::ES256);
    assert_eq!(header.typ.as_deref(), Some(typ));
    let kid = header.kid.expect("a kid");
    let jwks = get_json(h, &format!("/r/{}/jwks", app.realm));
    let key = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == kid.as_str())
        .unwrap_or_else(|| panic!("no key {kid} in {jwks}"));
    let decoding =
        DecodingKey::from_ec_components(key["x"].as_str().unwrap(), key["y"].as_str().unwrap())
            .unwrap();
    let mut v = Validation::new(Algorithm::ES256);
    v.set_issuer(&[&app.issuer]);
    v.set_audience(&[&app.id]);
    jsonwebtoken::decode::<Value>(jws, &decoding, &v)
        .unwrap_or_else(|e| panic!("{typ} does not verify: {e}"))
        .claims
}

/// The value of cookie `name` in `b`'s jar.
fn cookie(b: &Browser, name: &str) -> String {
    b.jar
        .get(name)
        .unwrap_or_else(|| panic!("no {name}"))
        .clone()
}

#[test]
fn oidc_code_flow_end_to_end() {
    let h = Harness::start(support::BIN, &[Role::Signer, Role::Admin, Role::Front]);
    let app = realm(&h, "acme");
    let disc = get_json(&h, "/r/acme/.well-known/openid-configuration");
    assert_eq!(disc["issuer"], app.issuer.as_str());
    assert_eq!(app.issuer, "https://auth.example.com/r/acme");
    assert_eq!(disc["token_endpoint"], format!("{}/token", app.issuer));
    let mut auth = TestAuthenticator::new();
    let mut b = Browser::new(&h, "192.0.2.31");
    let (status, v) = b.enrol(&invite(&h, "acme"), &mut auth, "Ann");
    assert_eq!(status, 200, "{v}");
    let (status, v) = b.account_action("acme", "sign-out", json!({}));
    assert_eq!(status, 200, "{v}");

    // Signed out: authorize seals the request and sends the browser to sign in.
    let resp = b.authorize("acme", &params(&app, &[]));
    assert!(is_page(&resp, "sign-in"), "{}", resp.text());
    assert!(b.jar.contains_key("__Host-nbm-authz-acme"));
    let resp = b.sign_in_and_continue("acme", &mut auth);
    let code = code_of(&resp, &app);
    assert_eq!(code.strip_prefix("nbmac_").unwrap().len(), 43);
    assert!(
        !b.jar.contains_key("__Host-nbm-authz-acme"),
        "continue drops it"
    );

    let got = exchange(&h, "acme", &code, &Auth::Basic(&app.id, &app.secret));
    assert_eq!(got.0, 200, "{}", got.1);
    let v = &got.1;
    assert_eq!(
        (&v["token_type"], &v["expires_in"]),
        (&json!("Bearer"), &json!(300))
    );
    assert_eq!(v["scope"], "openid profile");
    assert!(v["refresh_token"].as_str().unwrap().starts_with("nbmrt_"));
    let id = verify(&h, &app, v["id_token"].as_str().unwrap(), "JWT");
    let member = &h.admin("member.list", json!({"realm": "acme"}))["members"][0];
    assert_eq!(id["sub"], member["user_id"], "{member}");
    assert_eq!(id["azp"], app.id.as_str());
    assert_eq!((&id["nonce"], &id["name"]), (&json!("n-1"), &json!("Ann")));
    assert_eq!(
        id["exp"].as_i64().unwrap() - id["iat"].as_i64().unwrap(),
        300
    );
    let at = verify(&h, &app, v["access_token"].as_str().unwrap(), "at+jwt");
    assert_eq!((&at["sub"], &at["sid"]), (&id["sub"], &id["sid"]));

    // Single use. The refresh grant rotates its token (the tail is in oidc_tail_e2e).
    assert_error(
        &exchange(&h, "acme", &code, &Auth::Basic(&app.id, &app.secret)),
        400,
        "invalid_grant",
    );
    let refresh = [
        ("grant_type", "refresh_token"),
        ("refresh_token", v["refresh_token"].as_str().unwrap()),
    ];
    let got = token(&h, "acme", &refresh, &Auth::Basic(&app.id, &app.secret));
    assert_eq!(got.0, 200, "{}", got.1);
    assert_ne!(got.1["refresh_token"], v["refresh_token"]);

    // Signed in: silent sign-on, exchanged with client_secret_post.
    let resp = b.authorize("acme", &params(&app, &[]));
    let code = code_of(&resp, &app);
    let got = exchange(&h, "acme", &code, &Auth::Post(&app.id, &app.secret));
    assert_eq!(got.0, 200, "{}", got.1);
    let id2 = verify(&h, &app, got.1["id_token"].as_str().unwrap(), "JWT");
    assert_eq!((&id2["sub"], &id2["sid"]), (&id["sub"], &id["sid"]));

    support::wait_flushed(&h);
    support::journal_lines_match_contract_schema(&h);
    b.note_cookies();
    assert!(h.scan_all().is_empty());
}

/// Realms `a` and `b` on one auth host, each with a client labelled `shop` on the same redirect
/// URI, and in both the same member: `b` holds a copy of the user and credential rows `a`
/// enrolled, so the user id and the credential id collide. The browser is signed in to `a`.
fn two_realms<'h>(h: &'h Harness, auth: &mut TestAuthenticator) -> (App, App, Browser<'h>) {
    let (a, b) = (realm(h, "a"), realm(h, "b"));
    let mut br = Browser::new(h, "192.0.2.41");
    let (status, v) = br.enrol(&invite(h, "a"), auth, "Ann");
    assert_eq!(status, 200, "{v}");
    let store = |app: &App| {
        let id = h.admin("realm.status", json!({"realm": app.realm}))["realm_id"]
            .as_str()
            .unwrap()
            .to_owned();
        h.lib(&format!("data/realms/{id}.sqlite"))
    };
    let conn = rusqlite::Connection::open(store(&b)).unwrap();
    conn.execute("ATTACH DATABASE ?1 AS a", [store(&a).to_str().unwrap()])
        .unwrap();
    conn.execute_batch(
        "INSERT INTO users SELECT * FROM a.users;
         INSERT INTO credentials SELECT * FROM a.credentials;",
    )
    .unwrap();
    let same: i64 = conn
        .query_row(
            "SELECT count(*) FROM credentials c JOIN a.credentials o \
             ON c.user_id = o.user_id AND c.credential_id = o.credential_id",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(same, 1, "the user and credential ids collide");
    (a, b, br)
}

#[test]
fn r19_colliding_ids_across_realms() {
    let h = Harness::start(support::BIN, &[Role::Signer, Role::Admin, Role::Front]);
    let mut auth = TestAuthenticator::new();
    let (a, b, mut br) = two_realms(&h, &mut auth);
    let code = code_of(&br.authorize("a", &params(&a, &[])), &a);

    // A's code at B, with B's own credentials: B has no such code.
    assert_error(
        &exchange(&h, "b", &code, &Auth::Basic(&b.id, &b.secret)),
        400,
        "invalid_grant",
    );
    // A's credentials at B: B's client with A's secret, and A's client id itself.
    for auth in [
        Auth::Basic(&b.id, &a.secret),
        Auth::Post(&b.id, &a.secret),
        Auth::Basic(&a.id, &a.secret),
    ] {
        assert_error(&exchange(&h, "b", &code, &auth), 401, "invalid_client");
    }
    // None of that touched A: its code still exchanges there, once.
    let got = exchange(&h, "a", &code, &Auth::Basic(&a.id, &a.secret));
    assert_eq!(got.0, 200, "{}", got.1);
    verify(&h, &a, got.1["id_token"].as_str().unwrap(), "JWT");

    // A's session cookie, sent to B under B's name, is no session there: B seals its own
    // transaction and asks for a sign-in.
    let session = cookie(&br, "__Host-nbm-s-a");
    let mut other = Browser::new(&h, "192.0.2.42");
    other.jar.insert("__Host-nbm-s-b".into(), session);
    let resp = other.authorize("b", &params(&b, &[]));
    assert!(is_page(&resp, "sign-in"), "{}", resp.text());
    assert!(other.jar.contains_key("__Host-nbm-authz-b"));

    // A's authorization cookie, sent to B's continue under B's name, resumes nothing.
    let resp = br.authorize("a", &params(&a, &[("prompt", "login")]));
    assert!(is_page(&resp, "confirm"), "{}", resp.text());
    let authz = cookie(&br, "__Host-nbm-authz-a");
    let mut thief = Browser::new(&h, "192.0.2.43");
    thief.jar.insert("__Host-nbm-authz-b".into(), authz);
    let resp = thief.follow("/r/b/authorize/continue");
    assert_eq!(resp.status, 400, "{}", resp.text());
    assert!(resp.text().contains("authorize-expired"), "{}", resp.text());
    assert!(h.scan_all().is_empty());
}

///: a browser holding authorization cookies for two realms and a session in
/// one. Each realm's continue reads only its own cookie, and `b` never issues a code from
/// `a`'s session.
#[test]
fn r19_authz_and_session_cookies_never_cross_realms() {
    let h = Harness::start(support::BIN, &[Role::Signer, Role::Admin, Role::Front]);
    let mut auth = TestAuthenticator::new();
    let (a, b, mut br) = two_realms(&h, &mut auth);
    // A confirm counts only when its ceremony is a whole second after the session's own
    // authentication (`min_auth = auth_time + 1`): enrolling signed A's
    // member in, so wait that second out or a fast runner bounces the confirm to sign-in.
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    let resp = br.authorize("a", &params(&a, &[("prompt", "login")]));
    assert!(is_page(&resp, "confirm"), "{}", resp.text());
    let resp = br.authorize("b", &params(&b, &[]));
    assert!(is_page(&resp, "sign-in"), "{}", resp.text());
    for name in ["__Host-nbm-authz-a", "__Host-nbm-authz-b", "__Host-nbm-s-a"] {
        assert!(br.jar.contains_key(name), "{name}");
    }
    assert!(!br.jar.contains_key("__Host-nbm-s-b"));

    // B's continue: no session in B, so sign in, whatever A holds.
    let resp = br.follow("/r/b/authorize/continue");
    assert!(is_page(&resp, "sign-in"), "{}", resp.text());
    // A's continue: A's transaction wants a fresh ceremony, so confirm mode.
    let resp = br.follow("/r/a/authorize/continue");
    assert!(is_page(&resp, "confirm"), "{}", resp.text());

    // Confirming in A answers A's transaction only; B's stays pending.
    let code_a = code_of(&br.sign_in_and_continue("a", &mut auth), &a);
    assert!(!br.jar.contains_key("__Host-nbm-authz-a"));
    assert!(br.jar.contains_key("__Host-nbm-authz-b"));
    let resp = br.follow("/r/b/authorize/continue");
    assert!(is_page(&resp, "sign-in"), "{}", resp.text());

    // Signing in to B answers B's transaction with B's code and issuer.
    let code_b = code_of(&br.sign_in_and_continue("b", &mut auth), &b);
    assert_error(
        &exchange(&h, "a", &code_b, &Auth::Basic(&a.id, &a.secret)),
        400,
        "invalid_grant",
    );
    assert_error(
        &exchange(&h, "b", &code_a, &Auth::Basic(&b.id, &b.secret)),
        400,
        "invalid_grant",
    );
    // The wrong realm never held either code, so each still exchanges where it was issued.
    let got = exchange(&h, "b", &code_b, &Auth::Basic(&b.id, &b.secret));
    assert_eq!(got.0, 200, "{}", got.1);
    let id_b = verify(&h, &b, got.1["id_token"].as_str().unwrap(), "JWT");
    let got = exchange(&h, "a", &code_a, &Auth::Basic(&a.id, &a.secret));
    assert_eq!(got.0, 200, "{}", got.1);
    let id_a = verify(&h, &a, got.1["id_token"].as_str().unwrap(), "JWT");
    // The same user id in both realms, but two sessions: each realm's own.
    assert_eq!(id_a["sub"], id_b["sub"]);
    assert_ne!(id_a["sid"], id_b["sid"]);

    // B's sign-in left A's session standing: A still signs on silently.
    code_of(&br.authorize("a", &params(&a, &[])), &a);
    assert!(h.scan_all().is_empty());
}
