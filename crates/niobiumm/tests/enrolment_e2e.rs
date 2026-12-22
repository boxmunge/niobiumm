#![allow(
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! Contract 2 end to end against the real binary: `realm.apply` gives an app client
//! `enrolment` and the realm `limits`; the app's server asks `/enrol` for a sign-up token;
//! the browser takes it through authorize to the enrolment page, creates a passkey and comes
//! back with a code whose exchange reports `new`. A second enrolment, claimed by signing in
//! as that member, reports `existing`. Every journal line written meanwhile conforms to
//! contract v2's line schema. Every token, code and cookie is noted for the log scan.
mod support;
use base64::Engine as _;
use nbm_testkit::http::Req;
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use support::browser::{query_param, Browser, AUTH, PROXY_TOKEN};

const CB: &str = "https://shop.example.com/auth/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mJ92K9qqUMuRoHf3VUnnl8kqo7XvRg";
/// `base64url(sha256(VERIFIER))`.
const CHALLENGE: &str = "qmNrTrZj6rqt1FbRXebkS2SRmGFoBowudXHd-Om_YHo";

/// The realm `acme` whose app `shop` may enrol members as `member`: its id and secret.
fn realm(h: &Harness) -> (String, String) {
    let mut client = support::client("shop", "shop.example.com", &["member"], json!([]));
    client["enrolment"] = json!({"roles": ["member"]});
    let spec = json!({
        "auth_host": AUTH, "display_name": "Acme", "roles": ["member"], "clients": [client],
        "limits": {"enrolments_per_client_per_10min": 50, "live_enrolments_per_realm": 500},
    });
    let r = h.admin(
        "realm.apply",
        support::apply_args("acme", 0, spec, Some("shop")),
    );
    let secret = r["secret"]["client_secret"].as_str().unwrap().to_owned();
    h.note_secret(&secret);
    (
        r["secret"]["client_id"].as_str().unwrap().to_owned(),
        secret,
    )
}

fn basic(id: &str, secret: &str) -> String {
    let b = base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"));
    format!("Basic {b}")
}

/// `POST /r/acme/enrol` as the app's server: the new `nbmen_` token, noted.
fn enrol(h: &Harness, id: &str, secret: &str) -> String {
    let req = Req::new("POST", "/r/acme/enrol")
        .proxied(AUTH, PROXY_TOKEN)
        .header("Content-Type", "application/json")
        .header("Authorization", basic(id, secret))
        .body(json!({"name_hint": "Ann", "ttl_seconds": 600}).to_string());
    let r = h.send(&req);
    assert_eq!(r.status, 201, "{}", r.text());
    assert_eq!(r.header("cache-control"), Some("no-store"));
    let v: Value = serde_json::from_str(&r.text()).unwrap();
    let token = v["enrolment"].as_str().unwrap().to_owned();
    h.note_secret(&token);
    assert!(token.starts_with("nbmen_"), "{v}");
    assert!(v["expires_at"].as_str().unwrap().ends_with('Z'), "{v}");
    token
}

/// Authorizes with `token` and runs the enrolment page (`create` as in
/// [`Browser::enrolment_and_continue`]); returns the code the app receives.
fn enrolled(
    b: &mut Browser,
    auth: &mut TestAuthenticator,
    client: &str,
    token: &str,
    create: Option<&str>,
) -> String {
    let q = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", CB),
            ("scope", "openid profile"),
            ("state", "st-e"),
            ("nonce", "n-e"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("enrolment", token),
        ])
        .finish();
    let resp = b.follow(&format!("/r/acme/authorize?{q}"));
    assert_eq!(resp.status, 200, "{}", resp.text());
    assert!(resp.text().contains("data-mode=\"enrolment\""));
    let resp = b.enrolment_and_continue("acme", auth, create);
    assert_eq!(resp.status, 302, "{}", resp.text());
    let loc = resp.header("location").unwrap();
    assert!(loc.starts_with(&format!("{CB}?")), "{loc}");
    assert_eq!(query_param(loc, "state").as_deref(), Some("st-e"));
    query_param(loc, "code").expect("a code")
}

/// Exchanges `code` with `client_secret_basic`; returns the `200` body, its tokens noted.
fn exchange(h: &Harness, id: &str, secret: &str, code: &str) -> Value {
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", CB),
            ("code_verifier", VERIFIER),
        ])
        .finish();
    let req = Req::new("POST", "/r/acme/token")
        .proxied(AUTH, PROXY_TOKEN)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", basic(id, secret))
        .body(body);
    let r = h.send(&req);
    let v: Value = serde_json::from_str(&r.text()).unwrap();
    for name in ["id_token", "access_token", "refresh_token"] {
        if let Some(t) = v[name].as_str() {
            h.note_secret(t);
        }
    }
    assert_eq!(r.status, 200, "{v}");
    v
}

/// The `sub` of an ID token, read without verification (oidc_e2e verifies signatures).
fn sub(id_token: &str) -> Value {
    let payload = id_token.split('.').nth(1).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    serde_json::from_slice::<Value>(&bytes).unwrap()["sub"].clone()
}

#[test]
fn enrolment_end_to_end() {
    let h = Harness::start(support::BIN, &[Role::Signer, Role::Admin, Role::Front]);
    let (client, secret) = realm(&h);

    // A new member: the enrolment page's own ceremony.
    let mut auth = TestAuthenticator::new();
    let mut b = Browser::new(&h, "192.0.2.51");
    let token = enrol(&h, &client, &secret);
    let code = enrolled(&mut b, &mut auth, &client, &token, Some("Ann"));
    let v = exchange(&h, &client, &secret, &code);
    assert_eq!(v["enrolment"], json!({"outcome": "new"}), "{v}");
    let user = sub(v["id_token"].as_str().unwrap());

    // An existing member: a signed-out browser signs in with that passkey on the page.
    let mut other = Browser::new(&h, "192.0.2.52");
    let token = enrol(&h, &client, &secret);
    let code = enrolled(&mut other, &mut auth, &client, &token, None);
    let v = exchange(&h, &client, &secret, &code);
    assert_eq!(v["enrolment"], json!({"outcome": "existing"}), "{v}");
    assert_eq!(sub(v["id_token"].as_str().unwrap()), user);

    // A token is single use: replayed, it is the uniform refusal, redirected to the app.
    let mut late = Browser::new(&h, "192.0.2.53");
    let q = format!(
        "response_type=code&client_id={client}&redirect_uri={}&scope=openid&state=s\
         &code_challenge={CHALLENGE}&code_challenge_method=S256&enrolment={token}",
        form_urlencoded::byte_serialize(CB.as_bytes()).collect::<String>()
    );
    let resp = late.follow(&format!("/r/acme/authorize?{q}"));
    assert_eq!(resp.status, 302, "{}", resp.text());
    let loc = resp.header("location").unwrap();
    assert_eq!(query_param(loc, "error").as_deref(), Some("access_denied"));

    // One member, and app enrolments are not pending invites.
    let list = h.admin("member.list", json!({"realm": "acme"}));
    assert_eq!(list["members"].as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list["members"][0]["user_id"], user);
    assert_eq!(list["pending_invites"], json!([]), "{list}");

    support::wait_flushed(&h);
    support::journal_lines_match_contract_schema(&h);
    for br in [&b, &other, &late] {
        br.note_cookies();
    }
    assert!(h.scan_all().is_empty());
}
