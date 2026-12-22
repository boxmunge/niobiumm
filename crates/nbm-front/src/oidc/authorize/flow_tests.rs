//! `GET /authorize` for valid requests: silent sign-on issues a code, everything else seals the
//! transaction cookie and sends the browser to sign in without writing to the store.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::params::Scope;
use super::params_tests::{base, query, with, CHALLENGE};
use super::txn::Pending;
use crate::ceremony::harness::{signed_in_as, Browser, Front};
use crate::oidc::harness::app_client;
use axum::http::{HeaderMap, StatusCode};
use nbm_store::sessions::TOUCH_INTERVAL;
use nbm_testkit::snapshot::StoreSnapshot;
use nbm_types::{ClientId, Clock, Ulid};
use sha2::{Digest, Sha256};

const CB: &str = "https://shop.example.com/auth/callback";
const AUTHZ: &str = "__Host-nbm-authz-shop";
const ISS: &str = "iss=https%3A%2F%2Fauth.example.com%2Fr%2Fshop";

struct Shop {
    front: Front,
    client: ClientId,
}

fn shop() -> Shop {
    shop_with(CB)
}

fn shop_with(cb: &str) -> Shop {
    let front = Front::new();
    let (client, _) = app_client(&front, "shop-app", cb);
    Shop { front, client }
}

impl Shop {
    fn base(&self) -> Vec<(String, String)> {
        base(&self.client.to_string(), CB)
    }

    async fn get(&self, b: &mut Browser, pairs: &[(String, String)]) -> (StatusCode, HeaderMap) {
        let (s, _, h) = b.get(&format!("/r/shop/authorize?{}", query(pairs))).await;
        (s, h)
    }

    /// The pending request the `Set-Cookie` in `h` carries, opened as continue would open it.
    async fn pending(&self, h: &HeaderMap) -> Pending {
        let set = set_cookie(h, AUTHZ).expect("an authz cookie is set");
        let value = set.split(';').next().unwrap().split_once('=').unwrap().1;
        let mut headers = HeaderMap::new();
        headers.insert("cookie", format!("{AUTHZ}={value}").parse().unwrap());
        let realm = self.front.realm().await;
        let p = realm.open_authz(self.front.state.mac(), &headers).unwrap();
        assert_eq!(p.expires_at - p.created_at, 600);
        Pending::from_data(&p.data).expect("the payload parses as a pending request")
    }

    fn codes(&self) -> i64 {
        self.front.query_i64("SELECT count(*) FROM codes")
    }
}

fn set_cookie(h: &HeaderMap, name: &str) -> Option<String> {
    h.get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .find(|v| v.starts_with(&format!("{name}=")))
}

fn location(h: &HeaderMap) -> &str {
    h["location"].to_str().unwrap()
}

/// The decoded query pairs of a redirect to `CB`.
fn redirect_pairs(h: &HeaderMap) -> Vec<(String, String)> {
    let loc = location(h);
    assert!(loc.starts_with(&format!("{CB}?")), "{loc}");
    assert!(loc.ends_with(ISS), "{loc}");
    let q = loc.split_once('?').unwrap().1;
    form_urlencoded::parse(q.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn value<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// Asserts a `303` to the sign-in page with a txn cookie; returns the pending request.
async fn to_sign_in(s: &Shop, status: StatusCode, h: &HeaderMap) -> Pending {
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location(h), "/r/shop/sign-in");
    let set = set_cookie(h, AUTHZ).unwrap();
    assert!(
        set.ends_with("; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600"),
        "{set}"
    );
    s.pending(h).await
}

#[tokio::test]
async fn anonymous_authorize_sets_txn_and_writes_nothing() {
    let s = shop();
    let mut b = s.front.browser();
    // Open the store once so the snapshot compares like with like.
    let _ = s.front.realm().await;
    let before = StoreSnapshot::take(&s.front.store_path());
    let (status, h) = s.get(&mut b, &s.base()).await;
    before.assert_unchanged_except(&StoreSnapshot::take(&s.front.store_path()), &[]);
    let p = to_sign_in(&s, status, &h).await;
    assert_eq!(p.client, s.client);
    assert_eq!(p.redirect_uri.as_str(), CB);
    assert_eq!(
        p.scope,
        Scope {
            profile: true,
            offline: false
        }
    );
    assert_eq!(p.state.as_deref(), Some("st"));
    assert_eq!(p.nonce.as_deref(), Some("n0"));
    assert_eq!(p.challenge, CHALLENGE);
    assert!(!p.fresh);
    assert_eq!(p.max_age, None);
    assert_eq!(p.min_auth, None);
    assert_eq!(p.enrolment, None);
    assert_eq!(Pending::from_data(&p.to_data()), Some(p.clone()));
    assert!(b.jar.contains_key(AUTHZ));
}

#[test]
fn pending_data_refuses_unknown_keys() {
    let p = Pending {
        client: ClientId::parse("cl_01jf0000000000000000000002").unwrap(),
        redirect_uri: nbm_types::RedirectUri::parse(CB).unwrap(),
        scope: Scope {
            profile: false,
            offline: true,
        },
        state: None,
        nonce: None,
        challenge: CHALLENGE.into(),
        fresh: true,
        max_age: Some(5),
        min_auth: Some(7),
        enrolment: None,
    };
    let mut v = p.to_data();
    assert_eq!(Pending::from_data(&v), Some(p));
    v.as_object_mut()
        .unwrap()
        .insert("zz".into(), serde_json::json!(1));
    assert_eq!(Pending::from_data(&v), None);
}

#[tokio::test]
async fn silent_sso_issues_code_without_ceremony() {
    let s = shop();
    let user = Ulid::from_bytes([7; 16]);
    let mut b = signed_in_as(&s.front, &user, false, 10).await;
    let (status, h) = s.get(&mut b, &s.base()).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        set_cookie(&h, AUTHZ).is_none(),
        "no transaction on silent sign-on"
    );
    let pairs = redirect_pairs(&h);
    let names: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(names, ["code", "state", "iss"]);
    let code = value(&pairs, "code").unwrap();
    let body = code.strip_prefix("nbmac_").expect("a nbmac_ code");
    assert_eq!(body.len(), 43);
    assert!(body
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    assert_eq!(value(&pairs, "state"), Some("st"));
    assert_eq!(s.codes(), 1);
    let f = &s.front;
    let want: Vec<u8> = Sha256::digest(code.as_bytes()).to_vec();
    assert_eq!(f.sql_blobs("SELECT code_hash FROM codes"), [want]);
    assert_eq!(
        f.sql_text("SELECT client_id FROM codes"),
        s.client.to_string()
    );
    assert_eq!(f.sql_text("SELECT redirect_uri FROM codes"), CB);
    assert_eq!(f.sql_text("SELECT challenge FROM codes"), CHALLENGE);
    assert_eq!(f.sql_text("SELECT nonce FROM codes"), "n0");
    assert_eq!(f.sql_text("SELECT scope FROM codes"), "openid profile");
    assert_eq!(f.sql_text("SELECT user_id FROM codes"), user.to_string());
    assert_eq!(f.sql_text("SELECT amr FROM codes"), r#"["hwk","user"]"#);
    assert_eq!(
        f.query_i64("SELECT auth_time FROM codes"),
        f.clock.now() - 10
    );
    assert_eq!(
        f.query_i64("SELECT expires_at FROM codes"),
        f.clock.now() + 60
    );
    let cookie = b.jar["__Host-nbm-s-shop"].clone();
    assert_eq!(
        f.sql_blobs("SELECT session_hash FROM codes"),
        [crate::session::cookie::hash(&cookie).to_vec()]
    );
    let logged = serde_json::Value::Array(f.cap.lines()).to_string();
    assert!(!logged.contains(code), "a code is never logged");
}

#[tokio::test]
async fn prompt_none_without_session_login_required() {
    let s = shop();
    let mut b = s.front.browser();
    let (status, h) = s.get(&mut b, &with(s.base(), "prompt", Some("none"))).await;
    assert_eq!(status, StatusCode::FOUND);
    let pairs = redirect_pairs(&h);
    assert_eq!(value(&pairs, "error"), Some("login_required"));
    assert_eq!(value(&pairs, "state"), Some("st"));
    assert!(set_cookie(&h, AUTHZ).is_none());
    assert_eq!(s.codes(), 0);
}

/// A session whose member was disabled without it ending (a crash window): `prompt=none`
/// answers `access_denied`, as continue does, not `login_required`.
#[tokio::test]
async fn prompt_none_for_disabled_user_is_access_denied() {
    let s = shop();
    let user = Ulid::from_bytes([9; 16]);
    let mut b = signed_in_as(&s.front, &user, false, 10).await;
    s.front.sql(&format!(
        "UPDATE users SET state = 'disabled' WHERE user_id = '{user}'"
    ));
    let (status, h) = s.get(&mut b, &with(s.base(), "prompt", Some("none"))).await;
    assert_eq!(status, StatusCode::FOUND);
    let pairs = redirect_pairs(&h);
    assert_eq!(value(&pairs, "error"), Some("access_denied"));
    assert_eq!(value(&pairs, "state"), Some("st"));
    assert_eq!(s.codes(), 0);
}

#[tokio::test]
async fn prompt_none_with_stale_max_age_login_required() {
    let s = shop();
    let mut b = signed_in_as(&s.front, &Ulid::from_bytes([7; 16]), false, 1_000).await;
    let q = with(
        with(s.base(), "prompt", Some("none")),
        "max_age",
        Some("999"),
    );
    let (status, h) = s.get(&mut b, &q).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(value(&redirect_pairs(&h), "error"), Some("login_required"));
    assert_eq!(s.codes(), 0);
    // Within max_age, prompt=none signs on silently.
    let q = with(
        with(s.base(), "prompt", Some("none")),
        "max_age",
        Some("1000"),
    );
    let (status, h) = s.get(&mut b, &q).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(value(&redirect_pairs(&h), "code").is_some());
}

#[tokio::test]
async fn prompt_login_with_session_goes_to_confirm() {
    let s = shop();
    let mut b = signed_in_as(&s.front, &Ulid::from_bytes([7; 16]), false, 10).await;
    let (status, h) = s
        .get(&mut b, &with(s.base(), "prompt", Some("login")))
        .await;
    let p = to_sign_in(&s, status, &h).await;
    assert!(p.fresh);
    assert_eq!(p.min_auth, Some(s.front.clock.now() - 10 + 1));
    assert_eq!(s.codes(), 0);
    assert!(
        b.jar.contains_key("__Host-nbm-s-shop"),
        "the session is kept"
    );
}

#[tokio::test]
async fn max_age_exceeded_needs_fresh() {
    let s = shop();
    let mut b = signed_in_as(&s.front, &Ulid::from_bytes([7; 16]), false, 301).await;
    let (status, h) = s.get(&mut b, &with(s.base(), "max_age", Some("300"))).await;
    let p = to_sign_in(&s, status, &h).await;
    assert!(p.fresh);
    assert_eq!(p.max_age, Some(300));
    assert_eq!(s.codes(), 0);
    let (status, h) = s.get(&mut b, &with(s.base(), "max_age", Some("301"))).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(value(&redirect_pairs(&h), "code").is_some());
    assert_eq!(s.codes(), 1);
}

#[tokio::test]
async fn oversized_txn_redirects_too_large() {
    // The longest registered redirect URI the contract allows: 512 characters.
    let prefix = "https://shop.example.com/";
    let cb = format!("{prefix}{}", "a".repeat(512 - prefix.len()));
    let s = shop_with(&cb);
    // Control characters cost six bytes each in the payload's JSON; quotes cost two.
    let state = "\u{1}".repeat(512);
    let nonce = "\"".repeat(512);
    let q = with(
        with(
            with(base(&s.client.to_string(), &cb), "state", Some(&state)),
            "nonce",
            Some(&nonce),
        ),
        "redirect_uri",
        Some(&cb),
    );
    let mut b = s.front.browser();
    let (status, h) = s.get(&mut b, &q).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(set_cookie(&h, AUTHZ).is_none(), "no cookie is set");
    let loc = location(&h);
    assert!(loc.starts_with(&format!("{cb}?")), "{loc}");
    let pairs: Vec<(String, String)> =
        form_urlencoded::parse(loc.split_once('?').unwrap().1.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
    assert_eq!(value(&pairs, "error"), Some("invalid_request"));
    assert_eq!(
        value(&pairs, "error_description"),
        Some("The sign-in request is too large.")
    );
    assert_eq!(value(&pairs, "state"), Some(state.as_str()));
    // The same lengths in plain characters fit: the limit is on the sealed value.
    let plain = "a".repeat(512);
    let q = with(with(q, "state", Some(&plain)), "nonce", Some(&plain));
    let (status, h) = s.get(&mut b, &q).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(set_cookie(&h, AUTHZ).is_some());
}

#[tokio::test]
async fn authorize_throttled_per_ip() {
    let s = shop();
    let mut b = s.front.browser().on_ip(20);
    for i in 0..600 {
        let (status, _) = s.get(&mut b, &s.base()).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "request {i}");
    }
    let (status, h) = s.get(&mut b, &s.base()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(h.get("retry-after").is_some());
    assert!(h.get("location").is_none());
    let mut other = s.front.browser().on_ip(21);
    let (status, _) = s.get(&mut other, &s.base()).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn authorize_touches_session() {
    let s = shop();
    let mut b = signed_in_as(&s.front, &Ulid::from_bytes([7; 16]), false, 10).await;
    let seen = || s.front.query_i64("SELECT last_seen_at FROM sessions");
    let before = seen();
    s.front.clock.advance(TOUCH_INTERVAL);
    let (status, _) = s.get(&mut b, &s.base()).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(seen() > before);
    assert_eq!(seen(), s.front.clock.now());
}

/// `max_age=0` is `prompt=login` (OIDC Core): a ceremony even when the session authenticated
/// in this very second.
#[tokio::test]
async fn max_age_zero_needs_fresh_even_this_second() {
    let s = shop();
    let mut b = signed_in_as(&s.front, &Ulid::from_bytes([7; 16]), false, 0).await;
    let (status, h) = s.get(&mut b, &with(s.base(), "max_age", Some("0"))).await;
    let p = to_sign_in(&s, status, &h).await;
    assert!(p.fresh);
    assert_eq!(s.codes(), 0);
}

/// The session `issue::code` was handed is checked again inside its write: one that ended, or
/// whose user was disabled, since the lookup gets no code.
#[tokio::test]
async fn code_rechecks_the_session_inside_its_write() {
    use super::issue::{code, Lost};
    let s = shop();
    let realm = s.front.realm().await;
    let p = Pending::new(
        super::params::parse(&query(&s.base()), &realm.config).unwrap(),
        false,
        None,
    );
    for (n, sql, want) in [
        (7, "UPDATE sessions SET ended_at = 1", Lost::Ended),
        (8, "UPDATE users SET state = 'disabled'", Lost::Disabled),
    ] {
        let b = signed_in_as(&s.front, &Ulid::from_bytes([n; 16]), false, 10).await;
        let mut headers = HeaderMap::new();
        let cookie = &b.jar["__Host-nbm-s-shop"];
        headers.insert(
            "cookie",
            format!("__Host-nbm-s-shop={cookie}").parse().unwrap(),
        );
        let live = crate::session::current(&realm, &headers)
            .await
            .unwrap()
            .unwrap();
        s.front.sql(sql);
        assert_eq!(
            code(&realm, &live, &p, &live.amr, None).await.unwrap(),
            Err(want)
        );
        assert_eq!(s.codes(), 0);
    }
}
