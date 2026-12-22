//! End-session (contract §4.8; R15 and R17 end-session halves; R28; R33). Tokens come from real code exchanges on the shared `Shop` fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use crate::ceremony::harness::form_token;
use crate::cookies::FormPurpose;
use crate::http::test_env::{body, proxied, AUTH};
use crate::oidc::harness::{app_client, forge, install_key, verify_jws};
use crate::oidc::shop::{log_text, shop, Shop};
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use nbm_store::{write_config, KeyState};
use nbm_types::{ClientId, Clock};
use rusqlite::types::Value as Sql;
use rusqlite::Connection;
use serde_json::{json, Value};
use tower::ServiceExt;

const OUT: &str = "https://shop.example.com/logged-out";
const BLOG_OUT: &str = "https://blog.example.com/bye";
const COOKIE: &str = "__Host-nbm-s-shop";
const ISS: &str = "https://auth.example.com/r/shop";

type Raw = (StatusCode, HeaderMap, String);

struct Rig {
    s: Shop,
    blog: ClientId,
}

/// The shop with post-logout URIs registered for `shop-app` and for a second client.
async fn rig() -> Rig {
    let s = shop().await;
    let (blog, _) = app_client(&s.front, "blog", "https://blog.example.com/cb");
    let mut cfg = (*s.front.config()).clone();
    for c in &mut cfg.clients {
        let uri = if c.client_id == s.client {
            OUT
        } else if c.client_id == blog {
            BLOG_OUT
        } else {
            continue;
        };
        c.post_logout_redirect_uris
            .push(nbm_types::RedirectUri::parse(uri).unwrap());
    }
    write_config(&s.front.env.paths.config_dir(), &cfg).unwrap();
    Rig { s, blog }
}

fn enc(pairs: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

impl Rig {
    async fn issued(&mut self, scope: &str) -> Value {
        let code = self.s.code(scope).await;
        let (status, v, _) = self.s.exchange(&code).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v
    }

    /// The ID token of a fresh code exchange.
    async fn hint(&mut self) -> String {
        self.issued("openid").await["id_token"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn jar(&self) -> String {
        let j = &self.s.b.jar;
        j.iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    async fn send(
        &self,
        method: &str,
        target: &str,
        jar: &str,
        origin: Option<&str>,
        form: &str,
    ) -> Raw {
        let mut b = proxied(method, target, AUTH);
        if !jar.is_empty() {
            b = b.header("cookie", jar);
        }
        if let Some(o) = origin {
            b = b.header("origin", o);
        }
        if method == "POST" {
            b = b.header("content-type", "application/x-www-form-urlencoded");
        }
        let req = b.body(Body::from(form.to_owned())).unwrap();
        let resp = self.s.app.clone().oneshot(req).await.unwrap();
        let (status, headers) = (resp.status(), resp.headers().clone());
        (status, headers, body(resp).await)
    }

    async fn get(&self, jar: &str, pairs: &[(&str, &str)]) -> Raw {
        let target = format!("/r/shop/end-session?{}", enc(pairs));
        self.send("GET", &target, jar, None, "").await
    }

    async fn post(&self, jar: &str, origin: Option<&str>, pairs: &[(&str, &str)]) -> Raw {
        self.send("POST", "/r/shop/end-session", jar, origin, &enc(pairs))
            .await
    }

    fn session_ended(&self) -> bool {
        self.s
            .front
            .query_i64("SELECT count(*) FROM sessions WHERE ended_at IS NOT NULL")
            > 0
    }

    fn sid(&self, id_token: &str) -> String {
        verify_jws(&self.s.front, id_token, "JWT")["sid"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn snapshot(&self) -> Vec<String> {
        snapshot(&self.s)
    }

    /// An ID token for `sid` as the shop client, signed by `key`, issued by `iss`.
    fn forged(&self, key: &nbm_jws::SigningKey, iss: &str, sid: &str) -> String {
        let now = self.s.front.clock.now();
        forge(
            key,
            "JWT",
            &json!({"iss": iss, "sub": self.s.user.to_string(), "aud": self.s.client.to_string(),
                "azp": self.s.client.to_string(), "exp": now + 300, "iat": now,
                "auth_time": now, "amr": ["hwk", "user"], "sid": sid, "roles": []}),
        )
    }
}

fn snapshot(s: &Shop) -> Vec<String> {
    let c = Connection::open(s.front.store_path()).unwrap();
    let mut names = c
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap();
    let names: Vec<String> = names
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut out = Vec::new();
    for t in names {
        let mut st = c.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let n = st.column_count();
        let rows = st
            .query_map([], |r| {
                (0..n)
                    .map(|i| r.get::<_, Sql>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap();
        for row in rows {
            out.push(format!("{t}: {:?}", row.unwrap()));
        }
    }
    out
}

fn location(got: &Raw) -> &str {
    got.1["location"].to_str().unwrap()
}

fn assert_page(got: &Raw, status: StatusCode, marker: &str) {
    assert_eq!(got.0, status, "{got:?}");
    assert!(got.1.get("location").is_none(), "{got:?}");
    assert!(
        got.2.contains(&format!("<main data-page=\"{marker}\">")),
        "{marker}: {}",
        got.2
    );
}

fn confirm_page(got: &Raw) {
    assert_page(got, StatusCode::OK, "end-session-confirm");
}

/// The form token the confirmation page carries.
fn page_token(got: &Raw) -> String {
    let (_, rest) = got.2.split_once("name=\"form_token\" value=\"").unwrap();
    rest.split('"').next().unwrap().to_owned()
}

fn cookie_cleared(got: &Raw) -> bool {
    got.1
        .get_all("set-cookie")
        .iter()
        .any(|v| v.to_str().unwrap().starts_with(&format!("{COOKIE}=;")))
}

/// A second live session of the same member; returns its cookie value.
async fn other_session(r: &Rig) -> String {
    let secret = crate::session::cookie::new_secret().unwrap();
    let hash = crate::session::cookie::hash(&secret);
    let new = nbm_store::sessions::NewSession {
        hash,
        public_sid: nbm_types::Ulid::from_bytes(hash[..16].try_into().unwrap()),
        user_id: r.s.user,
        now: r.s.front.clock.now(),
        idle_seconds: 3_600 * 24,
        absolute_seconds: 3_600 * 24,
        credential_row: r.s.front.query_i64("SELECT credential_id FROM sessions"),
        amr: nbm_store::sessions::amr_for(false),
    };
    let realm = r.s.front.realm().await;
    realm
        .store
        .write(move |tx| nbm_store::sessions::create(tx, &new))
        .await
        .unwrap();
    secret
}

/// R28: the hint and this browser's own session cookie agree.
#[tokio::test]
async fn r28_hint_with_matching_cookie_signs_out() {
    let mut r = rig().await;
    let bound = r.issued("openid").await;
    let _offline = r.issued("openid offline_access").await;
    let hint = bound["id_token"].as_str().unwrap();
    r.s.front.sql(
        "INSERT INTO gate_sessions (cookie_hash, host, session_hash, created_at) \
         SELECT randomblob(32), 'app.example.com', session_hash, 0 FROM sessions",
    );
    let outbox = r.s.front.query_i64("SELECT count(*) FROM journal_outbox");
    let got = r
        .get(
            &r.jar(),
            &[
                ("id_token_hint", hint),
                ("post_logout_redirect_uri", OUT),
                ("state", "a b"),
            ],
        )
        .await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{got:?}");
    assert_eq!(location(&got), format!("{OUT}?state=a+b"));
    assert!(cookie_cleared(&got));
    let f = &r.s.front;
    assert_eq!(f.sql_text("SELECT end_reason FROM sessions"), "signed_out");
    assert_eq!(f.query_i64("SELECT count(*) FROM gate_sessions"), 0);
    let live = |offline: i64| {
        f.query_i64(&format!(
            "SELECT count(*) FROM families WHERE offline = {offline} AND revoked_at IS NULL"
        ))
    };
    assert_eq!(live(0), 0, "the session-bound family ended");
    assert_eq!(live(1), 1, "the offline family survives");
    let audited = "SELECT count(*) FROM audit WHERE event = 'session.ended'";
    assert_eq!(f.query_i64(audited), 1);
    assert!(f.query_i64("SELECT count(*) FROM journal_outbox") > outbox);
    // The same request again: the session is gone, so the confirmation page answers.
    let again = r.get("", &[("id_token_hint", hint)]).await;
    confirm_page(&again);
}

#[tokio::test]
async fn r28_hint_without_cookie_or_other_sid_ends_nothing() {
    let mut r = rig().await;
    let hint = r.hint().await;
    let before = r.snapshot();
    let pairs = [
        ("id_token_hint", hint.as_str()),
        ("post_logout_redirect_uri", OUT),
    ];
    let got = r.get("", &pairs).await;
    confirm_page(&got);
    let other = other_session(&r).await;
    let before_other = r.snapshot();
    let got = r.get(&format!("{COOKIE}={other}"), &pairs).await;
    confirm_page(&got);
    assert!(!cookie_cleared(&got));
    assert_eq!(r.snapshot(), before_other);
    assert!(!r.session_ended());
    assert_eq!(
        before.len() + 1,
        before_other.len(),
        "only the extra session"
    );
}

#[tokio::test]
async fn r28_no_hint_needs_confirm_post() {
    let r = rig().await;
    let jar = r.jar();
    let before = r.snapshot();
    let pairs = [
        ("client_id", &*r.s.client.to_string()),
        ("post_logout_redirect_uri", OUT),
        ("state", "xyz"),
    ]
    .map(|(k, v)| (k, v.to_owned()));
    let view: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let page = r.get(&jar, &view).await;
    confirm_page(&page);
    assert_eq!(r.snapshot(), before, "a GET writes nothing (R33)");
    let token = page_token(&page);
    let own = format!("https://{AUTH}");
    let mut form = view.clone();
    form.push(("form_token", &token));
    let cases = [
        (None, token.as_str()),
        (Some("https://evil.example"), token.as_str()),
        (Some(own.as_str()), "bad"),
        (Some(own.as_str()), ""),
    ];
    for (origin, tok) in cases {
        let mut f = view.clone();
        f.push(("form_token", tok));
        let got = r.post(&jar, origin, &f).await;
        assert_eq!(got.0, StatusCode::FORBIDDEN, "{origin:?} {tok:?}");
        assert!(!r.session_ended());
    }
    // A token bound to another browser's cookie does not verify either.
    let foreign = form_token(&r.s.front, FormPurpose::EndSession, &"x".repeat(43));
    let mut f = view.clone();
    f.push(("form_token", &foreign));
    assert_eq!(r.post(&jar, Some(&own), &f).await.0, StatusCode::FORBIDDEN);
    // Without form_token a POST is an RP request: it shows the page and ends nothing.
    confirm_page(&r.post(&jar, None, &view).await);
    assert!(!r.session_ended());
    let got = r.post(&jar, Some(&own), &form).await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{got:?}");
    assert_eq!(location(&got), format!("{OUT}?state=xyz"));
    assert!(r.session_ended() && cookie_cleared(&got));
}

#[tokio::test]
async fn end_session_hint_from_other_realm_ends_nothing() {
    let mut r = rig().await;
    let hint = r.hint().await;
    let sid = r.sid(&hint);
    let key = install_key(&r.s.front, KeyState::Active);
    let from_a = r.forged(&key, "https://auth.example.com/r/other", &sid);
    let before = r.snapshot();
    let got = r.get(&r.jar(), &[("id_token_hint", &from_a)]).await;
    assert_page(&got, StatusCode::BAD_REQUEST, "end-session-broken");
    assert_eq!(r.snapshot(), before);
    // Signed by a key this realm does not list: no valid hint, so the confirmation page.
    let stranger = nbm_jws::SigningKey::from_scalar_bytes(&[9; 32]).unwrap();
    let foreign = r.forged(&stranger, ISS, &sid);
    confirm_page(&r.get(&r.jar(), &[("id_token_hint", &foreign)]).await);
    assert!(!r.session_ended());
}

#[tokio::test]
async fn client_id_must_equal_hint_aud() {
    let mut r = rig().await;
    let hint = r.hint().await;
    let blog = r.blog.to_string();
    let pairs = [
        ("id_token_hint", hint.as_str()),
        ("client_id", blog.as_str()),
    ];
    assert_page(
        &r.get(&r.jar(), &pairs).await,
        StatusCode::BAD_REQUEST,
        "end-session-broken",
    );
    assert!(!r.session_ended());
    let own = r.s.client.to_string();
    let pairs = [
        ("id_token_hint", hint.as_str()),
        ("client_id", own.as_str()),
    ];
    assert_eq!(r.get(&r.jar(), &pairs).await.0, StatusCode::OK);
    assert!(r.session_ended());
}

#[tokio::test]
async fn expired_hint_still_valid() {
    let mut r = rig().await;
    let hint = r.hint().await;
    r.s.front.clock.advance(100_000);
    let got = r
        .get(
            &r.jar(),
            &[("id_token_hint", &hint), ("post_logout_redirect_uri", OUT)],
        )
        .await;
    assert_eq!(got.0, StatusCode::SEE_OTHER, "{got:?}");
    assert_eq!(location(&got), OUT, "no state, no query");
    assert!(r.session_ended());
}

/// R15 and R17, end-session halves: only an exact registered URI is ever a `Location`.
#[tokio::test]
async fn r15_post_logout_variants_never_redirect() {
    let mut r = rig().await;
    let own = format!("https://{AUTH}");
    let client = r.s.client.to_string();
    let upper = OUT.replace("shop.example.com", "SHOP.example.com");
    let variants = [
        "//evil.example/",
        "\\\\evil.example",
        "https:evil.example/",
        "/\\evil.example",
        &format!("{OUT}/"),
        &upper,
        &format!("{OUT}?x=1"),
        BLOG_OUT,
    ];
    let page = r.get("", &[("client_id", &client)]).await;
    let (jar, token) = (
        format!("__Host-nbm-pre={}", pre_of(&page)),
        page_token(&page),
    );
    for v in variants {
        let form = [
            ("client_id", &*client),
            ("post_logout_redirect_uri", v),
            ("form_token", &token),
        ];
        let got = r.post(&jar, Some(&own), &form).await;
        assert_page(&got, StatusCode::OK, "signed-out");
    }
    // The hint path applies the same rule, and ends the session.
    let hint = r.hint().await;
    let got = r
        .get(
            &r.jar(),
            &[
                ("id_token_hint", &hint),
                ("post_logout_redirect_uri", "//evil.example/"),
            ],
        )
        .await;
    assert_page(&got, StatusCode::OK, "signed-out");
    assert!(r.session_ended() && cookie_cleared(&got));
}

fn pre_of(got: &Raw) -> String {
    let v = got.1.get("set-cookie").unwrap().to_str().unwrap();
    v.strip_prefix("__Host-nbm-pre=")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn confirm_page_csp_allows_only_kept_redirect_origin() {
    let r = rig().await;
    let client = r.s.client.to_string();
    let kept = r
        .get(
            "",
            &[("client_id", &client), ("post_logout_redirect_uri", OUT)],
        )
        .await;
    let csp = kept.1["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("form-action 'self' https://shop.example.com;"),
        "{csp}"
    );
    assert!(kept.2.contains(&format!("value=\"{OUT}\"")));
    for dropped in [
        r.get(
            "",
            &[
                ("client_id", &client),
                ("post_logout_redirect_uri", BLOG_OUT),
            ],
        )
        .await,
        r.get("", &[("post_logout_redirect_uri", OUT)]).await,
        r.get(
            "",
            &[
                ("client_id", &client),
                ("post_logout_redirect_uri", "//evil.example/"),
            ],
        )
        .await,
    ] {
        confirm_page(&dropped);
        let csp = dropped.1["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("form-action 'self'; "), "{csp}");
        assert!(!dropped.2.contains("post_logout_redirect_uri"));
    }
}

#[tokio::test]
async fn confirm_page_escapes_request_values() {
    let r = rig().await;
    let evil = "\"><script>alert(1)</script>";
    let got = r.get("", &[("state", evil)]).await;
    confirm_page(&got);
    assert!(!got.2.contains("<script>alert"), "{}", got.2);
    assert!(got.2.contains("&lt;script&gt;"));
}

#[tokio::test]
async fn anonymous_get_sets_pre_cookie_only() {
    let r = rig().await;
    let before = r.snapshot();
    let got = r.get("", &[]).await;
    confirm_page(&got);
    let set: Vec<_> = got.1.get_all("set-cookie").iter().collect();
    assert_eq!(set.len(), 1, "{set:?}");
    assert!(set[0].to_str().unwrap().starts_with("__Host-nbm-pre="));
    assert_eq!(r.snapshot(), before);
    // A browser with a session cookie gets no pre cookie.
    let with = r.get(&r.jar(), &[]).await;
    confirm_page(&with);
    assert!(with.1.get("set-cookie").is_none());
}

#[tokio::test]
async fn repeated_or_oversized_params_are_the_broken_page() {
    let r = rig().await;
    let q = "/r/shop/end-session?state=a&state=b";
    let got = r.send("GET", q, "", None, "").await;
    assert_page(&got, StatusCode::BAD_REQUEST, "end-session-broken");
    assert!(got.2.contains("You have not been signed out."));
    let big = "a".repeat(513);
    assert_page(
        &r.get("", &[("state", &big)]).await,
        StatusCode::BAD_REQUEST,
        "end-session-broken",
    );
}

#[tokio::test]
async fn hint_never_logged() {
    let mut r = rig().await;
    let hint = r.hint().await;
    let sid = r.sid(&hint);
    let key = install_key(&r.s.front, KeyState::Active);
    let other = r.forged(&key, "https://auth.example.com/r/other", &sid);
    for h in [other.as_str(), "eyJgarbage.eyJgarbage.sig", hint.as_str()] {
        r.get(&r.jar(), &[("id_token_hint", h)]).await;
    }
    let log = log_text(&r.s.front);
    assert!(!log.contains("eyJ"), "{log}");
    assert!(
        log.contains("bearer_refused"),
        "the refusal is logged by reason"
    );
}

#[tokio::test]
async fn confirm_post_with_stale_or_malformed_cookie_clears_it() {
    let r = rig().await;
    let own = format!("https://{AUTH}");
    for cookie_value in ["x".repeat(43), "not a cookie".to_owned()] {
        let jar = format!("{COOKIE}={cookie_value}");
        let page = r.get(&jar, &[]).await;
        confirm_page(&page);
        let jar = match page.1.get("set-cookie") {
            Some(_) => format!("{jar}; __Host-nbm-pre={}", pre_of(&page)),
            None => jar,
        };
        let token = page_token(&page);
        let got = r.post(&jar, Some(&own), &[("form_token", &token)]).await;
        assert_eq!(got.0, StatusCode::OK, "{cookie_value:?} {got:?}");
        assert!(cookie_cleared(&got), "{cookie_value:?}");
        assert!(!r.session_ended());
    }
}

#[tokio::test]
async fn duplicate_form_token_is_forbidden() {
    let r = rig().await;
    let jar = r.jar();
    let page = r.get(&jar, &[]).await;
    let token = page_token(&page);
    let own = format!("https://{AUTH}");
    let both = [
        ("form_token", token.as_str()),
        ("form_token", token.as_str()),
    ];
    assert_eq!(
        r.post(&jar, Some(&own), &both).await.0,
        StatusCode::FORBIDDEN
    );
    assert!(!r.session_ended());
}

#[tokio::test]
async fn confirm_page_lets_the_browser_send_its_origin() {
    // A `no-referrer` page makes a browser send `Origin: null` on the form POST, which the
    // confirm check refuses; the page must use `same-origin`.
    let r = rig().await;
    let got = r.get("", &[]).await;
    confirm_page(&got);
    assert_eq!(got.1["referrer-policy"], "same-origin");
}
