//! The in-crate test harness for the front's endpoints: a temp realm, a manual clock and a
//! browser that keeps cookies across requests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
use crate::cookies::{BoundCookie, FormPurpose, FormToken};
use crate::http::router;
use crate::http::state::AppState;
use crate::http::test_env::{body, proxied, Env, AUTH};
use crate::log::Captured;
use crate::realm_ctx::RealmCtx;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use axum::Router;
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_types::{Clock, Ulid};
use rusqlite::Connection;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use tower::ServiceExt;

/// A clock that only moves when a test says so.
pub struct ManualClock(AtomicI64);

impl ManualClock {
    pub fn new(now: i64) -> Self {
        Self(AtomicI64::new(now))
    }
    pub fn set(&self, now: i64) {
        self.0.store(now, Ordering::SeqCst);
    }
    pub fn advance(&self, secs: i64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Where the manual clock starts.
pub const START: i64 = 1_800_000_000;

/// One ready realm (`shop` on `auth.example.com`) with a state whose clock is manual.
pub struct Front {
    pub env: Env,
    pub state: AppState,
    pub clock: Arc<ManualClock>,
    pub cap: Captured,
}

impl Front {
    pub fn new() -> Self {
        let env = Env::new();
        let clock = Arc::new(ManualClock::new(START));
        let mut cfg = env.front_config();
        cfg.clock = clock.clone();
        let (log, cap) = crate::log::Logger::capture_with(clock.clone());
        let state = AppState::new(&cfg, log).unwrap();
        Self {
            env,
            state,
            clock,
            cap,
        }
    }

    pub fn store_path(&self) -> std::path::PathBuf {
        self.env.paths.store(&self.env.id)
    }

    fn conn(&self) -> Connection {
        let c = nbm_testkit::raw_store(self.store_path()).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
        c
    }

    /// Runs `sql` (any number of statements) on the realm store.
    pub fn sql(&self, sql: &str) {
        self.conn().execute_batch(sql).unwrap();
    }

    /// The single integer `sql` returns from the realm store.
    pub fn query_i64(&self, sql: &str) -> i64 {
        self.conn().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// The single text value `sql` returns from the realm store.
    pub fn sql_text(&self, sql: &str) -> String {
        self.conn().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// The blobs in the first column of every row `sql` returns.
    pub fn sql_blobs(&self, sql: &str) -> Vec<Vec<u8>> {
        let c = self.conn();
        let mut s = c.prepare(sql).unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// The realm context the realm layer would hand an endpoint.
    pub async fn realm(&self) -> RealmCtx {
        let id = self.env.id;
        let (store, opened) = self.state.stores().get(&id).await.unwrap();
        let crate::cache::restore::Opened::Ready {
            restore_epoch,
            rate_salt,
        } = opened
        else {
            panic!("the realm is not ready: {opened:?}");
        };
        RealmCtx {
            realm_id: id,
            slug: self.env.config.realm.slug.clone(),
            host: self.env.config.realm.auth_host.clone(),
            config: self.state.configs().get(&id).unwrap().unwrap(),
            store,
            restore_epoch,
            rate_salt,
            clock: self.state.clock().clone(),
            logger: self.state.logger().clone(),
            browser_failures: self.state.browser_failures().clone(),
        }
    }

    pub fn browser(&self) -> Browser {
        self.browser_on(router::build(self.state.clone()))
    }

    /// A browser over `app` instead of the whole router.
    pub fn browser_on(&self, app: Router) -> Browser {
        Browser {
            app,
            jar: BTreeMap::new(),
            origin: true,
            ip: "192.0.2.10".into(),
        }
    }
}

/// `FormToken::issue` with the state's key, the realm and the clock's present.
pub fn form_token(front: &Front, purpose: FormPurpose, bound_value: &str) -> String {
    FormToken::issue(
        front.state.mac(),
        purpose,
        &front.env.id,
        BoundCookie::new(bound_value).unwrap(),
        front.clock.now(),
    )
}

/// A cookie jar over the router: what a browser sends back to `auth.example.com`.
pub struct Browser {
    app: Router,
    pub jar: BTreeMap<String, String>,
    origin: bool,
    ip: String,
}

impl Browser {
    /// A browser that sends no `Origin` on `POST`.
    pub fn without_origin(mut self) -> Self {
        self.origin = false;
        self
    }

    /// A browser that arrives from `192.0.2.<n>`.
    pub fn on_ip(mut self, n: u8) -> Self {
        self.ip = format!("192.0.2.{n}");
        self
    }

    /// Another browser with a copy of this one's cookies.
    pub fn fork(&self) -> Browser {
        Browser {
            app: self.app.clone(),
            jar: self.jar.clone(),
            origin: self.origin,
            ip: self.ip.clone(),
        }
    }

    pub fn app_for_test(&self) -> Router {
        self.app.clone()
    }

    pub fn set_cookie(&mut self, name: &str, value: &str) {
        self.jar.insert(name.to_owned(), value.to_owned());
    }

    fn absorb(&mut self, headers: &HeaderMap) {
        for v in headers.get_all("set-cookie") {
            let text = v.to_str().unwrap();
            let mut parts = text.split(';');
            let (name, value) = parts.next().unwrap().split_once('=').unwrap();
            let gone = parts.any(|a| a.trim() == "Max-Age=0");
            if gone {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    async fn send(
        &mut self,
        method: &str,
        path: &str,
        json: Option<Value>,
    ) -> (StatusCode, String, HeaderMap) {
        let payload = json.map(|v| ("application/json", v.to_string()));
        self.send_body(method, path, payload).await
    }

    async fn send_body(
        &mut self,
        method: &str,
        path: &str,
        payload: Option<(&str, String)>,
    ) -> (StatusCode, String, HeaderMap) {
        let mut b = proxied(method, path, AUTH);
        b.headers_mut()
            .unwrap()
            .insert("x-forwarded-for", self.ip.parse().unwrap());
        if !self.jar.is_empty() {
            let c: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            b = b.header("cookie", c.join("; "));
        }
        let req = match payload {
            Some((content_type, text)) => {
                if self.origin {
                    b = b.header("origin", format!("https://{AUTH}"));
                }
                b.header("content-type", content_type)
                    .body(Body::from(text))
            }
            None => b.body(Body::empty()),
        }
        .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let (status, headers) = (resp.status(), resp.headers().clone());
        self.absorb(&headers);
        (status, body(resp).await, headers)
    }

    pub async fn get(&mut self, path: &str) -> (StatusCode, String, HeaderMap) {
        self.send("GET", path, None).await
    }

    /// A urlencoded form `POST`, as a page's own form sends it.
    pub async fn post_form(&mut self, path: &str, form: &str) -> (StatusCode, String, HeaderMap) {
        let payload = ("application/x-www-form-urlencoded", form.to_owned());
        self.send_body("POST", path, Some(payload)).await
    }

    /// The raw response body, for tests that compare bytes.
    pub async fn post_text(&mut self, path: &str, v: Value) -> (StatusCode, String, HeaderMap) {
        self.send("POST", path, Some(v)).await
    }

    /// The response body is parsed as JSON, or `Null` when it is empty.
    pub async fn post_json(&mut self, path: &str, v: Value) -> (StatusCode, Value, HeaderMap) {
        let (s, text, h) = self.send("POST", path, Some(v)).await;
        let parsed = if text.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        (s, parsed, h)
    }
}

/// Seeds an active user with one passkey row, returning the credential's row id.
pub fn seed_member(front: &Front, user: &Ulid) -> i64 {
    front.sql(&nbm_testkit::seed::member_sql(
        &user.to_string(),
        "Ann",
        false,
        1,
        front.clock.now(),
    ));
    front.query_i64("SELECT rowid FROM credentials ORDER BY rowid DESC LIMIT 1")
}

/// Enrols a real passkey for a new member through the invite endpoints, with a throwaway
/// browser, and returns the credential id (base64url) `auth` now holds for the realm.
pub async fn enrol_member(
    front: &Front,
    auth: &mut TestAuthenticator,
    n: u8,
    knobs: &Knobs,
) -> String {
    use nbm_store::members::{insert_invite, NewInvite};
    use sha2::{Digest, Sha256};
    let tok = format!("nbmiv_{}", char::from(b'a' + n).to_string().repeat(43));
    let now = front.clock.now();
    let invite = NewInvite {
        invite_id: nbm_types::InviteId::parse(&format!("inv_01jf88000000000000000000{n:02}"))
            .unwrap(),
        token_hash: Sha256::digest(tok.as_bytes()).into(),
        roles: vec![],
        realm_admin: false,
        name_hint: Some("Cy".into()),
        for_user_id: None,
        created_by: "admin".into(),
        created_at: now,
        expires_at: now + 3600,
    };
    front
        .realm()
        .await
        .store
        .write(move |tx| insert_invite(tx, &invite))
        .await
        .unwrap();
    let mut b = front.browser();
    let (_, html, _) = b.get("/r/shop/invite").await;
    let attr = |name: &str| {
        html.split(&format!("{name}=\""))
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_owned()
    };
    let (status, v, _) = b
        .post_json(
            "/r/shop/invite/start",
            serde_json::json!({"form_token": attr("data-start-token"), "token": tok}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let cred = auth.register(&v["options"], &format!("https://{AUTH}"), knobs);
    let (status, v, _) = b
        .post_json(
            "/r/shop/invite/finish",
            serde_json::json!({"form_token": attr("data-finish-token"), "ceremony": v["ceremony"],
                               "credential": cred, "display_name": "Cy"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    auth.credential_ids(AUTH).pop().unwrap()
}

/// A browser signed in through the sign-in endpoints as the member `auth` holds a passkey for.
pub async fn signed_in(front: &Front, auth: &mut TestAuthenticator) -> Browser {
    let mut b = front.browser();
    let (_, html, _) = b.get("/r/shop/sign-in").await;
    let attr = |name: &str| {
        html.split(&format!("{name}=\""))
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_owned()
    };
    let (status, v, _) = b
        .post_json(
            "/r/shop/sign-in/start",
            serde_json::json!({"form_token": attr("data-start-token")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let cred = auth.authenticate(&v["options"], &format!("https://{AUTH}"), &Knobs::default());
    let (status, v, _) = b
        .post_json(
            "/r/shop/sign-in/finish",
            serde_json::json!({"form_token": attr("data-finish-token"), "ceremony": v["ceremony"],
                               "credential": cred, "txn": null}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    b
}

/// A browser holding a live session for a freshly seeded member `user` (one passkey row),
/// authenticated `auth_age` seconds before the clock's present. No ceremony runs: the session
/// row is written straight to the store. `realm_admin` sets the member's admin flag.
///
/// Named apart from [`signed_in`], which signs a real passkey in through the endpoints.
pub async fn signed_in_as(front: &Front, user: &Ulid, realm_admin: bool, auth_age: i64) -> Browser {
    let credential_row = seed_member(front, user);
    front.sql(&format!(
        "UPDATE users SET realm_admin = {} WHERE user_id = '{user}'",
        i64::from(realm_admin)
    ));
    let secret = crate::session::cookie::new_secret().unwrap();
    let hash = crate::session::cookie::hash(&secret);
    let new = nbm_store::sessions::NewSession {
        hash,
        public_sid: Ulid::from_bytes(hash[..16].try_into().unwrap()),
        user_id: *user,
        now: front.clock.now() - auth_age,
        idle_seconds: 3_600 * 24 * 365,
        absolute_seconds: 3_600 * 24 * 365,
        credential_row,
        amr: nbm_store::sessions::amr_for(false),
    };
    front
        .realm()
        .await
        .store
        .write(move |tx| nbm_store::sessions::create(tx, &new))
        .await
        .unwrap();
    let mut b = front.browser();
    b.set_cookie("__Host-nbm-s-shop", &secret);
    b
}

/// The start and finish form tokens for the session cookie `b` holds, as the account pages
/// bind them.
pub fn session_tokens(
    front: &Front,
    b: &Browser,
    (start, finish): (FormPurpose, FormPurpose),
) -> (String, String) {
    let cookie = b.jar.get("__Host-nbm-s-shop").unwrap();
    (
        form_token(front, start, cookie),
        form_token(front, finish, cookie),
    )
}

#[tokio::test]
async fn signed_in_helper_session_is_live() {
    let front = Front::new();
    let user = Ulid::from_bytes([5; 16]);
    let b = signed_in_as(&front, &user, true, 2_000).await;
    let realm = front.realm().await;
    let mut headers = HeaderMap::new();
    let cookie = b.jar.get("__Host-nbm-s-shop").unwrap();
    headers.insert(
        "cookie",
        format!("__Host-nbm-s-shop={cookie}").parse().unwrap(),
    );
    let s = crate::session::current(&realm, &headers)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.user_id.to_string(), user.to_string());
    assert!(!s.recent(front.clock.now()));
    assert_eq!(front.query_i64("SELECT realm_admin FROM users"), 1);
    let fresh = signed_in_as(&front, &Ulid::from_bytes([6; 16]), false, 10).await;
    let c2 = fresh.jar.get("__Host-nbm-s-shop").unwrap();
    let mut h2 = HeaderMap::new();
    h2.insert("cookie", format!("__Host-nbm-s-shop={c2}").parse().unwrap());
    assert!(crate::session::current(&realm, &h2)
        .await
        .unwrap()
        .unwrap()
        .recent(front.clock.now()));
}
