#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::cookie::{self, PRE};
use super::*;
use crate::ceremony::harness::{form_token, seed_member, Front};
use crate::cookies::FormPurpose;
use axum::http::header::COOKIE;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::middleware::{from_fn, Next};
use axum::routing::{get, post};
use axum::Router;
use nbm_store::sessions::{self, NewSession};
use nbm_testkit::snapshot::StoreSnapshot;
use nbm_types::Clock;
use nbm_types::RealmSlug;
use serde_json::json;

const USER: &str = "01jf0000000000000000000010";
const SID: &str = "01jf0000000000000000000011";

fn slug(s: &str) -> RealmSlug {
    RealmSlug::parse(s).unwrap()
}

fn with_cookie(name: &str, value: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        COOKIE,
        HeaderValue::from_str(&format!("{name}={value}")).unwrap(),
    );
    h
}

/// A live session for a seeded member; returns the cookie value.
async fn sign_in(front: &Front, realm: &RealmCtx) -> String {
    let user = Ulid::parse(USER).unwrap();
    let row = seed_member(front, &user);
    let value = cookie::new_secret().unwrap();
    let s = NewSession {
        hash: cookie::hash(&value),
        public_sid: Ulid::parse(SID).unwrap(),
        user_id: user,
        now: front.clock.now(),
        idle_seconds: 3600,
        absolute_seconds: 86400,
        credential_row: row,
        amr: sessions::amr_for(false),
    };
    realm
        .store
        .write(move |tx| sessions::create(tx, &s))
        .await
        .unwrap();
    value
}

#[test]
fn cookie_attributes_exact() {
    let v = "A".repeat(43);
    let set = cookie::set_session(&v, &slug("shop"), 120);
    assert_eq!(
        set.to_str().unwrap(),
        format!("__Host-nbm-s-shop={v}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=120")
    );
    assert_eq!(
        cookie::set_pre(&v).to_str().unwrap(),
        format!("__Host-nbm-pre={v}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600")
    );
    assert_eq!(
        cookie::clear_session(&slug("shop")).to_str().unwrap(),
        "__Host-nbm-s-shop=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
    );
    assert_eq!(cookie::session_name(&slug("shop")), "__Host-nbm-s-shop");
}

#[test]
fn secrets_are_43_base64url_characters() {
    let a = cookie::new_secret().unwrap();
    assert_eq!(a.len(), 43);
    assert!(a
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    assert_ne!(a, cookie::new_secret().unwrap());
}

#[test]
fn pre_value_rejects_malformed() {
    let ok = "B".repeat(43);
    assert_eq!(cookie::pre_value(&with_cookie(PRE, &ok)), Some(ok.as_str()));
    for bad in [
        "B".repeat(42),
        "B".repeat(44),
        format!("{}+", "B".repeat(42)),
        format!("{}=", "B".repeat(42)),
        String::new(),
    ] {
        assert_eq!(cookie::pre_value(&with_cookie(PRE, &bad)), None, "{bad:?}");
    }
    assert_eq!(cookie::pre_value(&HeaderMap::new()), None);
}

#[test]
fn recent_auth_boundary() {
    let ctx = SessionCtx {
        hash: [0; 32],
        cookie: "SECRETVALUE".into(),
        public_sid: Ulid::parse(SID).unwrap(),
        user_id: Ulid::parse(USER).unwrap(),
        auth_time: 1000,
        credential_row: None,
        amr: r#"["hwk","user"]"#.into(),
    };
    assert!(ctx.recent(1900));
    assert!(!ctx.recent(1901));
    assert!(!format!("{ctx:?}").contains("SECRETVALUE"));
}

#[tokio::test]
async fn other_realms_session_cookie_ignored() {
    let front = Front::new();
    let realm = front.realm().await;
    let value = sign_in(&front, &realm).await;
    let own = with_cookie(&cookie::session_name(&realm.slug), &value);
    let got = current(&realm, &own).await.unwrap().unwrap();
    assert_eq!(got.cookie, value);
    assert_eq!(got.user_id, Ulid::parse(USER).unwrap());
    assert_eq!(got.public_sid, Ulid::parse(SID).unwrap());
    let other = with_cookie("__Host-nbm-s-other", &value);
    assert!(current(&realm, &other).await.unwrap().is_none());
    assert!(current(&realm, &HeaderMap::new()).await.unwrap().is_none());
    let junk = with_cookie(&cookie::session_name(&realm.slug), "short");
    assert!(current(&realm, &junk).await.unwrap().is_none());
}

#[tokio::test]
async fn touch_writes_once_per_minute() {
    let front = Front::new();
    let realm = front.realm().await;
    let value = sign_in(&front, &realm).await;
    let h = with_cookie(&cookie::session_name(&realm.slug), &value);
    let seen = || front.query_i64("SELECT last_seen_at FROM sessions");
    let absolute = || front.query_i64("SELECT absolute_expires_at FROM sessions");
    let (t0, abs0) = (front.clock.now(), absolute());
    front.clock.advance(30);
    assert!(current(&realm, &h).await.unwrap().is_some());
    assert_eq!(seen(), t0);
    front.clock.advance(31);
    assert!(current(&realm, &h).await.unwrap().is_some());
    assert_eq!(seen(), t0 + 61);
    assert_eq!(
        front.query_i64("SELECT idle_expires_at FROM sessions"),
        t0 + 61 + 3600
    );
    assert_eq!(absolute(), abs0);
}

#[tokio::test]
async fn expired_or_ended_session_is_none_and_writes_nothing() {
    let front = Front::new();
    let realm = front.realm().await;
    let value = sign_in(&front, &realm).await;
    let h = with_cookie(&cookie::session_name(&realm.slug), &value);
    front.clock.advance(3600);
    let before = StoreSnapshot::take(&front.store_path());
    assert!(current(&realm, &h).await.unwrap().is_none());
    before.assert_unchanged_except(&StoreSnapshot::take(&front.store_path()), &[]);

    front.clock.set(crate::ceremony::harness::START + 100);
    front.sql("UPDATE sessions SET ended_at = 1, end_reason = 'signout'");
    let before = StoreSnapshot::take(&front.store_path());
    assert!(current(&realm, &h).await.unwrap().is_none());
    before.assert_unchanged_except(&StoreSnapshot::take(&front.store_path()), &[]);
}

/// While admin's removal of the member is recorded and not finished, their session is not
/// honoured; another member's removal, or another op, leaves it alone; a record that can't
/// be read refuses every session with `realm_not_ready`.
#[tokio::test]
async fn a_pending_removal_of_the_member_refuses_their_session() {
    use crate::admin_busy::put_record;
    let front = Front::new();
    let realm = front.realm().await;
    let value = sign_in(&front, &realm).await;
    let h = with_cookie(&cookie::session_name(&realm.slug), &value);
    let other = "01jf0000000000000000000099";
    put_record(&realm, Some(("member.disable", json!({"user_id": other}))));
    assert!(current(&realm, &h).await.unwrap().is_some());
    put_record(&realm, Some(("member.enable", json!({"user_id": USER}))));
    assert!(current(&realm, &h).await.unwrap().is_some());
    for op in ["member.disable", "member.reinvite"] {
        put_record(&realm, Some((op, json!({"user_id": USER}))));
        assert!(current(&realm, &h).await.unwrap().is_none(), "{op}");
    }
    put_record(&realm, None);
    let e = current(&realm, &h).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::RealmNotReady);
}

async fn me(s: SessionCtx) -> String {
    s.user_id.to_string()
}

#[tokio::test]
async fn extractor_redirects_get_and_refuses_post() {
    let front = Front::new();
    let realm = front.realm().await;
    let value = sign_in(&front, &realm).await;
    let app = Router::new()
        .route("/me", get(me))
        .route("/me-post", post(me))
        .layer(from_fn(
            move |mut req: axum::extract::Request, next: Next| {
                let realm = realm.clone();
                async move {
                    req.extensions_mut().insert(realm);
                    next.run(req).await
                }
            },
        ))
        .with_state(front.state.clone());
    let mut b = front.browser_on(app);
    let (status, _, h) = b.get("/me").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(h["location"], "/r/shop/sign-in");
    let head = axum::http::Request::builder()
        .method("HEAD")
        .uri("/me")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = tower::ServiceExt::oneshot(b.app_for_test(), head)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()["location"], "/r/shop/sign-in");
    let (status, v, _) = b.post_json("/me-post", json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"]["code"], "not_signed_in");
    b.set_cookie("__Host-nbm-s-shop", &value);
    let (status, text, _) = b.get("/me").await;
    assert_eq!((status, text.as_str()), (StatusCode::OK, USER));
    let mut b2 = b.without_origin();
    let (status, v, _) = b2.post_json("/me-post", json!({})).await;
    assert_eq!((status, v), (StatusCode::OK, json!(USER)));
}

#[tokio::test]
async fn harness_browser_and_form_tokens() {
    let front = Front::new();
    let realm = front.realm().await;
    let mut b = front.browser();
    let (status, page, _) = b.get("/r/shop/nowhere").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(page.contains("data-page=\"error\""));
    assert!(front.cap.lines().iter().all(|l| l["event"] != "wiring_bug"));
    let pre = cookie::new_secret().unwrap();
    let token = form_token(&front, FormPurpose::Account, &pre);
    assert!(realm.form_token_ok(
        front.state.mac(),
        &with_cookie(PRE, &pre),
        FormPurpose::Account,
        PRE,
        &token
    ));
}
