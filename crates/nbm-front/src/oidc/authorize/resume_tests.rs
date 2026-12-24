//! `GET /authorize/continue`: the code after a ceremony, the two-tab rule, single sign-on
//! across a realm's apps, and confirm mode for `prompt=login`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::harness::{enrol_member, signed_in, signed_in_as, Browser, Front};
use crate::oidc::authorize::params_tests::{base, query, with};
use crate::oidc::harness::app_client;
use axum::http::{HeaderMap, StatusCode};
use nbm_store::write_config;
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_types::{ClientId, Clock, RedirectUri, Ulid};
use serde_json::{json, Value};

const ORIGIN: &str = "https://auth.example.com";
const SHOP_CB: &str = "https://shop.example.com/cb";
const BLOG_CB: &str = "https://blog.example.com/cb";
const AUTHZ: &str = "__Host-nbm-authz-shop";
const SESSION: &str = "__Host-nbm-s-shop";
const CONTINUE: &str = "/r/shop/authorize/continue";

/// A realm with two apps, `shop` and `blog`, and one member whose passkey `auth` holds.
struct Realm {
    front: Front,
    auth: TestAuthenticator,
    shop: ClientId,
    blog: ClientId,
}

async fn realm() -> Realm {
    let front = Front::new();
    let (shop, _) = app_client(&front, "shop", SHOP_CB);
    let (blog, _) = app_client(&front, "blog", BLOG_CB);
    let mut auth = TestAuthenticator::new();
    enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    Realm {
        front,
        auth,
        shop,
        blog,
    }
}

impl Realm {
    fn shop_q(&self) -> Vec<(String, String)> {
        base(&self.shop.to_string(), SHOP_CB)
    }

    fn blog_q(&self) -> Vec<(String, String)> {
        with(
            base(&self.blog.to_string(), BLOG_CB),
            "state",
            Some("blog-st"),
        )
    }

    fn count(&self, sql: &str) -> i64 {
        self.front.query_i64(&format!("SELECT count(*) FROM {sql}"))
    }
}

async fn authorize(b: &mut Browser, q: &[(String, String)]) -> (StatusCode, HeaderMap) {
    let (s, _, h) = b.get(&format!("/r/shop/authorize?{}", query(q))).await;
    (s, h)
}

fn attr(html: &str, name: &str) -> String {
    html.split(&format!("{name}=\""))
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or_else(|| panic!("no {name} in {html}"))
        .to_owned()
}

/// The sign-in page as a browser loads it.
async fn page(b: &mut Browser) -> String {
    let (status, html, _) = b.get("/r/shop/sign-in").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    html
}

/// Runs the ceremony of a loaded sign-in or confirm page and returns the finish answer. The
/// sign-in finish carries `txn` (the page's own unless overridden).
async fn ceremony(
    b: &mut Browser,
    auth: &mut TestAuthenticator,
    html: &str,
) -> (StatusCode, Value, HeaderMap) {
    let (start, finish) = (attr(html, "data-start-url"), attr(html, "data-finish-url"));
    let (status, v, _) = b
        .post_json(
            &start,
            json!({"form_token": attr(html, "data-start-token")}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let mut body = json!({"form_token": attr(html, "data-finish-token"),
                          "ceremony": v["ceremony"], "credential": cred});
    if html.contains("data-txn=\"") {
        body["txn"] = json!(attr(html, "data-txn"));
    }
    b.post_json(&finish, body).await
}

/// The decoded query of a redirect to `cb`.
fn redirect(h: &HeaderMap, cb: &str) -> Vec<(String, String)> {
    let loc = h["location"].to_str().unwrap();
    let q = loc
        .strip_prefix(&format!("{cb}?"))
        .unwrap_or_else(|| panic!("{loc}"));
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

fn clears_authz(h: &HeaderMap) -> bool {
    h.get_all("set-cookie").iter().any(|v| {
        v.to_str().unwrap().starts_with(&format!("{AUTHZ}=;"))
            && v.to_str().unwrap().ends_with("Max-Age=0")
    })
}

fn assert_bounced(status: StatusCode, h: &HeaderMap) {
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(h["location"], "/r/shop/sign-in");
    assert!(!clears_authz(h), "the transaction is kept");
}

#[tokio::test]
async fn continue_after_sign_in_issues_code_and_clears_txn() {
    let mut r = realm().await;
    let mut b = r.front.browser();
    let (status, _) = authorize(&mut b, &r.shop_q()).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let html = page(&mut b).await;
    let (status, v, _) = ceremony(&mut b, &mut r.auth, &html).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"next": CONTINUE}));
    let (status, _, h) = b.get(CONTINUE).await;
    assert_eq!(status, StatusCode::FOUND);
    let pairs = redirect(&h, SHOP_CB);
    let names: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(names, ["code", "state", "iss"]);
    assert_eq!(value(&pairs, "state"), Some("st"));
    assert!(clears_authz(&h));
    assert!(!b.jar.contains_key(AUTHZ));
    assert_eq!(r.count("codes"), 1);
    // The transaction is spent: a second continue is the expired notice.
    let (status, html, _) = b.get(CONTINUE).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(html.contains("data-page=\"authorize-expired\""), "{html}");
    assert_eq!(r.count("codes"), 1);
}

#[tokio::test]
async fn two_tabs_same_realm_last_authorize_wins() {
    let mut r = realm().await;
    let mut b = r.front.browser();
    authorize(&mut b, &r.shop_q()).await;
    let tab1 = page(&mut b).await;
    let txn_a = attr(&tab1, "data-txn");
    // Tab 2, same cookie jar, replaces the transaction.
    authorize(&mut b, &r.blog_q()).await;
    let tab2 = page(&mut b).await;
    assert_ne!(attr(&tab2, "data-txn"), txn_a);
    let (status, v, h) = ceremony(&mut b, &mut r.auth, &tab1).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"]["code"], "signin_replaced");
    let set = h.get_all("set-cookie");
    assert!(set
        .iter()
        .any(|c| c.to_str().unwrap().starts_with(&format!("{SESSION}="))));
    let (status, _, h) = b.get(CONTINUE).await;
    assert_eq!(status, StatusCode::FOUND);
    let pairs = redirect(&h, BLOG_CB);
    assert_eq!(value(&pairs, "state"), Some("blog-st"));
    assert_eq!(
        r.front.sql_text("SELECT client_id FROM codes"),
        r.blog.to_string()
    );
    assert_eq!(r.front.sql_text("SELECT redirect_uri FROM codes"), BLOG_CB);
}

#[tokio::test]
async fn shared_realm_sso_no_second_ceremony() {
    let mut r = realm().await;
    let mut b = r.front.browser();
    authorize(&mut b, &r.shop_q()).await;
    let html = page(&mut b).await;
    ceremony(&mut b, &mut r.auth, &html).await;
    let (status, _, _) = b.get(CONTINUE).await;
    assert_eq!(status, StatusCode::FOUND);
    let ceremonies = r.count("ceremonies");
    let (status, h) = authorize(&mut b, &r.blog_q()).await;
    assert_eq!(status, StatusCode::FOUND, "a code at once");
    assert!(value(&redirect(&h, BLOG_CB), "code").is_some());
    assert_eq!(r.count("ceremonies"), ceremonies, "no ceremony row");
    assert_eq!(r.count("codes"), 2);
    assert_eq!(r.count("(SELECT DISTINCT session_hash FROM codes)"), 1);
    let hash = crate::session::cookie::hash(&b.jar[SESSION]).to_vec();
    assert_eq!(
        r.front.sql_blobs("SELECT DISTINCT session_hash FROM codes"),
        [hash]
    );
}

#[tokio::test]
async fn prompt_login_keeps_session_and_refreshes_auth_time() {
    let mut r = realm().await;
    let mut b = signed_in(&r.front, &mut r.auth).await;
    let hash = crate::session::cookie::hash(&b.jar[SESSION]);
    let hex: String = hash.iter().map(|x| format!("{x:02x}")).collect();
    let user = r.front.sql_text(&format!(
        "SELECT user_id FROM sessions WHERE session_hash = x'{hex}'"
    ));
    r.front.sql(&format!(
        "INSERT INTO families VALUES ('f1', '01jf6600000000000000000011', '{}', '{user}', \
         x'{hex}', NULL, 0, 'openid', 1, 99999999999, 99999999999, NULL, NULL);",
        r.shop
    ));
    r.front.clock.advance(120);
    let (status, h) = authorize(&mut b, &with(r.shop_q(), "prompt", Some("login"))).await;
    assert_bounced(status, &h);
    let html = page(&mut b).await;
    assert!(html.contains("data-mode=\"confirm\""), "{html}");
    assert!(!html.contains("data-mode=\"sign-in\""), "{html}");
    assert!(html.contains("you, Cy</h1>"), "{html}");
    assert_eq!(
        attr(&html, "data-start-url"),
        "/r/shop/account/reauth/start"
    );
    let next = attr(&html, "data-next-url");
    assert!(next.starts_with(&format!("{CONTINUE}?txn=")), "{next}");
    let (status, v, _) = ceremony(&mut b, &mut r.auth, &html).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, h) = b.get(&next).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(value(&redirect(&h, SHOP_CB), "code").is_some());
    let now = r.front.clock.now();
    let live = format!("sessions WHERE session_hash = x'{hex}' AND ended_at IS NULL");
    assert_eq!(r.count(&live), 1, "the session stands");
    assert_eq!(
        r.front.query_i64(&format!(
            "SELECT auth_time FROM sessions WHERE session_hash = x'{hex}'"
        )),
        now
    );
    assert_eq!(r.front.query_i64("SELECT auth_time FROM codes"), now);
    assert_eq!(
        r.count("families WHERE family_id = 'f1' AND revoked_at IS NULL"),
        1
    );
}

/// The confirm ceremony sets the session's `amr` along with `auth_time`: a session opened with
/// a device-bound key and confirmed with a synced passkey is `swk` from then on, and so is the
/// code (whose `amr` becomes the ID token's). The credential binding stays.
#[tokio::test]
async fn confirm_with_synced_passkey_moves_amr() {
    let mut r = realm().await;
    let mut b = signed_in(&r.front, &mut r.auth).await;
    let hash = crate::session::cookie::hash(&b.jar[SESSION]);
    let hex: String = hash.iter().map(|x| format!("{x:02x}")).collect();
    let amr = |from: &str| r.front.sql_text(&format!("SELECT amr FROM {from}"));
    let session = format!("sessions WHERE session_hash = x'{hex}'");
    assert_eq!(amr(&session), r#"["hwk","user"]"#);
    let bound = r
        .front
        .query_i64(&format!("SELECT credential_id FROM {session}"));
    // The passkey is now one that syncs (the next ceremony's stored flag).
    r.front.sql("UPDATE credentials SET backup_eligible = 1");
    r.front.clock.advance(120);
    authorize(&mut b, &with(r.shop_q(), "prompt", Some("login"))).await;
    let html = page(&mut b).await;
    let (status, v, _) = ceremony(&mut b, &mut r.auth, &html).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, h) = b.get(&attr(&html, "data-next-url")).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(value(&redirect(&h, SHOP_CB), "code").is_some());
    assert_eq!(amr(&session), r#"["swk","user"]"#);
    assert_eq!(amr("codes"), r#"["swk","user"]"#);
    assert_eq!(
        r.front
            .query_i64(&format!("SELECT credential_id FROM {session}")),
        bound
    );
}

#[tokio::test]
async fn continue_without_fresh_ceremony_bounces() {
    let mut r = realm().await;
    let mut b = signed_in(&r.front, &mut r.auth).await;
    r.front.clock.advance(5);
    authorize(&mut b, &with(r.shop_q(), "prompt", Some("login"))).await;
    let (status, _, h) = b.get(CONTINUE).await;
    assert_bounced(status, &h);
    assert_eq!(r.count("codes"), 0);
}

#[tokio::test]
async fn continue_without_session_bounces_to_sign_in() {
    let r = realm().await;
    let mut b = r.front.browser();
    authorize(&mut b, &r.shop_q()).await;
    let (status, _, h) = b.get(CONTINUE).await;
    assert_bounced(status, &h);
    assert!(b.jar.contains_key(AUTHZ));
}

#[tokio::test]
async fn continue_rechecks_redirect_against_current_config() {
    let r = realm().await;
    let mut b = r.front.browser();
    authorize(&mut b, &r.shop_q()).await;
    let mut cfg = (*r.front.config()).clone();
    let shop = cfg
        .clients
        .iter_mut()
        .find(|c| c.client_id == r.shop)
        .unwrap();
    shop.redirect_uris = vec![RedirectUri::parse("https://shop.example.com/other").unwrap()];
    write_config(&r.front.env.paths.config_dir(), &cfg).unwrap();
    let (status, html, h) = b.get(CONTINUE).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(h.get("location").is_none());
    assert!(html.contains("data-page=\"authorize-broken\""), "{html}");
    assert_eq!(r.count("codes"), 0);
}

#[tokio::test]
async fn continue_without_txn_is_notice() {
    let r = realm().await;
    let mut b = r.front.browser();
    let (status, html, h) = b.get(CONTINUE).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(html.contains("data-page=\"authorize-expired\""), "{html}");
    assert!(
        html.contains("This sign-in took too long to finish. Go back to the app and try again.")
    );
    assert!(clears_authz(&h));
    assert!(h.get("location").is_none());
}

/// A session whose user was disabled without it ending (a crash window, spec §7 re-checks):
/// continue answers `access_denied` and drops the transaction.
#[tokio::test]
async fn continue_for_disabled_user_is_access_denied() {
    let r = realm().await;
    let user = Ulid::from_bytes([9; 16]);
    let mut b = signed_in_as(&r.front, &user, false, 10).await;
    authorize(&mut b, &with(r.shop_q(), "prompt", Some("login"))).await;
    r.front.sql(&format!(
        "UPDATE users SET state = 'disabled' WHERE user_id = '{user}'"
    ));
    let (status, _, h) = b.get(CONTINUE).await;
    assert_eq!(status, StatusCode::FOUND);
    let pairs = redirect(&h, SHOP_CB);
    assert_eq!(value(&pairs, "error"), Some("access_denied"));
    assert_eq!(value(&pairs, "state"), Some("st"));
    assert!(clears_authz(&h));
    assert_eq!(r.count("codes"), 0);
}

/// A fresh ceremony is one after the session's last authentication, even within one second:
/// a direct continue in the authorize's own second, with no ceremony, bounces (`max_age=0` and
/// `prompt=login` alike).
#[tokio::test]
async fn continue_in_the_same_second_without_ceremony_bounces() {
    let r = realm().await;
    for (n, (name, v)) in [("max_age", "0"), ("prompt", "login")]
        .into_iter()
        .enumerate()
    {
        let user = Ulid::from_bytes([20 + u8::try_from(n).unwrap(); 16]);
        let mut b = signed_in_as(&r.front, &user, false, 0).await;
        let (status, h) = authorize(&mut b, &with(r.shop_q(), name, Some(v))).await;
        assert_bounced(status, &h);
        let (status, _, h) = b.get(CONTINUE).await;
        assert_bounced(status, &h);
        assert_eq!(r.count("codes"), 0, "{name}");
    }
}

/// A confirm finished in tab 1 after tab 2 replaced the transaction says so, as sign-in does,
/// and leaves tab 2's transaction standing.
#[tokio::test]
async fn confirm_after_replaced_txn_says_replaced() {
    let mut r = realm().await;
    let mut b = signed_in(&r.front, &mut r.auth).await;
    r.front.clock.advance(60);
    authorize(&mut b, &with(r.shop_q(), "prompt", Some("login"))).await;
    let tab1 = page(&mut b).await;
    let next = attr(&tab1, "data-next-url");
    assert!(next.starts_with(&format!("{CONTINUE}?txn=")), "{next}");
    authorize(&mut b, &with(r.blog_q(), "prompt", Some("login"))).await;
    let (status, v, _) = ceremony(&mut b, &mut r.auth, &tab1).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, html, h) = b.get(&next).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(html.contains("This sign-in was replaced by one started in another tab."));
    assert!(!clears_authz(&h));
    assert_eq!(r.count("codes"), 0);
    // Tab 2's own continue still works.
    let (status, _, h) = b.get(CONTINUE).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(value(&redirect(&h, BLOG_CB), "code").is_some());
}

/// `max_age` is judged again when the transaction completes: a session that aged past it
/// while the request waited gets the confirm ceremony first, then the code.
#[tokio::test]
async fn continue_rechecks_max_age_against_a_session_that_aged_past_it() {
    let mut r = realm().await;
    let mut b = signed_in(&r.front, &mut r.auth).await;
    // A transaction sealed while no session was live (another tab, before the sign-in).
    let mut other = r.front.browser();
    authorize(&mut other, &with(r.shop_q(), "max_age", Some("60"))).await;
    b.jar.insert(AUTHZ.into(), other.jar[AUTHZ].clone());
    r.front.clock.advance(120);
    let (status, _, h) = b.get(CONTINUE).await;
    assert_bounced(status, &h);
    assert_eq!(r.count("codes"), 0);
    let html = page(&mut b).await;
    assert!(html.contains("data-mode=\"confirm\""), "{html}");
    let next = attr(&html, "data-next-url");
    let (status, v, _) = ceremony(&mut b, &mut r.auth, &html).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, _, h) = b.get(&next).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(value(&redirect(&h, SHOP_CB), "code").is_some());
}

/// A ceremony done for a `max_age=0` request satisfies it, however many seconds pass between
/// the ceremony and `continue`.
#[tokio::test]
async fn max_age_zero_completes_when_continue_lands_seconds_later() {
    let mut r = realm().await;
    let mut b = r.front.browser();
    let (status, h) = authorize(&mut b, &with(r.shop_q(), "max_age", Some("0"))).await;
    assert_bounced(status, &h);
    r.front.clock.advance(3);
    let html = page(&mut b).await;
    let (status, v, _) = ceremony(&mut b, &mut r.auth, &html).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    r.front.clock.advance(2);
    let (status, _, h) = b.get(CONTINUE).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(value(&redirect(&h, SHOP_CB), "code").is_some());
}

/// `continue` counts against the per-address authorize limit, as `/authorize` does, and the
/// code it issues against the member's.
#[tokio::test]
async fn continue_counts_against_the_authorize_limit() {
    let mut r = realm().await;
    let mut b = r.front.browser();
    authorize(&mut b, &r.shop_q()).await;
    let html = page(&mut b).await;
    let (status, v, _) = ceremony(&mut b, &mut r.auth, &html).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let realm_id = r.front.env.id;
    let keys = || r.front.state.volume().authorize.keys(&realm_id);
    // The address and its `/24`.
    assert_eq!(keys(), 2);
    let mut elsewhere = b.fork().on_ip(77);
    let (status, _, _) = elsewhere.get(CONTINUE).await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        keys(),
        4,
        "the continue was counted under its own address, its `/24` and its member"
    );
}

/// A member's codes count against the authorize limit per member as well as per address, so
/// one member moving between addresses is still bounded.
#[tokio::test]
async fn one_members_codes_are_bounded_across_addresses() {
    let r = realm().await;
    let mut cfg = (*r.front.config()).clone();
    cfg.realm.limits = Some(nbm_store::limits::Limits {
        authorize_per_ip_per_min: Some(10),
        ..Default::default()
    });
    write_config(&r.front.env.paths.config_dir(), &cfg).unwrap();
    let b = signed_in_as(&r.front, &Ulid::from_bytes([4; 16]), false, 10).await;
    for n in 0..11u8 {
        let mut from = b.fork().on_ip(100 + n);
        let (s, h) = authorize(&mut from, &r.shop_q()).await;
        if n < 10 {
            assert_eq!(s, StatusCode::FOUND, "sign-on {n}: {h:?}");
        } else {
            assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "sign-on {n}: {h:?}");
        }
    }
    assert_eq!(r.count("codes"), 10);
}
