#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::page::app_link;
use crate::ceremony::harness::{enrol_member, signed_in, Browser, Front};
use crate::pages::msg::Msg;
use axum::http::StatusCode;
use nbm_store::config::ClientKind;
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_types::{ClientId, Label, RedirectUri};
use serde_json::json;

/// `s` as HTML text, the way the page layer escapes it.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn member() -> (Front, Browser) {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
    let b = signed_in(&front, &mut auth).await;
    (front, b)
}

/// The value of attribute `name` on the opening tag that starts with `form`.
fn attr(html: &str, form: &str, name: &str) -> String {
    let tag = html.split(form).nth(1).unwrap().split('>').next().unwrap();
    tag.split(&format!("{name}=\""))
        .nth(1)
        .unwrap_or_else(|| panic!("no {name} in {tag}"))
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn account_page_needs_a_session() {
    let front = Front::new();
    let mut b = front.browser();
    let (status, _, headers) = b.get("/r/shop/account").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers["location"], "/r/shop/sign-in");
}

#[tokio::test]
async fn account_page_shows_flag_and_escapes_names() {
    let (front, mut b) = member().await;
    front.sql(
        "UPDATE credentials SET name = '<b>\"x\"</b>', flagged_counter_regression = 1, \
         created_at = 1800000000, last_used_at = 1800086400",
    );
    let (status, html, _) = b.get("/r/shop/account").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("&lt;b&gt;&quot;x&quot;&lt;/b&gt;"), "{html}");
    assert!(!html.contains("<b>"));
    assert!(html.contains(&esc(Msg::PasskeyFlagged.text().unwrap())));
    assert!(html.contains("Added 15 January 2027"), "{html}");
    assert!(html.contains("Last used 16 January 2027"), "{html}");
    assert!(html.contains("data-passkey="));
    assert!(html.contains(Msg::ButtonAddPasskey.text().unwrap()));
    assert!(html.contains(Msg::ButtonSignOut.text().unwrap()));
    assert!(html.contains(Msg::ButtonSignOutEverywhere.text().unwrap()));
    // The one app client has one redirect URI: its origin is the link.
    assert!(
        html.contains("<a href=\"https://app.example.com/\">Go to web</a>"),
        "{html}"
    );
}

#[tokio::test]
async fn account_page_unflagged_unused_passkey_has_no_warning() {
    let (_front, mut b) = member().await;
    let (_, html, _) = b.get("/r/shop/account").await;
    assert!(!html.contains(&esc(Msg::PasskeyFlagged.text().unwrap())));
    assert!(html.contains(Msg::PasskeyNeverUsed.text().unwrap()) || html.contains("Last used"));
}

fn app(config: &mut nbm_store::RealmConfig) -> &mut nbm_store::config::ClientEntry {
    config
        .clients
        .iter_mut()
        .find(|c| c.kind == ClientKind::App)
        .unwrap()
}

#[tokio::test]
async fn account_page_app_link_rules() {
    let front = Front::new();
    let config = front.env.config.clone();
    assert_eq!(
        app_link(&config),
        Some(("web".to_owned(), "https://app.example.com/".to_owned()))
    );
    // A second redirect URI: no link. None at all: no link.
    let mut two = config.clone();
    app(&mut two)
        .redirect_uris
        .push(RedirectUri::parse("https://app.example.com/other").unwrap());
    assert_eq!(app_link(&two), None);
    app(&mut two).redirect_uris.clear();
    assert_eq!(app_link(&two), None);
    // A second app client: no link.
    let mut second = config.clone();
    let mut extra = app(&mut second).clone();
    extra.client_id = ClientId::parse("cl_01jf0000000000000000000009").unwrap();
    extra.label = Some(Label::parse("other").unwrap());
    second.clients.push(extra);
    assert_eq!(app_link(&second), None);
    // No app client at all: no link, and the page says the account is set up.
    let mut none = config.clone();
    none.clients.retain(|c| c.kind != ClientKind::App);
    assert_eq!(app_link(&none), None);
    // Only the origin is kept, not the path.
    let mut deep = config;
    app(&mut deep).redirect_uris =
        vec![RedirectUri::parse("https://app.example.com/cb/x").unwrap()];
    assert_eq!(
        app_link(&deep).map(|l| l.1),
        Some("https://app.example.com/".to_owned())
    );
    // An app with no label is named by its host, never silently dropped.
    let mut unlabelled = front.env.config.clone();
    app(&mut unlabelled).label = None;
    assert_eq!(
        app_link(&unlabelled),
        Some((
            "app.example.com".to_owned(),
            "https://app.example.com/".to_owned()
        ))
    );
}

/// The page's data attributes are exactly what the ceremony script and the endpoints read,
/// and every token on it works at its own endpoint.
#[tokio::test]
async fn account_page_forms_carry_working_endpoints_and_tokens() {
    let (front, mut b) = member().await;
    let (_, html, _) = b.get("/r/shop/account").await;
    let account = "<form data-mode=\"account\"";
    let add = "<form data-mode=\"add\"";
    for name in [
        "data-msgs",
        "data-account-token",
        "data-rename-url",
        "data-remove-url",
        "data-sign-out-url",
        "data-sign-out-everywhere-url",
        "data-reauth-start-url",
        "data-reauth-finish-url",
        "data-reauth-start-token",
        "data-reauth-finish-token",
    ] {
        assert!(!attr(&html, account, name).is_empty(), "{name}");
    }
    for name in [
        "data-msgs",
        "data-start-url",
        "data-finish-url",
        "data-start-token",
        "data-finish-token",
        "data-reauth-start-url",
        "data-reauth-finish-url",
        "data-reauth-start-token",
        "data-reauth-finish-token",
    ] {
        assert!(!attr(&html, add, name).is_empty(), "{name}");
    }
    assert_eq!(html.matches("<form").count(), 2);
    let at = |form: &str, n: &str| attr(&html, form, n);
    for (form, url, token) in [
        (add, "data-start-url", "data-start-token"),
        (add, "data-reauth-start-url", "data-reauth-start-token"),
        (account, "data-reauth-start-url", "data-reauth-start-token"),
    ] {
        let (s, v, _) = b
            .post_json(&at(form, url), json!({"form_token": at(form, token)}))
            .await;
        assert_eq!(s, StatusCode::OK, "{url}: {v}");
    }
    let row = front.query_i64("SELECT id FROM credentials");
    let (s, v, _) = b
        .post_json(
            &at(account, "data-rename-url"),
            json!({"form_token": at(account, "data-account-token"), "passkey": row, "name": "Laptop"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// Both forms say until when the last authentication counts, so the script knows before a
/// press whether it must authenticate first.
#[tokio::test]
async fn account_page_says_until_when_auth_is_recent() {
    let (front, mut b) = member().await;
    let auth_time = front.query_i64("SELECT MAX(auth_time) FROM sessions WHERE ended_at IS NULL");
    let (_, html, _) = b.get("/r/shop/account").await;
    let want = (auth_time + crate::session::RECENT_AUTH).to_string();
    assert_eq!(
        attr(&html, "<form data-mode=\"account\"", "data-recent-until"),
        want
    );
    assert_eq!(
        attr(&html, "<form data-mode=\"add\"", "data-recent-until"),
        want
    );
}

/// Only an active realm admin gets the link to the admin page.
#[tokio::test]
async fn account_page_links_admin_page_for_admins_only() {
    use crate::ceremony::harness::signed_in_as;
    use nbm_types::Ulid;
    let front = Front::new();
    let link = "<a href=\"/r/shop/admin\">";
    let mut admin = signed_in_as(&front, &Ulid::from_bytes([1; 16]), true, 0).await;
    let (status, html, _) = admin.get("/r/shop/account").await;
    assert_eq!(status, StatusCode::OK);
    let realm = front.env.config.realm.display_name.as_str();
    let label = Msg::AccountAdminLink.fill(&[("realm", realm)]).unwrap();
    assert!(
        html.contains(&format!("{link}{}</a>", esc(&label))),
        "{html}"
    );
    let mut member = signed_in_as(&front, &Ulid::from_bytes([2; 16]), false, 0).await;
    let (status, html, _) = member.get("/r/shop/account").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!html.contains(link), "{html}");
    assert!(!html.contains("/admin"), "{html}");
}
