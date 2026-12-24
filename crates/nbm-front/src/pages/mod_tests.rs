#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::{
    render, respond, AccountTokens, AccountView, CeremonyView, Page, PageCtx, PasskeyView,
};
use crate::cache::fixtures::{sample_config, REALM_A};
use crate::log::Logger;
use crate::mw::headers::{CspExtra, CspNonce, Origin};
use crate::pages::msg::Msg;
use axum::http::StatusCode;
use axum::response::Response;
use nbm_store::RealmConfig;
use nbm_types::{Brand, ErrorCode};
use serde_json::{json, Value};
use std::sync::Arc;

const EVIL: &str = "</style><script>alert(1)</script>'\"&";
const ESC: &str = "&lt;/style&gt;&lt;script&gt;alert(1)&lt;/script&gt;&#39;&quot;&amp;";
const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn nonce() -> CspNonce {
    CspNonce("test-nonce".into())
}

fn cfg(display: &str, brand: &Value) -> Arc<RealmConfig> {
    let mut c = sample_config(REALM_A, "shop", "auth.example.com", &[]);
    c.realm.display_name = display.into();
    c.realm.brand = Brand::from_value(brand, "/b").unwrap();
    Arc::new(c)
}

fn realm_ctx(display: &str, brand: &Value) -> PageCtx {
    PageCtx::realm(nonce(), cfg(display, brand))
}

fn gate_ctx(display: &str, brand: &Value) -> PageCtx {
    PageCtx::gate(nonce(), cfg(display, brand))
}

async fn body(resp: Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn html(page: &Page, ctx: &PageCtx) -> String {
    body(render(page, ctx).unwrap()).await
}

fn view() -> CeremonyView {
    CeremonyView {
        start_token: "tok123".into(),
        finish_token: "tok456".into(),
        txn: None,
        script: None,
        script_msgs: &[],
        confirm: None,
    }
}

fn account_view() -> AccountView {
    let token = |s: &str| s.to_owned();
    AccountView {
        tokens: AccountTokens {
            account: token("t-account"),
            add_start: token("t-add-start"),
            add_finish: token("t-add-finish"),
            reauth_start: token("t-reauth-start"),
            reauth_finish: token("t-reauth-finish"),
        },
        passkeys: vec![PasskeyView {
            row: 7,
            name: "Laptop".into(),
            created_at: 1_800_000_000,
            last_used_at: None,
            flagged: false,
        }],
        app: None,
        name_max: 64,
        realm_admin: false,
        recent_until: 1_800_000_900,
        script: None,
        script_msgs: &[],
    }
}

fn notice() -> Page {
    Page::Notice {
        status: StatusCode::FORBIDDEN,
        marker: "refused",
        title: Msg::ErrorRefusedTitle,
        text: Msg::SignInFailed,
    }
}

fn all_pages() -> Vec<(Page, &'static str, u16, bool)> {
    // (page, data-page, status, needs the realm look)
    vec![
        (Page::Error(StatusCode::NOT_FOUND), "error", 404, false),
        (Page::Maintenance, "maintenance", 503, false),
        (Page::Busy, "busy", 503, false),
        (Page::Throttled { retry_after: 9 }, "throttled", 429, false),
        (notice(), "refused", 403, true),
        (Page::SignIn(view()), "sign-in", 200, true),
        (Page::Invite(view()), "invite", 200, true),
        (Page::Account(account_view()), "account", 200, true),
        (Page::SignedOut, "signed-out", 200, true),
        (crate::gate::FAILED, "gate-failed", 400, false),
    ]
}

fn evil_brand() -> Value {
    let slots = json!({"tab_title": EVIL, "sign_in_heading": EVIL, "sign_in_intro": EVIL,
        "invite_heading": EVIL, "invite_intro": EVIL, "signed_out_message": EVIL});
    json!({"logo": {"sha256": SHA, "alt": EVIL}, "favicon": {"sha256": SHA2},
           "text": {"fr": slots}})
}

#[tokio::test]
async fn r50_every_slot_escaped_with_lang() {
    let ctx = realm_ctx(EVIL, &evil_brand());
    for (page, marker, _, _) in all_pages() {
        let out = html(&page, &ctx).await;
        assert!(!out.contains("<script>alert"), "{marker}");
        assert!(out.contains(ESC), "{marker}: escaped form shows");
        assert!(!out.contains(EVIL), "{marker}");
        let style = out
            .split_once("<style nonce=\"")
            .and_then(|(_, t)| t.split_once("\">"))
            .and_then(|(_, t)| t.split_once("</style>"))
            .map(|(s, _)| s)
            .unwrap();
        assert!(!style.contains("alert") && !style.contains(ESC), "{marker}");
        assert!(out.contains("<html lang=\"en\">"), "{marker}");
        assert!(out.contains(&format!("alt=\"{ESC}\"")), "{marker}");
        match marker {
            "sign-in" => {
                assert!(out.contains(&format!("<h1 lang=\"fr\">{ESC}</h1>")));
                assert!(out.contains(&format!("<p lang=\"fr\">{ESC}</p>")));
            }
            "invite" => {
                assert!(out.contains(&format!("<h1 lang=\"fr\">{ESC}</h1>")));
                assert!(out.contains(&format!("<p lang=\"fr\">{ESC}</p>")));
            }
            "signed-out" => assert!(out.contains(&format!("<p lang=\"fr\">{ESC}</p>"))),
            _ => {}
        }
    }
    let out = html(&Page::SignIn(view()), &ctx).await;
    assert!(out.contains(&format!("<title>Sign in – {ESC}</title>")));
}

#[tokio::test]
async fn brand_text_with_braces_not_interpolated() {
    let text = "{realm} {{title}} שלום";
    let brand = json!({"text": {"he": {"sign_in_heading": text}}});
    let out = html(&Page::SignIn(view()), &realm_ctx("Shop", &brand)).await;
    assert!(
        out.contains(&format!("<h1 lang=\"he\">{text}</h1>")),
        "{out}"
    );
}

#[tokio::test]
async fn builtin_copy_carries_en_lang() {
    let out = html(&Page::SignIn(view()), &realm_ctx("Shop", &json!({}))).await;
    assert!(out.contains("<h1 lang=\"en\">Sign in to Shop</h1>"));
    assert!(out.contains("<p lang=\"en\">Use the passkey you set up when you joined.</p>"));
    let out = html(&Page::SignedOut, &realm_ctx("Shop", &json!({}))).await;
    assert!(out.contains("<p lang=\"en\">You&#39;re signed out of Shop.</p>"));
}

#[tokio::test]
async fn title_page_dash_tab_title() {
    let with = json!({"text": {"en": {"tab_title": "Shop"}}});
    let out = html(&Page::SignIn(view()), &realm_ctx("Acme", &with)).await;
    assert!(out.contains("<title>Sign in – Shop</title>"));
    let out = html(&Page::SignIn(view()), &realm_ctx("Acme", &json!({}))).await;
    assert!(out.contains("<title>Sign in – Acme</title>"));
    let out = html(
        &Page::Error(StatusCode::NOT_FOUND),
        &PageCtx::builtin(nonce()),
    )
    .await;
    assert!(out.contains("<title>Error</title>"));
}

#[tokio::test]
async fn logo_replaces_display_name() {
    let src = format!("/r/shop/brand/{SHA}");
    let with = json!({"logo": {"sha256": SHA, "alt": "Shop"}});
    let out = html(&Page::SignedOut, &realm_ctx("Acme", &with)).await;
    assert!(out.contains(&format!("<img class=\"logo\" src=\"{src}\" alt=\"Shop\">")));
    assert!(!out.contains("<span class=\"site-name\""));
    let no_alt = json!({"logo": {"sha256": SHA}});
    let out = html(&Page::SignedOut, &realm_ctx("Acme", &no_alt)).await;
    assert!(out.contains(&format!("<img class=\"logo\" src=\"{src}\" alt=\"Acme\">")));
    let out = html(&Page::SignedOut, &realm_ctx("Acme", &json!({}))).await;
    assert!(out.contains("<span class=\"site-name\">Acme</span>"));
    assert!(!out.contains("<img"));
    let out = html(&Page::Maintenance, &PageCtx::builtin(nonce())).await;
    assert!(!out.contains("site-name\"") && !out.contains("<img"));
}

#[tokio::test]
async fn favicon_only_when_set() {
    let with = json!({"favicon": {"sha256": SHA2}, "logo": {"sha256": SHA}});
    let out = html(&Page::SignedOut, &realm_ctx("Acme", &with)).await;
    assert!(out.contains(&format!(
        "<link rel=\"icon\" href=\"/r/shop/brand/{SHA2}\">"
    )));
    for tag in ["<object", "<embed", "<iframe", "<svg"] {
        assert!(!out.contains(tag), "{tag}");
    }
    let out = html(&Page::SignedOut, &realm_ctx("Acme", &json!({}))).await;
    assert!(!out.contains("rel=\"icon\""));
}

fn extra(resp: &Response) -> CspExtra {
    resp.extensions().get::<CspExtra>().cloned().unwrap()
}

#[tokio::test]
async fn gate_look_uses_absolute_auth_host_urls() {
    let brand = json!({"logo": {"sha256": SHA}, "favicon": {"sha256": SHA2}});
    let resp = render(
        &Page::Error(StatusCode::NOT_FOUND),
        &gate_ctx("Acme", &brand),
    )
    .unwrap();
    assert_eq!(
        extra(&resp).img_src,
        Some(Origin::parse("https://auth.example.com").unwrap())
    );
    let out = body(resp).await;
    assert!(out.contains(&format!(
        "src=\"https://auth.example.com/r/shop/brand/{SHA}\""
    )));
    assert!(out.contains(&format!(
        "href=\"https://auth.example.com/r/shop/brand/{SHA2}\""
    )));
    let resp = render(&Page::Maintenance, &gate_ctx("Acme", &json!({}))).unwrap();
    assert_eq!(extra(&resp).img_src, None);
    let resp = render(&Page::SignedOut, &realm_ctx("Acme", &brand)).unwrap();
    assert_eq!(extra(&resp).img_src, None);
    let resp = render(&Page::Maintenance, &PageCtx::builtin(nonce())).unwrap();
    assert_eq!(extra(&resp).img_src, None);
}

#[tokio::test]
async fn form_action_comes_from_ctx() {
    let o = Origin::parse("https://app.example.com").unwrap();
    let ctx = realm_ctx("Acme", &json!({})).with_form_action(o.clone());
    let resp = render(&Page::SignIn(view()), &ctx).unwrap();
    assert_eq!(extra(&resp).form_action, Some(o));
    let resp = render(&Page::SignIn(view()), &realm_ctx("Acme", &json!({}))).unwrap();
    assert_eq!(extra(&resp).form_action, None);
}

#[tokio::test]
async fn every_page_renders_for_every_look() {
    let brand = json!({"logo": {"sha256": SHA}});
    for (page, marker, status, needs_realm) in all_pages() {
        let mut looks = vec![realm_ctx("Acme", &brand), gate_ctx("Acme", &brand)];
        if !needs_realm {
            looks.push(PageCtx::builtin(nonce()));
        }
        for ctx in looks {
            let resp = render(&page, &ctx).unwrap();
            assert_eq!(resp.status().as_u16(), status, "{marker}");
            assert_eq!(
                resp.headers()["content-type"],
                "text/html; charset=utf-8",
                "{marker}"
            );
            let out = body(resp).await;
            assert!(
                out.contains(&format!("<main data-page=\"{marker}\">")),
                "{marker}"
            );
        }
    }
}

#[test]
fn ceremony_and_realm_notice_need_realm_look() {
    let ctx = PageCtx::builtin(nonce());
    for page in [
        Page::SignIn(view()),
        Page::Invite(view()),
        Page::Account(account_view()),
        Page::SignedOut,
        notice(),
    ] {
        assert_eq!(render(&page, &ctx).unwrap_err().code, ErrorCode::Internal);
    }
    let plain = Page::Notice {
        status: StatusCode::FORBIDDEN,
        marker: "refused",
        title: Msg::ErrorRefusedTitle,
        text: Msg::ErrorRefusedText,
    };
    assert!(render(&plain, &ctx).is_ok());
}

#[test]
fn notice_marker_and_placeholders_are_checked() {
    let ctx = realm_ctx("Acme", &json!({}));
    for marker in ["Bad", "a_b", "1a", "", "a b", "a\"b"] {
        let page = Page::Notice {
            status: StatusCode::FORBIDDEN,
            marker,
            title: Msg::ErrorRefusedTitle,
            text: Msg::ErrorRefusedText,
        };
        assert!(render(&page, &ctx).is_err(), "{marker:?}");
    }
    let page = Page::Notice {
        status: StatusCode::FORBIDDEN,
        marker: "ok-marker",
        title: Msg::ErrorRefusedTitle,
        text: Msg::FormatDate,
    };
    assert!(render(&page, &ctx).is_err());
}

#[test]
fn script_with_closing_tag_refused() {
    let ctx = realm_ctx("Acme", &json!({}));
    for code in ["x</SCRIPT>", "a</script", "</", "a<!--b", "<!--"] {
        let mut v = view();
        v.script = Some(code);
        assert_eq!(
            render(&Page::SignIn(v), &ctx).unwrap_err().code,
            ErrorCode::Internal,
            "{code}"
        );
    }
}

#[test]
fn brand_with_two_text_languages_is_refused() {
    // `Brand::from_value` allows one language; a deserialised `Brand` may hold more.
    let mut c = (*cfg("Acme", &json!({}))).clone();
    c.realm.brand = serde_json::from_value(json!({"text": {
        "en": {"sign_in_heading": "Hi"}, "fr": {"sign_in_heading": "Salut"}}}))
    .unwrap();
    let ctx = PageCtx::realm(nonce(), Arc::new(c));
    for page in [Page::SignedOut, Page::SignIn(view()), notice()] {
        let e = render(&page, &ctx).unwrap_err();
        assert_eq!(e.code, ErrorCode::Internal);
        assert!(e.message.contains("2 text languages"), "{}", e.message);
    }
}

#[tokio::test]
async fn one_nonced_script_only_when_given() {
    let ctx = realm_ctx("Acme", &json!({}));
    let out = html(&Page::SignIn(view()), &ctx).await;
    assert!(!out.contains("<script"));
    let mut v = view();
    v.script = Some("var a=1;");
    let out = html(&Page::Invite(v), &ctx).await;
    assert_eq!(out.matches("<script").count(), 1);
    assert!(out.contains("<script nonce=\"test-nonce\">var a=1;</script>"));
}

#[tokio::test]
async fn ceremony_shells() {
    let ctx = realm_ctx("Acme", &json!({}));
    let mut v = view();
    v.script_msgs = &[Msg::SignInFailed, Msg::SignInButton];
    let out = html(&Page::SignIn(v), &ctx).await;
    assert!(out.contains("<form data-mode=\"sign-in\" data-msgs=\""));
    assert!(out.contains(
        "data-start-url=\"/r/shop/sign-in/start\" data-finish-url=\"/r/shop/sign-in/finish\" \
         data-start-token=\"tok123\" data-finish-token=\"tok456\" data-txn=\"\">"
    ));
    let msgs = msgs_of(&out);
    assert_eq!(msgs.len(), 2);
    assert_eq!(
        msgs["sign_in.failed"],
        "That passkey didn't work for Acme. If you've lost access, ask an administrator of Acme to send you a new invitation."
    );
    assert_eq!(msgs["sign_in.button"], "Sign in with a passkey");
    assert!(out.contains("<button type=\"button\">Sign in with a passkey</button>"));
    assert!(out.contains("autocomplete=\"username webauthn\""));
    assert!(!out.contains("name=\"display_name\""));
    let out = html(&Page::Invite(view()), &ctx).await;
    assert!(out.contains("<form data-mode=\"invite\""));
    assert!(out.contains("data-start-url=\"/r/shop/invite/start\""));
    assert!(out.contains("name=\"display_name\""));
    assert!(out.contains("<label for=\"display_name\">Your name</label>"));
    assert!(out.contains("<button type=\"button\">Create a passkey</button>"));
    assert!(out.contains("<h1 lang=\"en\">Welcome to Acme</h1>"));
}

#[tokio::test]
async fn throttled_sets_retry_after() {
    let resp = render(
        &Page::Throttled { retry_after: 17 },
        &PageCtx::builtin(nonce()),
    )
    .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(resp.headers()["retry-after"], "17");
    let resp = render(&Page::Maintenance, &PageCtx::builtin(nonce())).unwrap();
    assert!(resp.headers().get("retry-after").is_none());
}

#[tokio::test]
async fn error_pages_pick_catalogue_copy() {
    let ctx = PageCtx::builtin(nonce());
    for (status, title) in [
        (StatusCode::NOT_FOUND, "Not found"),
        (StatusCode::SERVICE_UNAVAILABLE, "Temporarily unavailable"),
        (StatusCode::FORBIDDEN, "Request refused"),
        (StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong"),
    ] {
        let out = html(&Page::Error(status), &ctx).await;
        assert!(out.contains(&format!("<h1>{title}</h1>")), "{status}");
    }
}

#[tokio::test]
async fn respond_logs_and_serves_static_500_on_error() {
    let (log, cap) = Logger::capture();
    let ctx = realm_ctx("Acme", &json!({}));
    let bad = Page::Notice {
        status: StatusCode::FORBIDDEN,
        marker: "Bad",
        title: Msg::ErrorRefusedTitle,
        text: Msg::ErrorRefusedText,
    };
    let resp = respond(&bad, &ctx, &log);
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let out = body(resp).await;
    assert!(out.contains("data-page=\"error\""));
    assert!(out.contains("nonce=\"test-nonce\""));
    let lines = cap.lines();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["event"], "page_render_failed");
    let ok = respond(&Page::SignedOut, &ctx, &log);
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(cap.lines().len(), 1);
}

fn msgs_of(out: &str) -> serde_json::Map<String, Value> {
    let raw = out
        .split_once("data-msgs=\"")
        .and_then(|(_, t)| t.split_once('"'))
        .map(|(v, _)| v)
        .unwrap();
    let json = raw
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&");
    serde_json::from_str(&json).unwrap()
}

#[tokio::test]
async fn msgs_round_trip_hostile_realm_name() {
    let name = "<b>&\"x'";
    let mut v = view();
    v.script_msgs = &[Msg::SignInFailed];
    let out = html(&Page::SignIn(v), &realm_ctx(name, &json!({}))).await;
    assert!(!out.contains("<b>"));
    let msgs = msgs_of(&out);
    assert_eq!(
        msgs["sign_in.failed"],
        format!("That passkey didn't work for {name}. If you've lost access, ask an administrator of {name} to send you a new invitation.")
    );
}

#[test]
fn error_page_below_400_refused() {
    let ctx = PageCtx::builtin(nonce());
    for s in [StatusCode::OK, StatusCode::FOUND] {
        assert_eq!(
            render(&Page::Error(s), &ctx).unwrap_err().code,
            ErrorCode::Internal
        );
    }
}

#[tokio::test]
async fn sign_in_carries_its_pending_authorization_or_an_empty_one() {
    let ctx = realm_ctx("Acme", &json!({}));
    let mut v = view();
    v.txn = Some("tx\"1".into());
    let out = html(&Page::SignIn(v), &ctx).await;
    assert!(out.contains(" data-txn=\"tx&quot;1\">"), "{out}");
    assert!(html(&Page::SignIn(view()), &ctx)
        .await
        .contains(" data-txn=\"\">"));
}
