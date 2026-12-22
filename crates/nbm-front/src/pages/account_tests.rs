#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use crate::cache::fixtures::{sample_config, REALM_A};
use crate::mw::headers::CspNonce;
use crate::pages::{render, AccountTokens, AccountView, AppLink, Page, PageCtx, PasskeyView};
use axum::response::Response;
use nbm_store::RealmConfig;
use std::sync::Arc;

fn ctx() -> PageCtx {
    let c: RealmConfig = sample_config(REALM_A, "shop", "auth.example.com", &[]);
    PageCtx::realm(CspNonce("n".into()), Arc::new(c))
}

async fn html(resp: Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn view() -> AccountView {
    let token = |s: &str| s.to_owned();
    AccountView {
        tokens: AccountTokens {
            account: token("t-account"),
            add_start: token("t-add-start"),
            add_finish: token("t-add-finish"),
            reauth_start: token("t-reauth-start"),
            reauth_finish: token("t-reauth-finish"),
        },
        app: None,
        name_max: 64,
        realm_admin: false,
        recent_until: 1_800_000_900,
        script: None,
        script_msgs: &[],
        passkeys: vec![
            PasskeyView {
                row: 3,
                name: "<b>\"x\"</b>".into(),
                created_at: 1_800_000_000,
                last_used_at: Some(1_800_086_400),
                flagged: true,
            },
            PasskeyView {
                row: 4,
                name: "Phone".into(),
                created_at: 1_800_000_000,
                last_used_at: None,
                flagged: false,
            },
        ],
    }
}

#[tokio::test]
async fn passkeys_are_escaped_dated_and_flagged() {
    let out = html(render(&Page::Account(view()), &ctx()).unwrap()).await;
    assert!(
        out.contains("value=\"&lt;b&gt;&quot;x&quot;&lt;/b&gt;\""),
        "{out}"
    );
    assert!(!out.contains("<b>"));
    assert!(out.contains("Added 15 January 2027"), "{out}");
    assert!(out.contains("Last used 16 January 2027"), "{out}");
    assert!(out.contains("Never used"));
    assert_eq!(out.matches("<li data-passkey=").count(), 2);
    assert_eq!(
        out.matches("This passkey reported something unusual")
            .count(),
        1
    );
    assert!(out.contains("<title>Your account – shop</title>") || out.contains("Your account – "));
}

#[tokio::test]
async fn the_way_back_is_a_link_or_a_note() {
    let mut v = view();
    v.app = Some(AppLink {
        label: "Web".into(),
        url: "https://app.example.com/".into(),
    });
    let out = html(render(&Page::Account(v), &ctx()).unwrap()).await;
    assert!(
        out.contains("<a href=\"https://app.example.com/\">Go to Web</a>"),
        "{out}"
    );
    let out = html(render(&Page::Account(view()), &ctx()).unwrap()).await;
    assert!(out.contains("You&#39;re set up. Go back to the app you were using."));
    assert!(!out.contains("<a "));
}
