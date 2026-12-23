#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::arithmetic_side_effects
)]
use super::{AdminMemberView, AdminPaging, AdminTokens, AdminView};
use crate::cache::fixtures::{sample_config, REALM_A};
use crate::mw::headers::CspNonce;
use crate::pages::activity::ActivityLine;
use crate::pages::css::BUILTIN_LIGHT;
use crate::pages::msg::Msg;
use crate::pages::{render, Page, PageCtx};
use nbm_store::member_pages::InviteView;
use nbm_store::members::{MemberRow, UserState};
use nbm_types::{Brand, InviteId, RoleName, Ulid};
use serde_json::{json, Value};
use std::sync::Arc;

const EVIL: &str = "<b>&\"x'";
const ESC: &str = "&lt;b&gt;&amp;&quot;x&#39;";

fn ctx(brand: &Value) -> PageCtx {
    let mut c = sample_config(REALM_A, "shop", "auth.example.com", &[]);
    c.realm.brand = Brand::from_value(brand, "/b").unwrap();
    PageCtx::realm(CspNonce("n".into()), Arc::new(c))
}

fn tokens() -> AdminTokens {
    AdminTokens {
        admin: "t-admin".into(),
        reauth_start: "t-rs".into(),
        reauth_finish: "t-rf".into(),
    }
}

fn member(n: u8, name: &str) -> MemberRow {
    MemberRow {
        user_id: Ulid::from_bytes([n; 16]),
        display_name: name.into(),
        state: UserState::Active,
        roles: vec![RoleName::parse("staff").unwrap()],
        realm_admin: false,
        passkeys: 2,
        last_sign_in_at: None,
        created_at: 1_800_000_000,
    }
}

fn invite(hint: Option<&str>, for_user: Option<Ulid>) -> InviteView {
    InviteView {
        invite_id: InviteId::parse("inv_01jf0000000000000000000001").unwrap(),
        roles: vec![],
        realm_admin: true,
        name_hint: hint.map(str::to_owned),
        for_user_id: for_user,
        expires_at: 1_800_086_400,
    }
}

fn admin_view() -> AdminView {
    AdminView {
        tokens: tokens(),
        members: vec![member(1, EVIL)],
        invites: vec![invite(Some(EVIL), None)],
        names: std::collections::BTreeMap::new(),
        paging: AdminPaging::default(),
        activity: vec![ActivityLine {
            at: 1_800_000_000,
            text: EVIL.into(),
        }],
        active_roles: vec![RoleName::parse("staff").unwrap()],
        hint_max: 64,
        recent_until: 1_800_000_900,
        script: "",
        script_msgs: &[Msg::MsgNetwork, Msg::AdminConfirmCancel],
    }
}

async fn html(page: &Page, ctx: &PageCtx) -> String {
    let resp = render(page, ctx).unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn light() -> Value {
    json!({"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#f7f5f0",
           "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"})
}

fn dark() -> Value {
    json!({"accent": "#4fc39a", "accent_text": "#0b1f17", "background": "#121412",
           "surface": "#1c1f1c", "text": "#ecebe6", "muted_text": "#a7a69f"})
}

#[tokio::test]
async fn hostile_text_is_escaped_once() {
    let out = html(&Page::Admin(admin_view()), &ctx(&json!({}))).await;
    assert!(out.contains(ESC), "{out}");
    assert!(!out.contains(EVIL));
    assert!(!out.contains("&amp;lt;"), "double escaped");
    let body = out.split("</style>").nth(1).unwrap();
    // The name appears in the row, the invite and the activity line; nowhere raw.
    assert_eq!(body.matches(ESC).count(), 3);
    let style = out.split("</style>").next().unwrap();
    assert!(!style.contains("x&#39;") && !style.contains("<b>"));
}

#[tokio::test]
async fn member_page_escapes_name_and_explains_reinvite() {
    let view = AdminMemberView {
        tokens: tokens(),
        member: member(1, EVIL),
        active_roles: vec![RoleName::parse("staff").unwrap()],
        pending_reinvite: Some(invite(None, Some(Ulid::from_bytes([1; 16])))),
        is_self: true,
        recent_until: 1_800_000_900,
        script: "",
        script_msgs: &[],
    };
    let out = html(&Page::AdminMember(view), &ctx(&json!({}))).await;
    assert!(!out.contains(EVIL));
    assert!(out.contains(&format!("<h1>{ESC}</h1>")), "{out}");
    assert!(out.contains(&format!("{ESC} will lose every passkey")));
    assert!(out.contains("data-self=\"true\""));
    assert!(out.contains("A new invitation is waiting. It expires 16 January 2027."));
    assert!(out.contains("2 passkeys"));
    for action in ["roles", "admin", "state", "signout", "reinvite"] {
        let tag = out
            .split(&format!("data-action=\"{action}\""))
            .nth(1)
            .unwrap_or_else(|| panic!("no {action} control"));
        let tag = tag.split('>').next().unwrap();
        assert!(tag.contains("data-user=\"") && tag.contains("data-url=\"/r/shop/admin/members/"));
    }
}

#[tokio::test]
async fn retired_roles_are_shown_and_never_checkboxes() {
    let mut m = member(1, "Ann");
    m.roles = vec![
        RoleName::parse("old").unwrap(),
        RoleName::parse("staff").unwrap(),
    ];
    let view = AdminMemberView {
        tokens: tokens(),
        member: m,
        active_roles: vec![RoleName::parse("staff").unwrap()],
        pending_reinvite: None,
        is_self: false,
        recent_until: 0,
        script: "",
        script_msgs: &[],
    };
    let out = html(&Page::AdminMember(view), &ctx(&json!({}))).await;
    assert!(out.contains("Roles no longer in use, kept as they are: old"));
    assert!(out.contains("value=\"staff\" checked"));
    assert!(!out.contains("value=\"old\""));
    assert!(out.contains("data-self=\"false\""));
}

#[tokio::test]
async fn palette_preview_shows_brand_tokens() {
    let page = Page::Admin(admin_view());
    let out = html(&page, &ctx(&json!({"colors": light()}))).await;
    let swatch = out.split("data-palette").nth(1).unwrap();
    let hexes: Vec<&str> = [
        "#0b6e4f", "#ffffff", "#f7f5f0", "#ffffff", "#1d1d1b", "#5c5c57",
    ]
    .into();
    let mut at = 0;
    for h in &hexes {
        at += swatch[at..].find(&format!("<code>{h}</code>")).unwrap();
    }
    for class in [
        "swatch-accent\"",
        "swatch-accent-text",
        "swatch-bg",
        "swatch-surface",
        "swatch-text",
        "swatch-muted",
    ] {
        assert!(swatch.contains(class), "{class}");
    }
    assert!(!out.contains(Msg::AdminPaletteBuiltin.text().unwrap()));
    assert!(!out.contains(">Dark<"));

    let out = html(
        &page,
        &ctx(&json!({"colors": light(), "colors_dark": dark()})),
    )
    .await;
    assert!(out.contains(
        "<span>Dark</span> <code>#4fc39a #0b1f17 #121412 #1c1f1c #ecebe6 #a7a69f</code>"
    ));

    let out = html(&page, &ctx(&json!({}))).await;
    assert!(out.contains(Msg::AdminPaletteBuiltin.text().unwrap()));
    for h in BUILTIN_LIGHT {
        assert!(out.contains(&format!("<code>{h}</code>")), "{h}");
    }
}

#[tokio::test]
async fn empty_lists_say_so() {
    let mut v = admin_view();
    v.invites.clear();
    v.activity.clear();
    let out = html(&Page::Admin(v), &ctx(&json!({}))).await;
    assert!(out.contains("No invitations are waiting."));
    assert!(out.contains("Nothing has happened here yet."));
}

/// A thousand members stay a page a browser renders at once: each member row costs at most
/// 300 bytes on the wire.
#[tokio::test]
async fn member_rows_stay_small() {
    let mut v = admin_view();
    v.invites.clear();
    v.activity.clear();
    v.members.clear();
    let ctx = ctx(&json!({}));
    let base = html(&Page::Admin(v.clone()), &ctx).await.len();
    v.members = (0..1000u16)
        .map(|n| {
            let mut m = member(1, "Ann Example");
            let [hi, lo] = n.to_be_bytes();
            let mut id = [7u8; 16];
            id[14] = hi;
            id[15] = lo;
            m.user_id = Ulid::from_bytes(id);
            m.last_sign_in_at = Some(1_800_000_000);
            m
        })
        .collect();
    let full = html(&Page::Admin(v), &ctx).await;
    let per_row = (full.len() - base) / 1000;
    assert!(per_row <= 300, "{per_row} bytes per member row");
    assert!(!full.contains("data-member"));
}

/// A new invitation for a member the realm no longer has is named as the activity list names
/// an unknown actor, never with an empty name.
#[tokio::test]
async fn invite_for_an_unlisted_member_names_someone() {
    let mut v = admin_view();
    let listed = v.members[0].user_id;
    v.names.insert(listed, v.members[0].display_name.clone());
    v.invites = vec![
        invite(None, Some(listed)),
        invite(None, Some(Ulid::from_bytes([9; 16]))),
    ];
    let out = html(&Page::Admin(v), &ctx(&json!({}))).await;
    assert!(out.contains(&format!("New invitation for {ESC}")), "{out}");
    let someone = Msg::ActivitySomeone.text().unwrap();
    assert!(
        out.contains(&format!("New invitation for {someone}")),
        "{out}"
    );
    assert!(!out.contains("New invitation for <"));
}

/// The swatches show the light colours whatever the viewer's scheme, labelled as such; the
/// dark colours the pages use are listed as text, the built-in ones included.
#[tokio::test]
async fn palette_swatches_match_their_labels_in_either_scheme() {
    use crate::pages::css::{BUILTIN_DARK, PAGE_CSS};
    for kind in ["accent", "accent-text", "bg", "surface", "text", "muted"] {
        assert!(
            PAGE_CSS.contains(&format!(
                ".swatch-{kind}{{background:var(--nbm-light-{kind})}}"
            )),
            "{kind}"
        );
    }
    let page = Page::Admin(admin_view());
    let out = html(&page, &ctx(&json!({}))).await;
    let label = Msg::AdminPaletteLight.text().unwrap();
    assert!(
        out.contains(&format!("<p>{label}</p><ul class=\"swatches\">")),
        "{out}"
    );
    assert!(out.contains(&format!("<code>{}</code>", BUILTIN_DARK.join(" "))));
    let out = html(&page, &ctx(&json!({"colors": light()}))).await;
    assert!(!out.contains(">Dark<"));
}

/// The fullest admin page (every row of both lists at its longest, every member holding every
/// role, the full activity list) fits in the largest answer front sends.
#[tokio::test]
async fn the_fullest_admin_page_fits_the_largest_answer() {
    use crate::admin::PAGE_ROWS;
    use crate::http::serve::MAX_RESPONSE;
    let rows = usize::try_from(PAGE_ROWS).unwrap();
    let roles: Vec<RoleName> = (0..64)
        .map(|i| RoleName::parse(&format!("r{i:0>31}")).unwrap())
        .collect();
    let long = "\"".repeat(64);
    let mut v = admin_view();
    v.script = crate::ceremony::ADMIN_JS;
    v.active_roles = roles.clone();
    v.members = (0..rows)
        .map(|n| {
            let mut m = member(1, &long);
            m.user_id = Ulid::from_bytes([u8::try_from(n).unwrap(); 16]);
            m.roles = roles.clone();
            m.realm_admin = true;
            m.last_sign_in_at = Some(1_800_000_000);
            m
        })
        .collect();
    v.invites = (0..rows)
        .map(|_| {
            let mut i = invite(Some(&long), None);
            i.roles = roles.clone();
            i.realm_admin = true;
            i
        })
        .collect();
    v.activity = (0..100)
        .map(|_| ActivityLine {
            at: 1_800_000_000,
            // Two names at their longest, in the longest sentence the activity list has.
            text: format!("{}{}", "\"".repeat(128), "x".repeat(120)),
        })
        .collect();
    v.paging = AdminPaging {
        search: Some(long.clone()),
        paged: true,
        next_members: Some(Ulid::from_bytes([1; 16])),
        next_invites: Some(InviteId::new(Ulid::from_bytes([2; 16]))),
    };
    let out = html(&Page::Admin(v), &ctx(&json!({}))).await;
    assert!(out.len() <= MAX_RESPONSE, "{} bytes", out.len());
}

#[tokio::test]
async fn paging_links_carry_the_last_row_and_the_search() {
    let mut v = admin_view();
    let last = Ulid::from_bytes([3; 16]);
    let inv = InviteId::new(Ulid::from_bytes([4; 16]));
    v.paging = AdminPaging {
        search: Some("a&b".into()),
        paged: false,
        next_members: Some(last),
        next_invites: Some(inv),
    };
    let out = html(&Page::Admin(v.clone()), &ctx(&json!({}))).await;
    assert!(
        out.contains(&format!("href=\"/r/shop/admin?after={last}&amp;q=a%26b\"")),
        "{out}"
    );
    assert!(out.contains(&format!("href=\"/r/shop/admin?invites_after={inv}\"")));
    assert!(out.contains("href=\"/r/shop/admin\">Back to the start"));
    assert!(out.contains("name=\"q\" value=\"a&amp;b\""));
    v.paging = AdminPaging::default();
    let out = html(&Page::Admin(v), &ctx(&json!({}))).await;
    assert!(!out.contains("More members") && !out.contains("Back to the start"));
    assert!(!out.contains("More invitations"));
}
