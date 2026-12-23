//! The admin page and the member page: what they show, whom they refuse and what they leave
//! unwritten.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use super::members_tests::{act, seed, user, written};
use super::page::ADMIN_MSGS;
use crate::ceremony::harness::{signed_in_as, Front};
use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_testkit::snapshot::StoreSnapshot;
use serde_json::{json, Value};
use std::collections::BTreeSet;

const ADMIN: &str = "/r/shop/admin";
const ESC: &str = "&lt;b&gt;&amp;&quot;x&#39;";
const EVIL: &str = "<b>&\"x'";

fn attr(html: &str, name: &str) -> String {
    html.split(&format!("{name}=\""))
        .nth(1)
        .unwrap_or_else(|| panic!("no {name}"))
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}

fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn audit_row(front: &Front, n: i64, event: &str) {
    front.sql(&format!(
        "INSERT INTO audit (at, actor_kind, actor_id, event, target, details, prev_hash, hash) \
         VALUES ({}, 'system', NULL, '{}', NULL, '{{}}', zeroblob(32), zeroblob(32))",
        1_800_000_000 + n,
        event.replace('\'', "''")
    ));
}

#[tokio::test]
async fn admin_page_shows_counts_not_device_names() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let cy = user(2);
    seed(&front, &cy, "Cy", false, 2);
    front.sql(&format!(
        "UPDATE credentials SET name = 'Ann''s phone', flagged_counter_regression = 1 \
         WHERE rowid = (SELECT min(rowid) FROM credentials WHERE user_id = '{cy}'); \
         UPDATE credentials SET name = 'YubiKey 5C' \
         WHERE rowid = (SELECT max(rowid) FROM credentials WHERE user_id = '{cy}')"
    ));
    let ids: Vec<String> = front
        .sql_blobs("SELECT credential_id FROM credentials")
        .iter()
        .map(|id| URL_SAFE_NO_PAD.encode(id))
        .collect();
    let (status, page, _) = b.get(ADMIN).await;
    assert_eq!(status, StatusCode::OK);
    let (_, member, _) = b.get(&format!("{ADMIN}/members/{cy}")).await;
    for html in [&page, &member] {
        assert!(html.contains("2 passkeys"), "{html}");
        for bad in ["Ann&#39;s phone", "Ann's phone", "YubiKey", "flag"] {
            assert!(!html.contains(bad), "{bad}");
        }
        for id in &ids {
            assert!(!html.contains(id.as_str()));
        }
    }
    assert!(page.contains(&format!("href=\"/r/shop/admin/members/{cy}\"")));
    assert!(page.contains("1 passkey<"));
}

#[tokio::test]
async fn admin_pages_escape_member_text_once() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    front.sql(&format!(
        "UPDATE users SET display_name = '<b>&\"x''' WHERE user_id = '{}'",
        user(1)
    ));
    audit_row(&front, 1, EVIL);
    let (status, v, _) = act(
        &front,
        &mut b,
        "/r/shop/admin/invites",
        json!({"roles": [], "realm_admin": false, "name_hint": EVIL}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (_, page, _) = b.get(ADMIN).await;
    let (_, member, _) = b.get(&format!("{ADMIN}/members/{}", user(1))).await;
    for html in [&page, &member] {
        assert!(html.contains(ESC));
        assert!(!html.contains(EVIL));
        assert!(!html.contains("&amp;lt;") && !html.contains("&amp;amp;"));
        let style = html.split("</style>").next().unwrap();
        assert!(!style.contains("x&#39;") && !style.contains("<b>"));
    }
    // The name hint and the audit event both appear on the page, each escaped.
    assert!(page.matches(ESC).count() >= 3, "{page}");
}

#[tokio::test]
async fn non_admin_gets_forbidden_notice() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), false, 0).await;
    let (status, html, _) = b.get(ADMIN).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("data-page=\"not-admin\""), "{html}");
    assert!(html.contains("Only an administrator of"));
    assert!(!html.contains("data-mode=\"admin\""));
    // The member page is refused the same way, whatever the id.
    for id in [user(1).to_string(), "nonsense".to_owned()] {
        let (status, html, _) = b.get(&format!("{ADMIN}/members/{id}")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{id}");
        assert!(html.contains("data-page=\"not-admin\""));
    }
}

#[tokio::test]
async fn anonymous_admin_get_redirects_and_writes_nothing() {
    let front = Front::new();
    let before = StoreSnapshot::take(&front.store_path());
    let mut b = front.browser();
    for path in [ADMIN.to_owned(), format!("{ADMIN}/members/{}", user(1))] {
        let (status, _, headers) = b.get(&path).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{path}");
        assert_eq!(headers["location"], "/r/shop/sign-in");
    }
    before.assert_unchanged_except(&StoreSnapshot::take(&front.store_path()), &[]);
}

#[tokio::test]
async fn admin_page_carries_reauth_tokens_and_msgs() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 100).await;
    let (status, html, _) = b.get(ADMIN).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("data-page=\"admin\""));
    for name in [
        "data-admin-token",
        "data-reauth-start-token",
        "data-reauth-finish-token",
    ] {
        assert!(!attr(&html, name).is_empty(), "{name}");
    }
    assert_eq!(
        attr(&html, "data-reauth-start-url"),
        "/r/shop/account/reauth/start"
    );
    assert_eq!(
        attr(&html, "data-reauth-finish-url"),
        "/r/shop/account/reauth/finish"
    );
    assert_eq!(
        attr(&html, "data-recent-until"),
        (1_800_000_000 - 100 + 900).to_string()
    );
    assert_eq!(html.matches("data-msgs=").count(), 1);
    let msgs: Value = serde_json::from_str(&unescape(&attr(&html, "data-msgs"))).unwrap();
    let keys: BTreeSet<&str> = msgs
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let want: BTreeSet<&str> = ADMIN_MSGS.iter().map(|m| m.id()).collect();
    assert_eq!(keys, want);
    for id in [
        "admin.confirm.disable",
        "admin.confirm.reinvite",
        "admin.confirm.signout",
        "admin.confirm.cancel",
        "admin.confirm.disable_self",
        "admin.confirm.reinvite_self",
        "admin.confirm.signout_self",
        "admin.link.once",
        "admin.link.copy",
        "admin.link.copied",
    ] {
        assert!(keys.contains(id), "{id}");
    }
    // The invite form and its button carry their endpoint.
    assert!(html.contains("data-action=\"invite\" data-url=\"/r/shop/admin/invites\""));
}

#[tokio::test]
async fn member_page_unknown_or_malformed_id_404() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    for id in [
        "nonsense".to_owned(),
        "../account".to_owned(),
        user(9).to_string(),
        user(1).to_string().to_uppercase(),
    ] {
        let (status, html, _) = b.get(&format!("{ADMIN}/members/{id}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{id}");
        assert!(html.contains("data-page=\"error\""), "{id}");
    }
    let (status, html, _) = b.get(&format!("{ADMIN}/members/{}", user(1))).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("data-page=\"admin-member\""));
    assert!(html.contains("data-self=\"true\""));
    let other = user(2);
    seed(&front, &other, "Cy", false, 0);
    let (_, html, _) = b.get(&format!("{ADMIN}/members/{other}")).await;
    assert!(html.contains("data-self=\"false\""));
    assert!(html.contains("0 passkeys"));
    assert!(html.contains("Never"));
}

#[tokio::test]
async fn activity_newest_100() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    for n in 0..150 {
        audit_row(&front, n, "keys.rotated");
    }
    front.sql("UPDATE audit SET event = 'rate.limited' WHERE seq > 100");
    let (_, html, _) = b.get(ADMIN).await;
    assert_eq!(html.matches("class=\"when\"").count(), 100);
    // Newest first: the first line is the last row, 149 s past 08:00 on the clock's day.
    let first = html.split("class=\"when\">").nth(1).unwrap();
    assert!(first.starts_with("15 January 2027 at 08:02 UTC"), "{first}");
    assert_eq!(html.matches("slowed down").count(), 50);
    assert_eq!(html.matches("replaced the signing keys").count(), 50);
}

#[tokio::test]
async fn admin_get_writes_no_audit_or_journal() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let before = written(&front);
    for path in [ADMIN.to_owned(), format!("{ADMIN}/members/{}", user(1))] {
        let (status, _, _) = b.get(&path).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(written(&front), before);
}

/// Rows of the members table on a page.
fn member_rows(html: &str) -> usize {
    html.matches("href=\"/r/shop/admin/members/").count()
}

/// The `href` of the link labelled `label`, unescaped.
fn link_to(html: &str, label: &str) -> Option<String> {
    let (before, _) = html.split_once(&format!("\">{label}</a>"))?;
    let (_, href) = before.rsplit_once("href=\"")?;
    Some(unescape(href))
}

#[tokio::test]
async fn admin_page_lists_members_and_invites_a_page_at_a_time() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    for n in 2..=70u8 {
        let name = if n % 10 == 0 {
            format!("Zed {n}")
        } else {
            format!("Member {n}")
        };
        seed(&front, &user(n), &name, false, 0);
    }
    for _ in 0..55 {
        make_invite(&front, &mut b).await;
    }
    let (status, first, _) = b.get(ADMIN).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(member_rows(&first), 50);
    assert_eq!(first.matches("data-action=\"revoke\"").count(), 50);
    assert!(!first.contains("Back to the start"));
    let next = link_to(&first, "More members").expect("a next page of members");
    let (_, second, _) = b.get(&next).await;
    assert_eq!(member_rows(&second), 20);
    assert!(link_to(&second, "More members").is_none());
    assert_eq!(
        link_to(&second, "Back to the start").as_deref(),
        Some(ADMIN)
    );
    let more = link_to(&first, "More invitations").expect("a next page of invitations");
    let (_, invites, _) = b.get(&more).await;
    assert_eq!(invites.matches("data-action=\"revoke\"").count(), 5);
    // A search narrows the members, and its next page keeps it.
    let (_, found, _) = b.get(&format!("{ADMIN}?q=zed")).await;
    assert_eq!(member_rows(&found), 7);
    assert!(found.contains("value=\"zed\""));
    let (_, none, _) = b.get(&format!("{ADMIN}?q=nobody")).await;
    assert_eq!(member_rows(&none), 0);
    assert!(
        none.contains("No member&#39;s name matches that search."),
        "{none}"
    );
    // A malformed or repeated window is refused.
    for q in [
        "after=nonsense",
        "q=a&q=b",
        "page=2",
        &format!("q={}", "a".repeat(65)),
    ] {
        let (status, _, _) = b.get(&format!("{ADMIN}?{q}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{q}");
    }
}

async fn make_invite(front: &Front, b: &mut crate::ceremony::harness::Browser) {
    let req = json!({"roles": [], "realm_admin": false, "name_hint": null});
    let (status, v, _) = act(front, b, "/r/shop/admin/invites", req).await;
    assert_eq!(status, StatusCode::OK, "{v}");
}
