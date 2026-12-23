#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! The journal quota and the free-space floor end to end, on the real binary: a realm is
//! driven past its quota (a small quota "MiB" through the test hook), and the box below its
//! free-space floor (an injected measurement). Grants pause with `realm_not_ready`; disable,
//! enable, sign-out and `/revoke` keep working; raising the quota or freeing space resumes
//! grants.
mod support;
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::seed::member_sql;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use support::admin_page::{admin_browser, admin_write};
use support::browser::{invite, Browser};
use support::oidc::{grant, realm, revoke, App};
use support::*;

const SLUG: &str = "shop";
/// One quota "MiB" is 1 KiB here, so the smallest quota (64) is 64 KiB of journal.
const UNIT: &str = "1024";

fn up(admin_env: &[(&str, &str)]) -> Harness {
    let mut h = Harness::start(BIN, &[Role::Signer]);
    h.spawn(Role::Admin, admin_env);
    h.spawn(Role::Front, &[]);
    h
}

/// A box whose admin reads its free space from a file beside its state; returns the file.
fn up_with_free_file() -> (Harness, std::path::PathBuf) {
    let mut h = Harness::start(BIN, &[Role::Signer]);
    let free = h.lib("test-free-bytes");
    std::fs::write(&free, (10u64 << 30).to_string()).unwrap();
    h.spawn(
        Role::Admin,
        &[("NBM_TEST_JOURNAL_FREE_FILE", free.to_str().unwrap())],
    );
    h.spawn(Role::Front, &[]);
    (h, free)
}

fn health(h: &Harness) -> Value {
    h.admin("health", json!({}))
}

fn codes(ws: &Value) -> Vec<String> {
    ws.as_array()
        .unwrap()
        .iter()
        .map(|w| w["code"].as_str().unwrap().to_owned())
        .collect()
}

fn realm_warnings(h: &Harness) -> Vec<String> {
    codes(&health(h)["realms"][0]["warnings"])
}

fn spec_with_quota(mib: Option<u64>) -> Value {
    let mut shop = client("shop", "shop.example.com", &["member"], json!([]));
    shop["post_logout_redirect_uris"] = json!([support::oidc::SIGNED_OUT]);
    let mut s = json!({"auth_host": "auth.example.com", "display_name": SLUG,
                       "roles": ["member"], "clients": [shop]});
    if let Some(m) = mib {
        s["limits"] = json!({"journal_quota_mib": m});
    }
    s
}

fn revision(h: &Harness) -> u64 {
    h.admin("realm.status", json!({"realm": SLUG}))["revision"]
        .as_u64()
        .unwrap()
}

/// A realm with its app, an enrolled member (browser `b`) holding a refresh token, and a
/// realm admin (browser `a`). Returns them with the realm id.
struct Shop<'h> {
    id: String,
    app: App,
    a: Browser<'h>,
    b: Browser<'h>,
    refresh: String,
}

fn shop(h: &Harness) -> Shop<'_> {
    let app = realm(h, SLUG);
    let id = health(h)["realms"][0]["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut auth_a = TestAuthenticator::new();
    let a = admin_browser(h, SLUG, "192.0.2.41", &mut auth_a);
    let mut b = Browser::new(h, "192.0.2.42");
    let mut auth_b = TestAuthenticator::new();
    let (status, v) = b.enrol(&invite(h, SLUG), &mut auth_b, "Bea");
    assert_eq!(status, 200, "{v}");
    let refresh = grant(h, &mut b, &app)["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();
    sql(h, &id, &member_sql(USER, "Una", false, 1, 3));
    Shop {
        id,
        app,
        a,
        b,
        refresh,
    }
}

/// A sign-up through a fresh invite: its status and body.
fn sign_up(h: &Harness, ip: &str) -> (u16, Value) {
    let mut c = Browser::new(h, ip);
    c.enrol(&invite(h, SLUG), &mut TestAuthenticator::new(), "Cy")
}

fn bea(h: &Harness) -> String {
    let m = h.admin("member.list", json!({"realm": SLUG}))["members"].clone();
    let found = m
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["display_name"] == "Bea");
    found.unwrap()["user_id"].as_str().unwrap().to_owned()
}

/// A grant refused for the journal: `503` (the ceremony pages answer `unavailable`, the
/// admin page `realm_not_ready`), and front logged the pause.
fn paused(h: &Harness, r: &(u16, Value), what: &str) {
    assert_eq!(r.0, 503, "{what}: {}", r.1);
    let code = r.1["error"]["code"].as_str().unwrap_or_default();
    assert!(
        matches!(code, "realm_not_ready" | "unavailable"),
        "{what}: {}",
        r.1
    );
    assert!(
        h.log(Role::Front)
            .contains("changes that grant access are paused"),
        "{what}: front logged no pause"
    );
}

fn works(r: &(u16, Value), what: &str) {
    assert_eq!(r.0, 200, "{what}: {}", r.1);
}

/// What still works while grants are paused: `/revoke`, sign-out, and disable and enable over
/// the socket. The revocations are counted while the journal is held (the disable's commit
/// journals the rows staged before it).
fn revocations_still_work(h: &Harness, s: &mut Shop) {
    let who = json!({"realm": SLUG, "user_id": USER});
    assert_eq!(revoke(h, SLUG, &s.app, &s.refresh, None).status, 200);
    works(&s.b.account_action(SLUG, "sign-out", json!({})), "sign-out");
    assert_eq!(h.admin("member.disable", who.clone())["state"], "disabled");
    assert_eq!(h.admin("member.enable", who)["state"], "active");
    let held = support::oidc::journal(h)
        .into_iter()
        .filter(|l| l["event"] == "journal.refused")
        .any(|l| {
            let r = &l["subject"]["reasons"];
            r.get("held_family_revoked").is_some() || r.get("held_session_ended").is_some()
        });
    assert!(
        held,
        "the revocations were counted while the journal was held"
    );
    let fam = "SELECT COUNT(*) FROM families WHERE revoked_at IS NULL";
    let c = rusqlite::Connection::open(h.lib(&format!("data/realms/{}.sqlite", s.id))).unwrap();
    assert_eq!(c.query_row(fam, [], |r| r.get::<_, i64>(0)).unwrap(), 0);
}

fn grants_paused(h: &Harness, s: &mut Shop, ip: &str) {
    paused(h, &sign_up(h, ip), "sign-up");
    let promote = json!({"user_id": bea(h), "realm_admin": true});
    paused(
        h,
        &admin_write(&mut s.a, SLUG, "members/admin", promote),
        "realm admin grant",
    );
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < until, "{what} never happened");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn journal_quota_pauses_grants_keeps_revocations_and_resumes_when_raised() {
    let h = up(&[("NBM_TEST_QUOTA_UNIT_BYTES", UNIT)]);
    let mut s = shop(&h);
    let rev = revision(&h);
    h.admin(
        "realm.apply",
        apply_args(SLUG, rev, spec_with_quota(Some(64)), None),
    );
    let marker = h.lib(&format!("witness/{}.journal-full", s.id));
    // Grow the journal with member ops until health reports it over its quota.
    let who = json!({"realm": SLUG, "user_id": USER});
    let (mut near, mut over) = (false, false);
    for _ in 0..2000 {
        h.admin("member.disable", who.clone());
        h.admin("member.enable", who.clone());
        let w = realm_warnings(&h);
        if w.iter().any(|c| c == "journal_near_quota") {
            near = true;
            assert!(!marker.exists(), "not over yet");
        }
        if w.iter().any(|c| c == "journal_over_quota") {
            over = true;
            break;
        }
    }
    assert!(near && over, "near {near}, over {over}");
    h.admin("journal.export", json!({}));
    assert!(marker.exists(), "the journal-full marker");

    grants_paused(&h, &mut s, "192.0.2.43");
    revocations_still_work(&h, &mut s);

    let rev = revision(&h);
    h.admin(
        "realm.apply",
        apply_args(SLUG, rev, spec_with_quota(Some(4096)), None),
    );
    assert!(!marker.exists(), "raising the quota clears the marker");
    let w = realm_warnings(&h);
    assert!(
        !w.iter().any(|c| c.starts_with("journal_")),
        "health is clean: {w:?}"
    );
    works(&sign_up(&h, "192.0.2.44"), "sign-up after the raise");
}

#[test]
fn journal_space_floor_pauses_grants_keeps_revocations_and_resumes_when_freed() {
    let (h, free) = up_with_free_file();
    let mut s = shop(&h);
    let low = h.lib("witness/journal-space-low");
    let instance = |h: &Harness| codes(&health(h)["warnings"]);
    assert!(!low.exists());

    std::fs::write(&free, (512u64 << 20).to_string()).unwrap();
    wait_for("the space-low marker", || low.exists());
    assert!(instance(&h).iter().any(|c| c == "journal_space_low"));
    grants_paused(&h, &mut s, "192.0.2.45");
    revocations_still_work(&h, &mut s);

    std::fs::write(&free, (10u64 << 30).to_string()).unwrap();
    wait_for("the space-low marker to clear", || !low.exists());
    assert!(!instance(&h).iter().any(|c| c == "journal_space_low"));
    works(&sign_up(&h, "192.0.2.46"), "sign-up once space is freed");
}
