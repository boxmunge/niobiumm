#![allow(
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! The login gate end to end against the real binary (contract §5; R18, R29): sign-in through
//! the check, the authorize redirect and the callback, role checks, sign-out, failing closed,
//! the signer outage, a restart of `front` and a disabled member. The realm `acme`
//! has gate routes `web` (no roles) and `ops` (role `ops`) on `site.example.com`. Every gate
//! cookie, transaction cookie, `state`, `nonce`, code, form token and session cookie is noted,
//! and each test ends with the secret scan.
mod support;
use nbm_testkit::http::Resp;
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::{Harness, Role};
use serde_json::json;
use std::time::{Duration, Instant};
use support::browser::{invite, Browser, AUTH, ORIGIN, SITE};
use support::oidc::{events, journal};

const SLUG: &str = "acme";
const GATE: &str = "__Host-bm-gate";
const TXN: &str = "__Host-bm-gate-txn";
const SITE_ORIGIN: &str = "https://site.example.com";

/// A box with the realm `acme`: client `acme` on `site.example.com`, roles `member` and `ops`.
fn up() -> Harness {
    let h = Harness::start(support::BIN, &[Role::Signer, Role::Admin, Role::Front]);
    let routes = json!([
        {"host": SITE, "route_id": "web", "roles": []},
        {"host": SITE, "route_id": "ops", "roles": ["ops"]},
    ]);
    let spec = json!({
        "auth_host": AUTH, "display_name": SLUG, "roles": ["member", "ops"],
        "clients": [support::client(SLUG, SITE, &["member", "ops"], routes)],
    });
    let r = h.admin(
        "realm.apply",
        support::apply_args(SLUG, 0, spec, Some(SLUG)),
    );
    h.note_secret(r["secret"]["client_secret"].as_str().unwrap());
    h
}

/// A browser holding a new member's realm session (no gate cookie).
fn member<'h>(h: &'h Harness, ip: &str, name: &str) -> Browser<'h> {
    let mut br = Browser::new(h, ip);
    let (status, v) = br.enrol(&invite(h, SLUG), &mut TestAuthenticator::new(), name);
    assert_eq!(status, 200, "{v}");
    br
}

fn assert_clean(h: &Harness, brs: &[&Browser<'_>]) {
    for br in brs {
        br.note_cookies();
    }
    assert!(h.scan_all().is_empty());
}

/// Signs `br` in at the gate with a navigation to `/docs`: the callback's `303` to `/docs`.
fn sign_in(br: &mut Browser<'_>) {
    let r = br.follow_gate("web", "/docs");
    assert_eq!(r.status, 303, "{}", r.text());
    assert_eq!(r.header("location"), Some("/docs"));
    assert!(br.jar.contains_key(GATE) && !br.jar.contains_key(TXN));
}

fn marker(r: &Resp) -> String {
    let t = r.text();
    t.split_once("<main data-page=\"")
        .and_then(|(_, rest)| rest.split('"').next())
        .unwrap_or_else(|| panic!("no page marker in {t}"))
        .to_owned()
}

fn assert_page(r: &Resp, status: u16, want: &str) {
    assert_eq!(r.status, status, "{}", r.text());
    assert_eq!(marker(r), want);
    assert_eq!(r.header("cache-control"), Some("no-store"));
}

fn ok(r: &Resp) {
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(r.body.is_empty() && r.header("content-type").is_none());
}

fn clears_gate_cookie(r: &Resp) -> bool {
    r.all("set-cookie")
        .iter()
        .any(|c| c.starts_with(&format!("{GATE}=;")) && c.contains("Max-Age=0"))
}

/// The form token on the sign-out confirmation page, noted for the scan.
fn form_token(h: &Harness, page: &Resp) -> String {
    let t = page.text();
    let token = t
        .split("name=\"form_token\" value=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or_else(|| panic!("no form token in {t}"))
        .to_owned();
    h.note_secret(&token);
    token
}

#[test]
fn gate_end_to_end() {
    let h = up();
    let mut br = member(&h, "192.0.2.61", "Ann");

    // Anonymous: `401` JSON for a fetch, and for navigation the `302` with the transaction.
    let r = br.gate_check("web", "/docs", false);
    assert_eq!(r.status, 401, "{}", r.text());
    assert!(r.all("set-cookie").is_empty());
    let r = br.gate_check("web", "/docs", true);
    assert_eq!(r.status, 302, "{}", r.text());
    assert!(r
        .header("location")
        .unwrap()
        .starts_with("https://auth.example.com/r/acme/authorize?"));
    assert!(br.jar.contains_key(TXN));

    // Sign in: check, authorize (silent), callback, then the check is `200`.
    sign_in(&mut br);
    ok(&br.gate_check("web", "/docs", true));
    ok(&br.gate_check("web", "/api/x", false));
    // The route `ops` needs a role this member lacks.
    assert_page(&br.gate_check("ops", "/ops/x", true), 403, "gate-forbidden");

    // A cross-site sign-out does nothing: no `Origin`, or another host's.
    let page = br.site_get("/__boxmunge/gate/signout");
    assert_page(&page, 200, "gate-signout-confirm");
    let body = format!("form_token={}", form_token(&h, &page));
    for origin in [None, Some(ORIGIN)] {
        let r = br.site_post("/__boxmunge/gate/signout", &body, origin);
        assert_eq!(r.status, 403, "{origin:?}");
    }
    ok(&br.gate_check("web", "/docs", true));

    // The real sign-out ends the realm session: the old cookie is row 6 and is cleared.
    let old = br.jar[GATE].clone();
    let r = br.site_post("/__boxmunge/gate/signout", &body, Some(SITE_ORIGIN));
    assert_eq!(r.status, 303, "{}", r.text());
    assert_eq!(r.header("location"), Some("/"));
    assert!(clears_gate_cookie(&r) && !br.jar.contains_key(GATE));
    br.jar.insert(GATE.to_owned(), old);
    let r = br.gate_check("web", "/docs", true);
    assert_eq!(r.status, 302, "{}", r.text());
    assert!(clears_gate_cookie(&r));
    assert_eq!(br.gate_check("web", "/docs", true).status, 302);

    let lines = journal(&h);
    assert_eq!(events(&lines, "session.ended").len(), 1);
    assert!(events(&lines, "journal.refused").is_empty());
    support::journal_lines_match_contract_schema(&h);
    assert_clean(&h, &[&br]);
}

#[test]
fn r18_gate_fails_closed_end_to_end() {
    let h = up();
    let mut br = member(&h, "192.0.2.62", "Ann");
    sign_in(&mut br);
    let id = h.admin("realm.status", json!({"realm": SLUG}))["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // An unreadable configuration: never `200`, and it comes back with the file.
    let path = h.lib(&format!("config/{id}.json"));
    let good = std::fs::read(&path).unwrap();
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, b"{").unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    for (route, nav) in [("web", true), ("web", false), ("ops", true)] {
        assert_page(&br.gate_check(route, "/docs", nav), 503, "maintenance");
    }
    std::fs::write(&tmp, &good).unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    ok(&br.gate_check("web", "/docs", true));

    // A tombstoned realm names nothing.
    h.admin("realm.tombstone", json!({"realm": SLUG, "confirm": SLUG}));
    for (route, nav) in [("web", true), ("web", false), ("ops", true)] {
        assert_page(&br.gate_check(route, "/docs", nav), 503, "gate-unset");
    }
    assert_clean(&h, &[&br]);
}

#[test]
fn signer_outage_keeps_gate_sessions_working() {
    let mut h = up();
    let (jar_a, jar_b) = {
        let mut a = member(&h, "192.0.2.63", "Ann");
        sign_in(&mut a);
        (a.jar, member(&h, "192.0.2.64", "Bob").jar)
    };
    h.kill(Role::Signer);

    // Ann stays signed in throughout. Bob, who holds no gate cookie, finds sign-in refused
    // with the clear page within 8 s, though a fetch still gets the `401`.
    let (mut a, mut b) = (
        Browser::with_jar(&h, "192.0.2.63", jar_a),
        Browser::with_jar(&h, "192.0.2.64", jar_b),
    );
    let t0 = Instant::now();
    let mut refused_at = None;
    while t0.elapsed() < Duration::from_secs(15) {
        ok(&a.gate_check("web", "/docs", true));
        if refused_at.is_none() {
            let r = b.gate_check("web", "/docs", true);
            if r.status == 503 {
                assert_page(&r, 503, "gate-signer-down");
                assert_eq!(r.header("retry-after"), Some("5"));
                refused_at = Some(t0.elapsed());
            } else {
                assert_eq!(r.status, 302, "{}", r.text());
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let refused_at = refused_at.expect("sign-in was never refused");
    assert!(refused_at <= Duration::from_secs(8), "{refused_at:?}");
    assert_eq!(b.gate_check("web", "/docs", false).status, 401);
    let (jar_a, jar_b) = (a.jar.clone(), b.jar.clone());
    drop((a, b));

    // With the signer back, Bob signs in within 8 s.
    h.restart(Role::Signer);
    let mut b = Browser::with_jar(&h, "192.0.2.64", jar_b);
    let t1 = Instant::now();
    loop {
        let r = b.follow_gate("web", "/docs");
        if r.status == 303 {
            break;
        }
        assert_page(&r, 503, "gate-signer-down");
        assert!(
            t1.elapsed() < Duration::from_secs(8),
            "sign-in never came back"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    ok(&b.gate_check("web", "/docs", true));
    let mut a = Browser::with_jar(&h, "192.0.2.63", jar_a);
    ok(&a.gate_check("web", "/docs", true));
    assert_clean(&h, &[&a, &b]);
}

#[test]
fn front_restart_drops_txn_keeps_gate_session() {
    let mut h = up();
    let (jar_a, jar_b, back) = {
        let mut a = member(&h, "192.0.2.65", "Ann");
        sign_in(&mut a);
        let mut b = member(&h, "192.0.2.66", "Bob");
        // Bob starts a sign-in and gets as far as the callback's URL.
        let r = b.gate_check("web", "/docs", true);
        assert_eq!(r.status, 302, "{}", r.text());
        let to = r.header("location").unwrap().to_owned();
        for name in ["state", "nonce"] {
            h.note_secret(&support::browser::query_param(&to, name).unwrap());
        }
        let authorized = b.follow(to.strip_prefix(ORIGIN).unwrap());
        assert_eq!(authorized.status, 302, "{}", authorized.text());
        let back = authorized.header("location").unwrap().to_owned();
        (
            a.jar,
            b.jar,
            back.strip_prefix(SITE_ORIGIN).unwrap().to_owned(),
        )
    };
    h.restart(Role::Front);

    // The transaction died with the MAC key: the callback gives "Try again" and sets nothing.
    let mut b = Browser::with_jar(&h, "192.0.2.66", jar_b);
    assert_page(&b.site_get(&back), 400, "gate-failed");
    assert!(!b.jar.contains_key(GATE));
    assert_eq!(b.gate_check("web", "/docs", true).status, 302);
    // Ann's gate session is in the store, so it survived.
    let mut a = Browser::with_jar(&h, "192.0.2.65", jar_a);
    ok(&a.gate_check("web", "/docs", true));
    assert_clean(&h, &[&a, &b]);
}

#[test]
fn disable_ends_gate_access() {
    let h = up();
    let mut br = member(&h, "192.0.2.67", "Ann");
    sign_in(&mut br);
    ok(&br.gate_check("web", "/docs", true));
    let members = h.admin("member.list", json!({"realm": SLUG}));
    let uid = members["members"][0]["user_id"].as_str().unwrap();
    h.admin("member.disable", json!({"realm": SLUG, "user_id": uid}));
    let r = br.gate_check("web", "/docs", true);
    assert_eq!(r.status, 302, "{}", r.text());
    assert!(clears_gate_cookie(&r));
    assert_eq!(br.gate_check("web", "/api/x", false).status, 401);
    assert_clean(&h, &[&br]);
}
