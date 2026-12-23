#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! The admin pages end to end against the real binary: an admin signs in with a software
//! authenticator and runs every member action through the page's own endpoints; the journal
//! then holds what the admin socket would have journalled, claimed by that admin. R27 holds
//! on the page and the socket alike, and a realm of 1,000 members has its page and list timings reported.
mod support;
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::seed::member_sql;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use std::time::Duration;
use support::admin_page::{admin_browser, admin_write};
use support::browser::{up, Browser, SLUG};

fn ok(r: (u16, Value), what: &str) -> Value {
    assert_eq!(r.0, 200, "{what}: {}", r.1);
    r.1
}

fn members(h: &Harness) -> Vec<Value> {
    h.admin("member.list", json!({"realm": SLUG}))["members"]
        .as_array()
        .unwrap()
        .clone()
}

fn member(h: &Harness, name: &str) -> Value {
    let all = members(h);
    let found: Vec<&Value> = all.iter().filter(|m| m["display_name"] == name).collect();
    assert_eq!(found.len(), 1, "one member named {name}: {all:?}");
    found[0].clone()
}

fn user_id(h: &Harness, name: &str) -> String {
    member(h, name)["user_id"].as_str().unwrap().to_owned()
}

/// A invites someone on the page; browser B enrols with that link as `name`.
fn page_invited<'h>(
    h: &'h Harness,
    a: &mut Browser,
    auth: &mut TestAuthenticator,
    name: &str,
) -> Browser<'h> {
    let args = json!({"roles": ["member"], "realm_admin": false, "name_hint": name});
    let v = ok(admin_write(a, SLUG, "invites", args), "page invite");
    let url = v["url"].as_str().expect("the invite link").to_owned();
    h.note_secret(&url);
    let mut b = Browser::new(h, "192.0.2.32");
    ok(b.enrol(&url, auth, name), "B enrols");
    b
}

/// The admin page's "More members" link, if it has one.
fn next_members(page: &str) -> Option<String> {
    let (_, rest) = page.split_once(&format!("href=\"/r/{SLUG}/admin?after="))?;
    let id = rest.split('"').next()?;
    Some(format!("/r/{SLUG}/admin?after={id}"))
}

/// One members-table row of the admin page: (user id, name, roles text, passkey count).
fn rows(page: &str) -> Vec<(String, String, String, u64)> {
    let body = page.split("<tbody>").nth(1).expect("members table");
    let body = body.split("</tbody>").next().unwrap();
    body.split("<tr>")
        .skip(1)
        .map(|tr| {
            let cells: Vec<&str> = tr
                .split("<td>")
                .skip(1)
                .map(|c| c.split("</td>").next().unwrap())
                .collect();
            let href = tr.split("/admin/members/").nth(1).expect("member link");
            let passkeys = cells[4].split_whitespace().next().unwrap().parse().unwrap();
            (
                href.split('"').next().unwrap().to_owned(),
                cells[0].to_owned(),
                cells[2].to_owned(),
                passkeys,
            )
        })
        .collect()
}

/// The realm journal's `front`-origin lines.
fn front_lines(h: &Harness, realm_id: &str) -> Vec<Value> {
    let path = h.lib(&format!("journal/{realm_id}.jsonl"));
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("a journal line"))
        .filter(|l| l["origin"] == "front")
        .collect()
}

#[test]
fn admin_page_end_to_end() {
    let (h, realm_id) = up();
    let (mut auth_a, mut auth_b) = (TestAuthenticator::new(), TestAuthenticator::new());
    let mut a = admin_browser(&h, SLUG, "192.0.2.31", &mut auth_a);
    let mut b = page_invited(&h, &mut a, &mut auth_b, "Bea");
    let (ua, ub) = (user_id(&h, "Ada"), user_id(&h, "Bea"));
    let who = json!({"user_id": ub});

    let roles = json!({"user_id": ub, "roles": ["admin", "member"]});
    ok(admin_write(&mut a, SLUG, "members/roles", roles), "roles");
    assert_eq!(member(&h, "Bea")["roles"], json!(["admin", "member"]));
    let grant = json!({"user_id": ub, "realm_admin": true});
    ok(admin_write(&mut a, SLUG, "members/admin", grant), "grant");
    assert_eq!(member(&h, "Bea")["realm_admin"], true);
    let revoke = json!({"user_id": ub, "realm_admin": false});
    ok(admin_write(&mut a, SLUG, "members/admin", revoke), "revoke");
    assert_eq!(member(&h, "Bea")["realm_admin"], false);

    // A refresh family, as the token endpoint would leave it, so the disable revokes one.
    support::sql(
        &h,
        &realm_id,
        &format!(
            "INSERT INTO families (family_id, public_gid, client_id, user_id, session_hash, offline, scope, created_at, idle_expires_at, absolute_expires_at) \
             VALUES ('fam-b', '01jf6800000000000000000001', 'cl_01jf0000000000000000000099', '{ub}', zeroblob(32), 0, 'openid', 1, 9999999999, 9999999999);"
        ),
    );
    assert_eq!(b.get_resp(&format!("/r/{SLUG}/account")).status, 200);
    let disable = json!({"user_id": ub, "state": "disabled"});
    ok(
        admin_write(&mut a, SLUG, "members/state", disable),
        "disable",
    );
    assert_eq!(b.get_resp(&format!("/r/{SLUG}/account")).status, 303);
    assert_eq!(member(&h, "Bea")["state"], "disabled");
    let enable = json!({"user_id": ub, "state": "active"});
    ok(admin_write(&mut a, SLUG, "members/state", enable), "enable");
    assert_eq!(member(&h, "Bea")["state"], "active");
    let v = ok(
        admin_write(&mut a, SLUG, "members/reinvite", who),
        "reinvite",
    );
    h.note_secret(v["url"].as_str().expect("the reinvite link"));
    assert_eq!(member(&h, "Bea")["passkeys"], 0);

    support::wait_flushed(&h);
    let lines = front_lines(&h, &realm_id);
    let by_a = json!({"kind": "user", "id": ua});
    let has = |event: &str, subject: &Value| {
        lines.iter().any(|l| {
            l["event"] == event
                && l["details"]["claimed"]["actor"] == by_a
                && subject
                    .as_object()
                    .unwrap()
                    .iter()
                    .all(|(k, x)| &l["subject"][k] == x)
        })
    };
    for (event, subject) in [
        ("role.assigned", json!({"user_id": ub, "role": "admin"})),
        ("realm_admin.granted", json!({"user_id": ub})),
        ("realm_admin.revoked", json!({"user_id": ub})),
        ("user.disabled", json!({"user_id": ub})),
        ("session.ended", json!({"user_id": ub})),
        (
            "family.revoked",
            json!({"gid": "01jf6800000000000000000001", "reason": "user_disabled"}),
        ),
        ("user.enabled", json!({"user_id": ub})),
        ("user.reinvited", json!({"user_id": ub})),
    ] {
        assert!(
            has(event, &subject),
            "no front {event} {subject} claimed by A in {lines:#?}"
        );
    }

    let page = a.get(&format!("/r/{SLUG}/admin")).0;
    let mut shown = rows(&page);
    shown.sort();
    let mut listed: Vec<(String, String, String, u64)> = members(&h)
        .iter()
        .map(|m| {
            let roles: Vec<&str> = m["roles"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap())
                .collect();
            (
                m["user_id"].as_str().unwrap().to_owned(),
                m["display_name"].as_str().unwrap().to_owned(),
                roles.join(", "),
                m["passkeys"].as_u64().unwrap(),
            )
        })
        .collect();
    listed.sort();
    assert_eq!(shown, listed);
    assert!(h.scan_all().is_empty());
}

#[test]
fn r27_page_and_socket_agree() {
    let (h, _) = up();
    let (mut auth_a, mut auth_b) = (TestAuthenticator::new(), TestAuthenticator::new());
    let mut a = admin_browser(&h, SLUG, "192.0.2.31", &mut auth_a);
    let ua = user_id(&h, "Ada");
    let disable_a = json!({"user_id": ua, "state": "disabled"});
    let demote_a = json!({"user_id": ua, "realm_admin": false});
    let socket_a = json!({"realm": SLUG, "user_id": ua});

    // The sole admin: refused on the page and over the socket (the socket has no demote op).
    for (action, args) in [("members/state", &disable_a), ("members/admin", &demote_a)] {
        let (status, v) = admin_write(&mut a, SLUG, action, args.clone());
        assert_eq!(
            (status, &v["error"]["code"]),
            (409, &json!("last_admin")),
            "{v}"
        );
    }
    let e = h.admin_refused("member.disable", socket_a.clone());
    assert_eq!(e["code"], "conflict", "{e}");
    assert_eq!(member(&h, "Ada")["state"], "active");

    // With Bea a realm admin too, both paths allow it.
    let _b = page_invited(&h, &mut a, &mut auth_b, "Bea");
    let grant = json!({"user_id": user_id(&h, "Bea"), "realm_admin": true});
    ok(admin_write(&mut a, SLUG, "members/admin", grant), "grant B");
    h.admin("member.disable", socket_a.clone());
    assert_eq!(member(&h, "Ada")["state"], "disabled");
    h.admin("member.enable", socket_a.clone());
    ok(a.sign_in(SLUG, &mut auth_a), "A signs in again");
    // The activity list names the member of a socket change, not "Someone".
    let page = a.get(&format!("/r/{SLUG}/admin")).0;
    assert!(page.contains("The control plane disabled Ada"), "{page}");
    assert!(
        !page.contains("The control plane disabled Someone"),
        "{page}"
    );
    let v = ok(
        admin_write(&mut a, SLUG, "members/state", disable_a),
        "self-disable",
    );
    assert_eq!(v["next"], format!("/r/{SLUG}/sign-in"));
    assert_eq!(a.get_resp(&format!("/r/{SLUG}/account")).status, 303);
    h.admin("member.enable", socket_a);
    ok(a.sign_in(SLUG, &mut auth_a), "A signs in again");
    let v = ok(
        admin_write(&mut a, SLUG, "members/admin", demote_a),
        "self-demote",
    );
    assert_eq!(v["next"], format!("/r/{SLUG}/account"));
    assert_eq!(member(&h, "Ada")["realm_admin"], false);
    assert!(h.scan_all().is_empty());
}

/// The median of three timings.
fn median(mut t: [Duration; 3]) -> Duration {
    t.sort();
    t[1]
}

#[test]
fn members_1000_admin_page_timed() {
    const SEEDED: u32 = 999;
    // The store is seeded before `front` opens it (the test-only path, spec §15).
    let mut h = Harness::start(support::BIN, &[Role::Signer, Role::Admin]);
    let r = h.admin(
        "realm.apply",
        support::apply_args(SLUG, 0, support::spec(SLUG, "app.example.com"), Some(SLUG)),
    );
    h.note_secret(r["secret"]["client_secret"].as_str().unwrap());
    let realm_id = r["realm_id"].as_str().unwrap().to_owned();
    let mut seed = String::from("BEGIN;\n");
    for i in 0..SEEDED {
        let uid = format!("01jf2{i:021}");
        let at = 1_700_000_000 + i64::from(i);
        seed.push_str(&member_sql(&uid, &format!("Member {i:04}"), false, 2, at));
        let role = if i % 3 == 0 { "admin" } else { "member" };
        seed.push_str(&format!(
            "INSERT INTO user_roles VALUES ('{uid}', '{role}');\n"
        ));
    }
    seed.push_str("UPDATE credentials SET last_used_at = created_at + 3600;\nCOMMIT;\n");
    support::sql(&h, &realm_id, &seed);
    h.spawn(Role::Front, &[]);

    // The admin who reads the page is the thousandth member.
    let mut auth = TestAuthenticator::new();
    let mut a = admin_browser(&h, SLUG, "192.0.2.31", &mut auth);
    let path = format!("/r/{SLUG}/admin");
    // The page shows the first 50 members and a "More members" link; following the links
    // reaches all 1,000.
    let mut page_times = [Duration::ZERO; 3];
    for t in &mut page_times {
        let (page, took) = a.get_timed(&path);
        assert_eq!(rows(&page.0).len(), 50);
        assert!(page.0.contains("More members"));
        *t = took;
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut next = Some(path.clone());
    let walk = std::time::Instant::now();
    while let Some(at) = next {
        let (page, _) = a.get_timed(&at);
        for (href, ..) in rows(&page.0) {
            assert!(seen.insert(href), "a member listed twice");
        }
        next = next_members(&page.0);
    }
    let walk = walk.elapsed();
    assert_eq!(seen.len(), 1000);
    let mut list_times = [Duration::ZERO; 3];
    for t in &mut list_times {
        let start = std::time::Instant::now();
        let reply = h
            .admin_raw("member.list", json!({"realm": SLUG}))
            .expect("member.list");
        *t = start.elapsed();
        assert_eq!(reply["result"]["members"].as_array().unwrap().len(), 1000);
    }
    let (page, list) = (median(page_times), median(list_times));
    println!(
        "admin page median {page:?} {page_times:?}; all 20 pages {walk:?}; member.list median {list:?} {list_times:?}"
    );
    assert!(h.scan_all().is_empty());
}
