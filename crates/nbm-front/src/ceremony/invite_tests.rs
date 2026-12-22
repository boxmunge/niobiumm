#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::harness::{seed_member, Browser, Front};
use crate::http::test_env::AUTH;
use crate::session::cookie;
use axum::http::{HeaderMap, StatusCode};
use nbm_store::members::{insert_invite, NewInvite};
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_types::{Clock, InviteId, RoleName, Ulid};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://auth.example.com";

pub(crate) fn token(n: char) -> String {
    format!("nbmiv_{}", n.to_string().repeat(43))
}

fn invite_id(n: u8) -> InviteId {
    InviteId::parse(&format!("inv_01jf77000000000000000000{n:02}")).unwrap()
}

pub(crate) fn new_invite(n: u8, tok: &str, now: i64) -> NewInvite {
    NewInvite {
        invite_id: invite_id(n),
        token_hash: Sha256::digest(tok.as_bytes()).into(),
        roles: vec![RoleName::parse("staff").unwrap()],
        realm_admin: false,
        name_hint: Some("Cy".into()),
        for_user_id: None,
        created_by: "admin".into(),
        created_at: now,
        expires_at: now + 3600,
    }
}

pub(crate) async fn seed(front: &Front, i: NewInvite) {
    front
        .realm()
        .await
        .store
        .write(move |tx| insert_invite(tx, &i))
        .await
        .unwrap();
}

fn attr(html: &str, name: &str) -> String {
    html.split(&format!("{name}=\""))
        .nth(1)
        .unwrap_or_else(|| panic!("no {name} in {html}"))
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}

/// What a browser holds after loading the invite page.
pub(crate) struct Page {
    pub start: String,
    pub finish: String,
}

pub(crate) async fn load(b: &mut Browser) -> Page {
    let (status, html, _) = b.get("/r/shop/invite").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    Page {
        start: attr(&html, "data-start-token"),
        finish: attr(&html, "data-finish-token"),
    }
}

pub(crate) async fn start(b: &mut Browser, p: &Page, tok: &str) -> (StatusCode, Value, HeaderMap) {
    b.post_json(
        "/r/shop/invite/start",
        json!({"form_token": p.start, "token": tok}),
    )
    .await
}

async fn finish(
    b: &mut Browser,
    p: &Page,
    ceremony: &Value,
    credential: Value,
    name: &str,
) -> (StatusCode, Value, HeaderMap) {
    b.post_json(
        "/r/shop/invite/finish",
        json!({"form_token": p.finish, "ceremony": ceremony, "credential": credential,
               "display_name": name}),
    )
    .await
}

/// Load, start and finish one redemption with `auth`.
pub(crate) async fn redeem(
    b: &mut Browser,
    auth: &mut TestAuthenticator,
    tok: &str,
    name: &str,
    knobs: &Knobs,
) -> (StatusCode, Value, HeaderMap) {
    let p = load(b).await;
    let (status, v, _) = start(b, &p, tok).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let cred = auth.register(&v["options"], ORIGIN, knobs);
    finish(b, &p, &v["ceremony"], cred, name).await
}

fn events(front: &Front) -> Vec<String> {
    let c = rusqlite::Connection::open(front.store_path()).unwrap();
    let mut s = c
        .prepare("SELECT event_json FROM journal_outbox ORDER BY staging_id")
        .unwrap();
    let rows: Vec<Vec<u8>> = s
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    rows.iter()
        .map(|r| {
            let v: Value = serde_json::from_slice(r).unwrap();
            v["event"].as_str().unwrap().to_owned()
        })
        .collect()
}

pub(crate) fn count(front: &Front, table: &str) -> i64 {
    front.query_i64(&format!("SELECT COUNT(*) FROM {table}"))
}

fn invalid(v: &Value) {
    assert_eq!(v["error"]["code"], "invite_invalid", "{v}");
}

#[tokio::test]
async fn enrol_new_user_one_transaction() {
    let front = Front::new();
    let tok = token('a');
    seed(&front, new_invite(1, &tok, front.clock.now())).await;
    let mut b = front.browser();
    let mut auth = TestAuthenticator::new();
    let knobs = Knobs {
        be: true,
        cred_props_rk: Some(true),
        ..Knobs::default()
    };
    let (status, v, headers) = redeem(&mut b, &mut auth, &tok, "Cy Doe", &knobs).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"next": "/r/shop/account"}));
    assert_eq!(count(&front, "users"), 1);
    assert_eq!(count(&front, "credentials"), 1);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM users WHERE display_name = 'Cy Doe'"),
        1
    );
    assert_eq!(count(&front, "user_roles"), 1);
    assert_eq!(count(&front, "sessions"), 1);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM sessions WHERE amr = '[\"swk\",\"user\"]'"),
        1
    );
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM credentials WHERE name = 'Passkey 1'"),
        1
    );
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM invites WHERE consumed_at IS NOT NULL"),
        1
    );
    assert_eq!(count(&front, "ceremonies"), 0);
    assert_eq!(
        events(&front),
        ["user.created", "credential.added", "role.assigned"]
    );
    let c = rusqlite::Connection::open(front.store_path()).unwrap();
    let mut s = c.prepare("SELECT event FROM audit ORDER BY seq").unwrap();
    let audit: Vec<String> = s
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(audit, ["invite.redeemed", "credential.added"]);
    let set = headers.get("set-cookie").unwrap().to_str().unwrap();
    let value = set
        .strip_prefix("__Host-nbm-s-shop=")
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert!(cookie::well_formed(value), "{set}");
    assert_eq!(
        set,
        format!("__Host-nbm-s-shop={value}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400")
    );
    assert_eq!(headers.get_all("set-cookie").iter().count(), 1);
    assert!(front
        .cap
        .lines()
        .iter()
        .all(|l| l["event"] != "request_rejected"));
}

#[tokio::test]
async fn device_bound_passkey_gets_hwk_amr() {
    // Not backup-eligible: ["hwk","user"].
    let front = Front::new();
    let tok = token('a');
    seed(&front, new_invite(1, &tok, front.clock.now())).await;
    let (mut b, mut auth) = (front.browser(), TestAuthenticator::new());
    let (status, v, _) = redeem(&mut b, &mut auth, &tok, "Cy", &Knobs::default()).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM sessions WHERE amr = '[\"hwk\",\"user\"]'"),
        1
    );
}

#[tokio::test]
async fn r03_reinvite_attaches_to_existing_user_only() {
    let front = Front::new();
    let user = Ulid::from_bytes([5; 16]);
    seed_member(&front, &user);
    let tok = token('b');
    let mut inv = new_invite(2, &tok, front.clock.now());
    inv.for_user_id = Some(user);
    inv.name_hint = None;
    seed(&front, inv).await;
    let handle = front.query_i64("SELECT rowid FROM users");
    assert_eq!(handle, 1);
    let mut b = front.browser();
    let p = load(&mut b).await;
    let (status, v, _) = start(&mut b, &p, &tok).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // The page pre-fills the existing name, and the options carry the existing handle.
    assert_eq!(v["display_name"], "Ann");
    let stored: Vec<u8> = rusqlite::Connection::open(front.store_path())
        .unwrap()
        .query_row("SELECT user_handle FROM users", [], |r| r.get(0))
        .unwrap();
    use base64::Engine as _;
    assert_eq!(
        v["options"]["publicKey"]["user"]["id"],
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(stored)
    );
    let mut auth = TestAuthenticator::new();
    // The page's script asks for the credProps report the finish relies on.
    assert_eq!(v["options"]["publicKey"]["extensions"]["credProps"], true);
    let cred = auth.register(&v["options"], ORIGIN, &Knobs::default());
    let (status, v, _) = finish(&mut b, &p, &v["ceremony"], cred, "Annie").await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(count(&front, "users"), 1);
    assert_eq!(
        front.query_i64(&format!(
            "SELECT COUNT(*) FROM credentials WHERE user_id = '{user}'"
        )),
        2
    );
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM credentials WHERE name = 'Passkey 2'"),
        1
    );
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM users WHERE display_name = 'Annie'"),
        1
    );
    assert_eq!(
        front.query_i64(&format!(
            "SELECT COUNT(*) FROM sessions WHERE user_id = '{user}'"
        )),
        1
    );
    assert!(!events(&front).contains(&"user.created".to_owned()));
    assert_eq!(events(&front)[0], "credential.added");
}

#[tokio::test]
async fn reinvite_only_adds_roles_and_admin() {
    let front = Front::new();
    let user = Ulid::from_bytes([5; 16]);
    seed_member(&front, &user);
    front.sql("UPDATE users SET realm_admin = 1");
    front.sql(&format!(
        "INSERT INTO user_roles (user_id, role) VALUES ('{user}', 'staff')"
    ));
    let tok = token('b');
    let mut inv = new_invite(2, &tok, front.clock.now());
    inv.for_user_id = Some(user);
    inv.roles = vec![];
    inv.realm_admin = false;
    seed(&front, inv).await;
    let (mut b, mut auth) = (front.browser(), TestAuthenticator::new());
    let (status, v, _) = redeem(&mut b, &mut auth, &tok, "Ann", &Knobs::default()).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(front.query_i64("SELECT realm_admin FROM users"), 1);
    assert_eq!(count(&front, "user_roles"), 1);
    assert_eq!(events(&front), ["credential.added"]);
}

// Option reuse on retry is a script concern: the script decodes the server's options into a
// fresh copy on every call, which the shell tests pin by checking the script's source.
#[tokio::test]
async fn r04_failed_finish_cannot_retry() {
    let front = Front::new();
    let tok = token('a');
    seed(&front, new_invite(1, &tok, front.clock.now())).await;
    let (mut b, mut auth) = (front.browser(), TestAuthenticator::new());
    let p = load(&mut b).await;
    let (_, v, _) = start(&mut b, &p, &tok).await;
    let bad = Knobs {
        origin: Some("https://evil.example".into()),
        ..Knobs::default()
    };
    let cred = auth.register(&v["options"], ORIGIN, &bad);
    let (status, body, _) = finish(&mut b, &p, &v["ceremony"], cred, "Cy").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    invalid(&body);
    let good = auth.register(&v["options"], ORIGIN, &Knobs::default());
    let (status, body, _) = finish(&mut b, &p, &v["ceremony"], good, "Cy").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    invalid(&body);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM invites WHERE consumed_at IS NULL"),
        1
    );
    assert_eq!(count(&front, "users"), 0);
    assert_eq!(count(&front, "credentials"), 0);
    assert_eq!(count(&front, "sessions"), 0);
    assert_eq!(events(&front), Vec::<String>::new());
}

#[tokio::test]
async fn r04_concurrent_redemptions_one_winner() {
    let front = Front::new();
    let tok = token('a');
    seed(&front, new_invite(1, &tok, front.clock.now())).await;
    let (mut b1, mut b2) = (front.browser(), front.browser());
    let (mut a1, mut a2) = (TestAuthenticator::new(), TestAuthenticator::new());
    let (p1, p2) = (load(&mut b1).await, load(&mut b2).await);
    let (_, v1, _) = start(&mut b1, &p1, &tok).await;
    let (_, v2, _) = start(&mut b2, &p2, &tok).await;
    let c1 = a1.register(&v1["options"], ORIGIN, &Knobs::default());
    let c2 = a2.register(&v2["options"], ORIGIN, &Knobs::default());
    let (r1, r2) = tokio::join!(
        finish(&mut b1, &p1, &v1["ceremony"], c1, "One"),
        finish(&mut b2, &p2, &v2["ceremony"], c2, "Two"),
    );
    let mut statuses = [r1.0, r2.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::BAD_REQUEST]);
    let loser = if r1.0 == StatusCode::OK { &r2.1 } else { &r1.1 };
    invalid(loser);
    assert_eq!(count(&front, "users"), 1);
    assert_eq!(count(&front, "credentials"), 1);
    assert_eq!(count(&front, "sessions"), 1);
}

#[tokio::test]
async fn invite_failures_byte_identical() {
    let front = Front::new();
    let now = front.clock.now();
    let (live, expired, consumed, voided) = (token('a'), token('b'), token('c'), token('d'));
    let mut e = new_invite(2, &expired, now);
    e.expires_at = now + 10;
    seed(&front, e).await;
    seed(&front, new_invite(3, &consumed, now)).await;
    seed(&front, new_invite(4, &voided, now)).await;
    seed(&front, new_invite(1, &live, now)).await;
    front.sql(
        "UPDATE invites SET consumed_at = 1 WHERE invite_id = 'inv_01jf7700000000000000000003'",
    );
    front
        .sql("UPDATE invites SET voided_at = 1 WHERE invite_id = 'inv_01jf7700000000000000000004'");
    front.clock.advance(60);
    let mut seen = Vec::new();
    for tok in [
        token('z'),
        expired,
        consumed,
        voided,
        "nbmiv_short".to_owned(),
        String::new(),
    ] {
        let mut b = front.browser();
        let p = load(&mut b).await;
        let (status, v, _) = start(&mut b, &p, &tok).await;
        seen.push((status, v.to_string()));
    }
    assert_eq!(seen[0].0, StatusCode::BAD_REQUEST);
    assert!(seen[0].1.contains("invite_invalid"));
    assert!(seen.iter().all(|s| *s == seen[0]), "{seen:?}");
    assert_eq!(count(&front, "ceremonies"), 0);
}

#[tokio::test]
async fn r24_token_only_from_fragment() {
    let front = Front::new();
    let tok = token('a');
    seed(&front, new_invite(1, &tok, front.clock.now())).await;
    let mut b = front.browser();
    let (status, html, headers) = b.get(&format!("/r/shop/invite?token={tok}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(count(&front, "ceremonies"), 0);
    assert!(!html.contains(&tok) && !html.contains("nbmiv_"), "{html}");
    assert!(html.contains("location.hash") && html.contains("history.replaceState"));
    assert!(html.contains("history.replaceState(null, \"\", location.pathname)"));
    // The pre-auth cookie is minted and always re-set.
    let set = headers.get("set-cookie").unwrap().to_str().unwrap();
    assert!(set.starts_with("__Host-nbm-pre="), "{set}");
    assert!(set.ends_with("; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600"));
    let pre = b.jar[cookie::PRE].clone();
    let (_, _, headers) = b.get("/r/shop/invite").await;
    let again = headers.get("set-cookie").unwrap().to_str().unwrap();
    assert!(
        again.starts_with(&format!("__Host-nbm-pre={pre};")),
        "{again}"
    );
    // A malformed value is replaced.
    b.set_cookie(cookie::PRE, "nope");
    let (_, _, headers) = b.get("/r/shop/invite").await;
    let fresh = headers.get("set-cookie").unwrap().to_str().unwrap();
    assert!(!fresh.contains("nope"));
    assert_eq!(count(&front, "ceremonies"), 0);
    assert_eq!(count(&front, "rate_buckets"), 0);
}

#[tokio::test]
async fn reinvite_for_disabled_user_refused_at_finish() {
    let front = Front::new();
    let user = Ulid::from_bytes([5; 16]);
    seed_member(&front, &user);
    let tok = token('b');
    let mut inv = new_invite(2, &tok, front.clock.now());
    inv.for_user_id = Some(user);
    seed(&front, inv).await;
    front.sql("UPDATE users SET state = 'disabled'");
    let (mut b, mut auth) = (front.browser(), TestAuthenticator::new());
    let (status, v, _) = redeem(&mut b, &mut auth, &tok, "Annie", &Knobs::default()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    invalid(&v);
    assert_eq!(count(&front, "credentials"), 1);
    assert_eq!(count(&front, "sessions"), 0);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM users WHERE display_name = 'Ann'"),
        1
    );
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM invites WHERE consumed_at IS NULL"),
        1
    );
}

#[tokio::test]
async fn invite_role_no_longer_configured_skipped() {
    let front = Front::new();
    let tok = token('a');
    let mut inv = new_invite(1, &tok, front.clock.now());
    inv.roles = vec![
        RoleName::parse("gone").unwrap(),
        RoleName::parse("staff").unwrap(),
    ];
    inv.realm_admin = true;
    seed(&front, inv).await;
    let (mut b, mut auth) = (front.browser(), TestAuthenticator::new());
    let (status, v, _) = redeem(&mut b, &mut auth, &tok, "Cy", &Knobs::default()).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(count(&front, "user_roles"), 1);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM user_roles WHERE role = 'staff'"),
        1
    );
    assert_eq!(front.query_i64("SELECT realm_admin FROM users"), 1);
    assert_eq!(
        events(&front),
        [
            "user.created",
            "credential.added",
            "role.assigned",
            "realm_admin.granted"
        ]
    );
    assert!(front
        .cap
        .lines()
        .iter()
        .any(|l| l["event"] == "invite_role_skipped"));
}

#[tokio::test]
async fn invite_start_invalid_counts_bucket_only() {
    let front = Front::new();
    let mut b = front.browser();
    let p = load(&mut b).await;
    let (status, v, _) = start(&mut b, &p, &token('z')).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    invalid(&v);
    assert_eq!(count(&front, "rate_buckets"), 1);
    assert_eq!(count(&front, "audit"), 0);
    assert_eq!(count(&front, "ceremonies"), 0);
}

#[tokio::test]
async fn invite_start_throttles_after_ten_failures() {
    let front = Front::new();
    let mut b = front.browser();
    let p = load(&mut b).await;
    for _ in 0..10 {
        let (status, _, _) = start(&mut b, &p, &token('z')).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, v, headers) = start(&mut b, &p, &token('z')).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert!(headers.contains_key("retry-after"));
}

#[tokio::test]
async fn start_and_finish_refuse_a_bad_form_token() {
    let front = Front::new();
    let tok = token('a');
    seed(&front, new_invite(1, &tok, front.clock.now())).await;
    let mut b = front.browser();
    let mut p = load(&mut b).await;
    let good = p.start.clone();
    p.start = "1.bad".into();
    let (status, v, _) = start(&mut b, &p, &tok).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(count(&front, "rate_buckets"), 0);
    p.start = good;
    let (status, v, _) = start(&mut b, &p, &tok).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    p.finish = "1.bad".into();
    let cred = TestAuthenticator::new().register(&v["options"], ORIGIN, &Knobs::default());
    let (status, _, _) = finish(&mut b, &p, &v["ceremony"], cred, "Cy").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(count(&front, "ceremonies"), 1);
}

#[tokio::test]
async fn name_invalid_is_refused_before_the_ceremony() {
    let front = Front::new();
    let tok = token('a');
    seed(&front, new_invite(1, &tok, front.clock.now())).await;
    let (mut b, mut auth) = (front.browser(), TestAuthenticator::new());
    for name in ["", "a\tb", &"x".repeat(65)] {
        let (status, v, _) = redeem(&mut b, &mut auth, &tok, name, &Knobs::default()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["code"], "name_invalid");
        assert_eq!(v["error"]["field"], "display_name");
    }
    assert_eq!(count(&front, "rate_buckets"), 0);
    assert_eq!(count(&front, "users"), 0);
    assert_eq!(count(&front, "audit"), 0);
}

#[tokio::test]
async fn credprops_rk_false_is_refused_and_absent_or_true_accepted() {
    let front = Front::new();
    let tok = token('a');
    seed(&front, new_invite(1, &tok, front.clock.now())).await;
    let (mut b, mut auth) = (front.browser(), TestAuthenticator::new());
    let no_rk = Knobs {
        cred_props_rk: Some(false),
        ..Knobs::default()
    };
    let p = load(&mut b).await;
    let (_, v, _) = start(&mut b, &p, &tok).await;
    let cred = auth.register(&v["options"], ORIGIN, &no_rk);
    let (status, body, _) = finish(&mut b, &p, &v["ceremony"], cred, "Cy").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "passkey_not_resident");
    assert!(!body["error"]["message"].as_str().unwrap().is_empty());
    for t in ["users", "credentials", "sessions", "audit", "rate_buckets"] {
        assert_eq!(count(&front, t), 0, "{t}");
    }
    assert_eq!(events(&front), Vec::<String>::new());
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM invites WHERE consumed_at IS NULL"),
        1
    );
    // Reporting `true` is accepted on the same ceremony; reporting nothing is covered by the
    // software-passkey test.
    let yes = Knobs {
        cred_props_rk: Some(true),
        ..Knobs::default()
    };
    let cred = auth.register(&v["options"], ORIGIN, &yes);
    let (status, body, _) = finish(&mut b, &p, &v["ceremony"], cred, "Cy").await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn enrolment_supersedes_the_browsers_live_session() {
    let front = Front::new();
    let (t1, t2) = (token('a'), token('b'));
    seed(&front, new_invite(1, &t1, front.clock.now())).await;
    seed(&front, new_invite(2, &t2, front.clock.now())).await;
    let (mut b, mut auth) = (front.browser(), TestAuthenticator::new());
    let (status, v, _) = redeem(&mut b, &mut auth, &t1, "One", &Knobs::default()).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let first = b.jar["__Host-nbm-s-shop"].clone();
    let (status, v, _) = redeem(&mut b, &mut auth, &t2, "Two", &Knobs::default()).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_ne!(b.jar["__Host-nbm-s-shop"], first);
    assert_eq!(count(&front, "sessions"), 2);
    assert_eq!(
        front.query_i64(
            "SELECT COUNT(*) FROM sessions WHERE ended_at IS NOT NULL \
             AND end_reason = 'superseded'"
        ),
        1
    );
    assert_eq!(
        front.query_i64(
            "SELECT COUNT(*) FROM audit WHERE event = 'session.ended' \
             AND details LIKE '%\"reason\":\"superseded\"%'"
        ),
        1
    );
    assert_eq!(
        events(&front),
        [
            "user.created",
            "credential.added",
            "role.assigned",
            "user.created",
            "credential.added",
            "role.assigned",
            "session.ended"
        ]
    );
}

#[test]
fn origin_const_matches_the_auth_host() {
    assert_eq!(ORIGIN, format!("https://{AUTH}"));
}
