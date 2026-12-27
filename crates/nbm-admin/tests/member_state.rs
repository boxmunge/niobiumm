#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! `member.disable`, `member.enable` and `member.reinvite` (contract §6.13, §6.14).
mod common;
use common::apply::*;
use common::hex;
use nbm_testkit::seed::{
    bystander_sql, holdings_sql, member_sql, HOLD_CONSUMED_INVITE, HOLD_ENDED_SID, HOLD_LIVE_GIDS,
    HOLD_LIVE_SIDS, HOLD_PENDING_INVITE, HOLD_REVOKED_GID, HOLD_UNBOUND_INVITE,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const U: &str = "01jf1000000000000000000001";
const V: &str = "01jf1000000000000000000002";
const W: &str = "01jf1000000000000000000003";
const NOBODY: &str = "01jf1000000000000000000009";
const ACTOR: &str = "operator:test";

impl Live {
    async fn shop_id(&self) -> String {
        self.create_shop().await["realm_id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn op(&self, op: &str, realm: &str, user: &str) -> Value {
        self.admin
            .call(op, json!({"realm": realm, "user_id": user}))
            .await
    }

    fn sql(&self, realm_id: &str, sql: &str) {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        c.execute_batch(sql).unwrap();
    }

    fn int(&self, realm_id: &str, sql: &str) -> i64 {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn text(&self, realm_id: &str, sql: &str) -> Option<String> {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        c.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// `(event, subject)` of every journal line from index `from` on; each is an admin
    /// line by the socket actor.
    fn lines_since(&self, realm_id: &str, from: usize) -> Vec<(String, Value)> {
        self.journal_lines(realm_id)[from..]
            .iter()
            .map(|l| {
                assert_eq!(l["origin"], "admin", "{l}");
                assert_eq!(l["actor"], json!({"kind": "admin_socket", "id": ACTOR}));
                (
                    l["event"].as_str().unwrap().to_owned(),
                    l["subject"].clone(),
                )
            })
            .collect()
    }

    fn intent_exists(&self, realm_id: &str) -> bool {
        self.env.lib(&format!("witness/{realm_id}.intent")).exists()
    }
}

fn line(event: &str, subject: Value) -> (String, Value) {
    (event.to_owned(), subject)
}

/// The `details` of the journal's last line.
fn last_details(l: &Live, id: &str) -> Value {
    l.journal_lines(id).last().unwrap()["details"].clone()
}

/// A shop holding U (with `holdings_sql`) and V, neither an admin.
async fn with_holdings(u_passkeys: u8) -> (Live, String) {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(
        &id,
        &[
            member_sql(U, "Una", false, u_passkeys, 1),
            member_sql(V, "Vic", false, 1, 2),
            holdings_sql(U, V),
            bystander_sql(V),
        ]
        .concat(),
    );
    (l, id)
}

/// V's session and both families are still live, and V is active.
fn assert_v_intact(l: &Live, id: &str) {
    let n = |s: String| l.int(id, &s);
    let live = format!("user_id = '{V}' AND ended_at IS NULL");
    assert_eq!(n(format!("SELECT COUNT(*) FROM sessions WHERE {live}")), 1);
    let fams =
        format!("SELECT COUNT(*) FROM families WHERE user_id = '{V}' AND revoked_at IS NULL");
    assert_eq!(n(fams), 2);
    let state = format!("SELECT COUNT(*) FROM users WHERE user_id = '{V}' AND state = 'active'");
    assert_eq!(n(state), 1);
}

fn sha_hex(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes()))
}

#[tokio::test]
async fn disable_ends_everything_in_one_commit() {
    let (l, id) = with_holdings(1).await;
    let before = l.journal_lines(&id).len();
    let r = ok("member.disable", &l.op("member.disable", "shop", U).await);
    assert_eq!(
        r,
        json!({"user_id": U, "state": "disabled", "sessions_ended": 2,
               "families_revoked": 2, "invites_voided": 1})
    );
    let q = |s: &str| l.text(&id, s);
    let n = |s: &str| l.int(&id, s);
    assert_eq!(
        q(&format!("SELECT state FROM users WHERE user_id = '{U}'")).unwrap(),
        "disabled"
    );
    for sid in HOLD_LIVE_SIDS {
        let reason = format!("SELECT end_reason FROM sessions WHERE public_sid = '{sid}'");
        assert_eq!(q(&reason).unwrap(), "user_disabled");
    }
    let ended = format!("SELECT end_reason FROM sessions WHERE public_sid = '{HOLD_ENDED_SID}'");
    assert_eq!(q(&ended).unwrap(), "sign_out");
    assert_eq!(n("SELECT COUNT(*) FROM gate_sessions"), 0);
    for gid in HOLD_LIVE_GIDS {
        let reason = format!("SELECT revoke_reason FROM families WHERE public_gid = '{gid}'");
        assert_eq!(q(&reason).unwrap(), "user_disabled");
    }
    let revoked =
        format!("SELECT revoke_reason FROM families WHERE public_gid = '{HOLD_REVOKED_GID}'");
    assert_eq!(q(&revoked).unwrap(), "sign_out");
    let voided = |inv: &str| {
        n(&format!(
            "SELECT voided_at IS NOT NULL FROM invites WHERE invite_id = '{inv}'"
        ))
    };
    assert_eq!(voided(HOLD_PENDING_INVITE), 1);
    assert_eq!(voided(HOLD_UNBOUND_INVITE), 0);
    assert_eq!(voided(HOLD_CONSUMED_INVITE), 0);
    for (table, filter, want) in [
        ("ceremonies", format!("user_id = '{U}'"), 0),
        (
            "ceremonies",
            format!("invite_id = '{HOLD_PENDING_INVITE}'"),
            0,
        ),
        ("ceremonies", format!("user_id = '{V}'"), 1),
        ("codes", format!("user_id = '{V}'"), 1),
        ("codes", format!("user_id = '{U}'"), 0),
    ] {
        assert_eq!(
            n(&format!("SELECT COUNT(*) FROM {table} WHERE {filter}")),
            want
        );
    }
    // One line stands for everything ended, with the counts.
    assert_eq!(
        l.lines_since(&id, before),
        [line("user.disabled", json!({"user_id": U}))]
    );
    assert_eq!(
        last_details(&l, &id),
        json!({"sessions_ended": 2, "families_revoked": 2, "invites_voided": 1})
    );
    let audit = l.audit(&id);
    assert_eq!(
        audit.last().unwrap(),
        &("user.disabled".to_owned(), json!({"user_id": U}))
    );
    assert!(!l.intent_exists(&id));
    assert_v_intact(&l, &id);
}

#[tokio::test]
async fn disable_journals_one_line_whatever_the_member_holds() {
    let (l, id) = with_holdings(0).await;
    // A second pending bound invite (expired: still a live holding) and a third session.
    l.sql(
        &id,
        &format!(
            "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, for_user_id, \
             created_by, created_at, expires_at) VALUES ('inv_01jf7700000000000000000008', \
             randomblob(32), '[]', 0, '{U}', 'x', 1, 2);\n\
             INSERT INTO sessions VALUES (randomblob(32), '01jf5500000000000000000009', '{U}', \
             1, 1, 9999, 9999, 1, NULL, '[\"hwk\"]', NULL, NULL);"
        ),
    );
    // Many more sessions: the commit stays one line.
    let many: String = (0..500)
        .map(|i| {
            format!(
                "INSERT INTO sessions VALUES (randomblob(32), '01jf66{i:020}', '{U}', \
                 1, 1, 9999, 9999, 1, NULL, '[\"hwk\"]', NULL, NULL);"
            )
        })
        .collect();
    l.sql(&id, &many);
    let before = l.journal_lines(&id).len();
    let r = ok("member.disable", &l.op("member.disable", "shop", U).await);
    assert_eq!(
        l.lines_since(&id, before),
        [line("user.disabled", json!({"user_id": U}))]
    );
    assert_eq!(
        (r["sessions_ended"].clone(), r["invites_voided"].clone()),
        (json!(503), json!(2))
    );
    assert_eq!(
        last_details(&l, &id),
        json!({"sessions_ended": r["sessions_ended"], "families_revoked": r["families_revoked"],
               "invites_voided": r["invites_voided"]})
    );
    let live = format!("SELECT COUNT(*) FROM sessions WHERE user_id = '{U}' AND ended_at IS NULL");
    assert_eq!(l.int(&id, &live), 0);
}

#[tokio::test]
async fn disable_twice_is_idempotent() {
    let (l, id) = with_holdings(1).await;
    ok("member.disable", &l.op("member.disable", "shop", U).await);
    let before = l.journal_lines(&id).len();
    let r = ok("member.disable", &l.op("member.disable", "shop", U).await);
    assert_eq!(
        r,
        json!({"user_id": U, "state": "disabled", "sessions_ended": 0,
               "families_revoked": 0, "invites_voided": 0})
    );
    assert_eq!(
        l.lines_since(&id, before),
        [line("user.disabled", json!({"user_id": U}))]
    );
}

#[tokio::test]
async fn enable_restores_state_only() {
    let (l, id) = with_holdings(1).await;
    ok("member.disable", &l.op("member.disable", "shop", U).await);
    let before = l.journal_lines(&id).len();
    let r = ok("member.enable", &l.op("member.enable", "shop", U).await);
    assert_eq!(
        r,
        json!({"user_id": U, "state": "active", "sessions_ended": 0,
               "families_revoked": 0, "invites_voided": 0})
    );
    let n = |s: &str| l.int(&id, s);
    assert_eq!(
        n(&format!(
            "SELECT COUNT(*) FROM users WHERE user_id = '{U}' AND state = 'active'"
        )),
        1
    );
    let u_live =
        format!("SELECT COUNT(*) FROM sessions WHERE user_id = '{U}' AND ended_at IS NULL");
    assert_eq!(n(&u_live), 0);
    assert_v_intact(&l, &id);
    assert_eq!(
        n(&format!(
            "SELECT voided_at IS NOT NULL FROM invites WHERE invite_id = '{HOLD_PENDING_INVITE}'"
        )),
        1
    );
    assert_eq!(
        l.lines_since(&id, before),
        [line("user.enabled", json!({"user_id": U}))]
    );
    assert_eq!(l.audit(&id).last().unwrap().0, "user.enabled");
    // Enabling an active member is a retry: it succeeds and journals again.
    ok("member.enable", &l.op("member.enable", "shop", U).await);
}

#[tokio::test]
async fn unknown_user_refused_nothing_written() {
    let (l, id) = with_holdings(1).await;
    let (lines, audits) = (l.journal_lines(&id).len(), l.audit(&id).len());
    for op in ["member.disable", "member.enable", "member.reinvite"] {
        let v = l.op(op, "shop", NOBODY).await;
        assert_eq!(
            refused(&v),
            ("invalid_value".into(), Some("/args/user_id".into())),
            "{op}"
        );
        assert!(v["error"]["message"].as_str().unwrap().contains(NOBODY));
        assert_eq!(l.journal_lines(&id).len(), lines);
        assert_eq!(l.audit(&id).len(), audits);
        assert!(!l.intent_exists(&id));
    }
    let live = format!("SELECT COUNT(*) FROM sessions WHERE user_id = '{U}' AND ended_at IS NULL");
    assert_eq!(l.int(&id, &live), 2);
}

#[tokio::test]
async fn user_of_other_realm_refused() {
    let l = live().await;
    let shop = l.shop_id().await;
    let spec = json!({"auth_host": "auth.example.org", "display_name": "Blog"});
    let blog = ok("realm.apply", &l.apply(args("blog", 0, spec, None)).await);
    let blog = blog["realm_id"].as_str().unwrap().to_owned();
    l.sql(&blog, &member_sql(U, "Una", false, 1, 1));
    let lines = l.journal_lines(&shop).len();
    for op in ["member.disable", "member.enable", "member.reinvite"] {
        let v = l.op(op, "shop", U).await;
        assert_eq!(
            refused(&v),
            ("invalid_value".into(), Some("/args/user_id".into())),
            "{op}"
        );
    }
    assert_eq!(l.journal_lines(&shop).len(), lines);
    assert_eq!(
        l.text(
            &blog,
            &format!("SELECT state FROM users WHERE user_id = '{U}'")
        )
        .unwrap(),
        "active"
    );
}

#[tokio::test]
async fn disable_last_active_admin_refused() {
    let l = live().await;
    let id = l.shop_id().await;
    // A disabled admin is not an active one.
    l.sql(
        &id,
        &[
            member_sql(U, "Una", true, 1, 1),
            member_sql(V, "Vic", true, 1, 2),
            format!("UPDATE users SET state = 'disabled' WHERE user_id = '{V}';"),
        ]
        .concat(),
    );
    let lines = l.journal_lines(&id).len();
    let v = l.op("member.disable", "shop", U).await;
    assert_eq!(
        refused(&v),
        ("conflict".into(), Some("/args/user_id".into()))
    );
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("last active admin"));
    assert_eq!(
        l.text(
            &id,
            &format!("SELECT state FROM users WHERE user_id = '{U}'")
        )
        .unwrap(),
        "active"
    );
    assert_eq!(l.journal_lines(&id).len(), lines);
    assert!(!l.intent_exists(&id));
}

#[tokio::test]
async fn disable_admin_with_other_active_admin_ok() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(
        &id,
        &[
            member_sql(U, "Una", true, 1, 1),
            member_sql(V, "Vic", true, 0, 2),
        ]
        .concat(),
    );
    let r = ok("member.disable", &l.op("member.disable", "shop", U).await);
    assert_eq!(r["state"], "disabled");
}

#[tokio::test]
async fn disable_only_signable_admin_allowed_and_health_warns() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(
        &id,
        &[
            member_sql(U, "Una", true, 1, 1),
            member_sql(V, "Vic", true, 0, 2),
        ]
        .concat(),
    );
    let warns = |h: &Value| -> Vec<String> {
        let shop = h["realms"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["realm"] == "shop")
            .unwrap();
        shop["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["code"].as_str().unwrap().to_owned())
            .collect()
    };
    let health = || async { ok("health", &l.admin.call("health", json!({})).await) };
    assert!(!warns(&health().await).contains(&"no_signable_admin".to_owned()));
    ok("member.disable", &l.op("member.disable", "shop", U).await);
    assert!(warns(&health().await).contains(&"no_signable_admin".to_owned()));
    assert_eq!(l.status("shop").await["realm_admins_signable"], 0);
    ok("member.enable", &l.op("member.enable", "shop", U).await);
    assert!(!warns(&health().await).contains(&"no_signable_admin".to_owned()));
    assert_eq!(l.status("shop").await["realm_admins_signable"], 1);
}

#[tokio::test]
async fn reinvite_wipes_and_issues_bound_invite() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(
        &id,
        &[
            member_sql(U, "Una", true, 2, 1),
            member_sql(V, "Vic", false, 1, 2),
            member_sql(W, "Wyn", true, 1, 3),
            holdings_sql(U, V),
            format!("INSERT INTO user_roles VALUES ('{U}', 'member');"),
        ]
        .concat(),
    );
    let before = l.journal_lines(&id).len();
    let r = ok("member.reinvite", &l.op("member.reinvite", "shop", U).await);
    assert_eq!(
        (
            r["passkeys_removed"].clone(),
            r["sessions_ended"].clone(),
            r["families_revoked"].clone()
        ),
        (json!(2), json!(2), json!(2))
    );
    let url = r["url"].as_str().unwrap();
    assert!(
        url.starts_with("https://auth.example.com/r/shop/invite#nbmiv_"),
        "{url}"
    );
    let tok = url.split_once('#').unwrap().1;
    let inv = r["invite_id"].as_str().unwrap();
    let n = |s: &str| l.int(&id, s);
    let user = format!(
        "SELECT COUNT(*) FROM users WHERE user_id = '{U}' AND state = 'active' \
         AND realm_admin = 1 AND display_name = 'Una'"
    );
    assert_eq!(n(&user), 1);
    assert_eq!(
        n(&format!(
            "SELECT COUNT(*) FROM user_roles WHERE user_id = '{U}'"
        )),
        1
    );
    assert_eq!(
        n(&format!(
            "SELECT COUNT(*) FROM credentials WHERE user_id = '{U}'"
        )),
        0
    );
    assert_eq!(
        n(&format!(
            "SELECT COUNT(*) FROM credentials WHERE user_id = '{V}'"
        )),
        1
    );
    let live_invites = format!(
        "SELECT invite_id FROM invites WHERE for_user_id = '{U}' \
         AND consumed_at IS NULL AND voided_at IS NULL"
    );
    assert_eq!(l.text(&id, &live_invites).unwrap(), inv);
    let row = format!(
        "SELECT roles || '|' || realm_admin || '|' || created_by || '|' || (expires_at - created_at) \
         || '|' || hex(token_hash) FROM invites WHERE invite_id = '{inv}'"
    );
    assert_eq!(
        l.text(&id, &row).unwrap(),
        format!("[]|0|{ACTOR}|259200|{}", sha_hex(tok).to_uppercase())
    );
    assert_eq!(
        l.lines_since(&id, before),
        [line("user.reinvited", json!({"user_id": U}))]
    );
    let d = last_details(&l, &id);
    assert_eq!(
        (
            &d["sessions_ended"],
            &d["families_revoked"],
            &d["invites_voided"]
        ),
        (&json!(2), &json!(2), &json!(1))
    );
    let (event, details) = l.audit(&id).pop().unwrap();
    assert_eq!(
        (event.as_str(), details),
        ("user.reinvited", json!({"user_id": U, "invite_id": inv}))
    );
    assert!(!l.intent_exists(&id));
}

#[tokio::test]
async fn reinvite_disabled_user_refused() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(
        &id,
        &[
            member_sql(U, "Una", false, 1, 1),
            format!("UPDATE users SET state = 'disabled' WHERE user_id = '{U}';"),
        ]
        .concat(),
    );
    let v = l.op("member.reinvite", "shop", U).await;
    assert_eq!(
        refused(&v),
        ("conflict".into(), Some("/args/user_id".into()))
    );
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Enable them first"));
    assert_eq!(l.int(&id, "SELECT COUNT(*) FROM credentials"), 1);
    assert_eq!(l.int(&id, "SELECT COUNT(*) FROM invites"), 0);
}

#[tokio::test]
async fn reinvite_last_signable_admin_refused() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(
        &id,
        &[
            member_sql(U, "Una", true, 1, 1),
            member_sql(V, "Vic", true, 0, 2),
        ]
        .concat(),
    );
    let lines = l.journal_lines(&id).len();
    let v = l.op("member.reinvite", "shop", U).await;
    assert_eq!(
        refused(&v),
        ("conflict".into(), Some("/args/user_id".into()))
    );
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Invite another admin first"));
    assert_eq!(
        l.int(
            &id,
            &format!("SELECT COUNT(*) FROM credentials WHERE user_id = '{U}'")
        ),
        1
    );
    assert_eq!(l.int(&id, "SELECT COUNT(*) FROM invites"), 0);
    assert_eq!(l.journal_lines(&id).len(), lines);
    assert!(!l.intent_exists(&id));
}

#[tokio::test]
async fn reinvite_admin_without_passkeys_allowed() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(&id, &member_sql(U, "Una", true, 0, 1));
    let r = ok("member.reinvite", &l.op("member.reinvite", "shop", U).await);
    assert_eq!(r["passkeys_removed"], 0);
}

#[tokio::test]
async fn reinvite_signable_admin_with_another_signable_ok() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(
        &id,
        &[
            member_sql(U, "Una", true, 1, 1),
            member_sql(V, "Vic", true, 1, 2),
        ]
        .concat(),
    );
    let r = ok("member.reinvite", &l.op("member.reinvite", "shop", U).await);
    assert_eq!(r["passkeys_removed"], 1);
}

#[tokio::test]
async fn disable_voids_pending_reinvite() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(&id, &member_sql(U, "Una", false, 1, 1));
    let r = ok("member.reinvite", &l.op("member.reinvite", "shop", U).await);
    let inv = r["invite_id"].as_str().unwrap();
    let h = format!("x'{}'", "99".repeat(32));
    l.sql(
        &id,
        &format!("INSERT INTO ceremonies VALUES ({h}, 'register_invite', {h}, {h}, NULL, '{inv}', x'00', 9999);"),
    );
    let before = l.journal_lines(&id).len();
    let d = ok("member.disable", &l.op("member.disable", "shop", U).await);
    assert_eq!(d["invites_voided"], 1);
    let voided = format!("SELECT voided_at IS NOT NULL FROM invites WHERE invite_id = '{inv}'");
    assert_eq!(l.int(&id, &voided), 1);
    assert_eq!(l.int(&id, "SELECT COUNT(*) FROM ceremonies"), 0);
    assert_eq!(
        l.lines_since(&id, before),
        [line("user.disabled", json!({"user_id": U}))]
    );
    assert_eq!(last_details(&l, &id)["invites_voided"], 1);
}

#[tokio::test]
async fn second_reinvite_voids_first() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(&id, &member_sql(U, "Una", false, 0, 1));
    let first = ok("member.reinvite", &l.op("member.reinvite", "shop", U).await);
    let before = l.journal_lines(&id).len();
    let args = json!({"realm": "shop", "user_id": U, "ttl_seconds": 600});
    let second = ok(
        "member.reinvite",
        &l.admin.call("member.reinvite", args).await,
    );
    assert_ne!(first["invite_id"], second["invite_id"]);
    let live_invites = format!(
        "SELECT invite_id FROM invites WHERE for_user_id = '{U}' \
         AND consumed_at IS NULL AND voided_at IS NULL"
    );
    assert_eq!(
        l.text(&id, &live_invites).unwrap(),
        second["invite_id"].as_str().unwrap()
    );
    assert_eq!(
        l.lines_since(&id, before),
        [line("user.reinvited", json!({"user_id": U}))]
    );
    assert_eq!(last_details(&l, &id)["invites_voided"], 1);
    let ttl = format!(
        "SELECT expires_at - created_at FROM invites WHERE invite_id = '{}'",
        second["invite_id"].as_str().unwrap()
    );
    assert_eq!(l.int(&id, &ttl), 600);
}

#[tokio::test]
async fn member_ops_refused_while_intent_open() {
    let (l, id) = with_holdings(1).await;
    let intent = l.env.lib(&format!("witness/{id}.intent"));
    std::fs::write(&intent, b"{}").unwrap();
    for op in ["member.disable", "member.enable", "member.reinvite"] {
        let v = l.op(op, "shop", U).await;
        assert_eq!(
            refused(&v),
            ("conflict".into(), Some("/args/realm".into())),
            "{op}"
        );
    }
    std::fs::remove_file(&intent).unwrap();
    let live = format!("SELECT COUNT(*) FROM sessions WHERE user_id = '{U}' AND ended_at IS NULL");
    assert_eq!(l.int(&id, &live), 2);
    assert_v_intact(&l, &id);
}
