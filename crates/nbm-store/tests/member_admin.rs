#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::member_admin::*;
use nbm_store::member_pages::pending_invites_page;
use nbm_store::members::{list_members, pending_invites, NewInvite, UserState};
use nbm_store::{Store, StoreError};
use nbm_testkit::seed::*;
use nbm_testkit::snapshot::StoreSnapshot;
use nbm_types::{InviteId, RoleName, Ulid, UserId};
use rusqlite::Transaction;
use std::collections::BTreeSet;
use std::path::PathBuf;

const A: &str = "01jf1000000000000000000001";
const B: &str = "01jf1000000000000000000002";
const C: &str = "01jf1000000000000000000003";
const NOBODY: &str = "01jf1000000000000000000009";
const NOW: i64 = 5_000;

fn uid(s: &str) -> UserId {
    UserId::parse(s).unwrap()
}

fn role(s: &str) -> RoleName {
    RoleName::parse(s).unwrap()
}

fn roles(names: &[&str]) -> BTreeSet<RoleName> {
    names.iter().map(|n| role(n)).collect()
}

struct Seeded {
    _dir: tempfile_dir::Dir,
    path: PathBuf,
    store: Store,
}

impl Seeded {
    fn new(sql: &str) -> Self {
        let (dir, path) = fresh();
        let mut store = admin(&path);
        store.write_tx(|tx| sql_batch(tx, sql)).unwrap();
        Self {
            _dir: dir,
            path,
            store,
        }
    }

    fn tx<T>(&mut self, f: impl FnOnce(&Transaction) -> Result<T, StoreError>) -> T {
        self.store.write_tx(f).unwrap()
    }

    fn snap(&self) -> StoreSnapshot {
        StoreSnapshot::take(&self.path)
    }

    fn i64(&mut self, sql: &str) -> i64 {
        let sql = sql.to_owned();
        self.store
            .read_tx(move |tx| Ok(tx.query_row(&sql, [], |r| r.get(0)).unwrap()))
            .unwrap()
    }

    fn text(&mut self, sql: &str) -> Option<String> {
        let sql = sql.to_owned();
        self.store
            .read_tx(move |tx| Ok(tx.query_row(&sql, [], |r| r.get(0)).unwrap()))
            .unwrap()
    }

    /// Runs `f`, which must be refused with `want`, and proves the store is unchanged.
    fn refused<T: std::fmt::Debug>(
        &mut self,
        want: Refusal,
        f: impl FnOnce(&Transaction) -> Guarded<T>,
    ) {
        let before = self.snap();
        let got = self.tx(f);
        assert_eq!(got.unwrap_err(), want);
        before.assert_unchanged_except(&self.snap(), &[]);
    }
}

fn sql_batch(tx: &Transaction, sql: &str) -> Result<(), StoreError> {
    tx.execute_batch(sql).unwrap();
    Ok(())
}

fn disabled(user: &str) -> String {
    format!("UPDATE users SET state = 'disabled' WHERE user_id = '{user}';\n")
}

fn invite_for(user: &str, n: u8) -> NewInvite {
    NewInvite {
        invite_id: InviteId::parse(&format!("inv_01jf88000000000000000000{n:02}")).unwrap(),
        token_hash: [n; 32],
        roles: vec![role("staff")],
        realm_admin: false,
        name_hint: None,
        for_user_id: Some(uid(user)),
        created_by: "admin_page:test".into(),
        created_at: NOW,
        expires_at: NOW + 259_200,
    }
}

fn ulids(ids: &[&str]) -> Vec<Ulid> {
    ids.iter().map(|s| Ulid::parse(s).unwrap()).collect()
}

#[test]
fn disable_guard_last_active_admin() {
    let mut s = Seeded::new(
        &(member_sql(A, "Ann", true, 1, 1) + &member_sql(B, "Bob", true, 1, 2) + &disabled(B)),
    );
    s.refused(Refusal::LastActiveAdmin, |tx| disable(tx, &uid(A), NOW));
    s.refused(Refusal::LastActiveAdmin, |tx| may_disable(tx, &uid(A)));
    s.tx(|tx| sql_batch(tx, &member_sql(C, "Cy", true, 0, 3)));
    let facts = s.tx(|tx| may_disable(tx, &uid(A))).unwrap();
    assert!(facts.realm_admin);
    s.tx(|tx| disable(tx, &uid(A), NOW)).unwrap();
    assert_eq!(
        s.text(&format!("SELECT state FROM users WHERE user_id = '{A}'"))
            .unwrap(),
        "disabled"
    );
}

#[test]
fn revoke_admin_guard_matches_disable_guard() {
    let mut s = Seeded::new(
        &(member_sql(A, "Ann", true, 1, 1) + &member_sql(B, "Bob", true, 1, 2) + &disabled(B)),
    );
    s.refused(Refusal::LastActiveAdmin, |tx| {
        set_realm_admin(tx, &uid(A), false, NOW)
    });
    s.refused(Refusal::LastActiveAdmin, |tx| may_revoke_admin(tx, &uid(A)));
    s.tx(|tx| sql_batch(tx, &member_sql(C, "Cy", true, 0, 3)));
    assert!(s.tx(|tx| set_realm_admin(tx, &uid(A), false, NOW)).unwrap());
    let q = format!("SELECT realm_admin FROM users WHERE user_id = '{A}'");
    assert_eq!(s.i64(&q), 0);
    let q = format!("SELECT updated_at FROM users WHERE user_id = '{A}'");
    assert_eq!(s.i64(&q), NOW);
    // A disabled admin is not the last active one: revoking their flag is allowed.
    assert!(s.tx(|tx| set_realm_admin(tx, &uid(B), false, NOW)).unwrap());
}

#[test]
fn reinvite_guard_signable() {
    let sql = member_sql(A, "Ann", true, 1, 1)
        + &member_sql(B, "Bob", true, 0, 2)
        + &member_sql(C, "Cy", true, 1, 3)
        + &disabled(C);
    let mut s = Seeded::new(&sql);
    s.refused(Refusal::LastSignableAdmin, |tx| {
        reinvite(tx, &uid(A), Some(&invite_for(A, 1)), NOW)
    });
    s.refused(Refusal::LastSignableAdmin, |tx| may_reinvite(tx, &uid(A)));
    s.refused(Refusal::Disabled, |tx| {
        reinvite(tx, &uid(C), Some(&invite_for(C, 2)), NOW)
    });
    s.refused(Refusal::Disabled, |tx| may_reinvite(tx, &uid(C)));
    let done = s
        .tx(|tx| reinvite(tx, &uid(B), Some(&invite_for(B, 3)), NOW))
        .unwrap();
    assert_eq!(done.passkeys_removed, 0);
}

#[test]
fn disable_ends_holdings_and_reports_counts() {
    let sql = member_sql(A, "Ann", false, 1, 1)
        + &member_sql(B, "Bob", false, 1, 2)
        + &holdings_sql(A, B)
        + &bystander_sql(B);
    let mut s = Seeded::new(&sql);
    let pre = s.tx(|tx| HoldingIds::live(tx, &uid(A)));
    assert_eq!(pre.sids, ulids(&HOLD_LIVE_SIDS));
    assert_eq!(pre.gids, ulids(&HOLD_LIVE_GIDS));
    assert_eq!(pre.invites, [InviteId::parse(HOLD_PENDING_INVITE).unwrap()]);
    let b_live = s.tx(|tx| HoldingIds::live(tx, &uid(B)));
    let ended = s.tx(|tx| disable(tx, &uid(A), NOW)).unwrap();
    assert_eq!(
        ended,
        Disabled {
            changed: true,
            ended: HoldingCounts {
                sessions: 2,
                families: 2,
                invites: 1
            }
        }
    );
    assert!(s.tx(|tx| HoldingIds::live(tx, &uid(A))).is_empty());
    assert_eq!(s.tx(|tx| HoldingIds::live(tx, &uid(B))), b_live);
    for sid in HOLD_LIVE_SIDS {
        let q = format!("SELECT end_reason FROM sessions WHERE public_sid = '{sid}'");
        assert_eq!(s.text(&q).unwrap(), REASON_DISABLED);
    }
    for gid in HOLD_LIVE_GIDS {
        let q = format!("SELECT revoke_reason FROM families WHERE public_gid = '{gid}'");
        assert_eq!(s.text(&q).unwrap(), REASON_DISABLED);
    }
    let q = format!("SELECT end_reason FROM sessions WHERE public_sid = '{HOLD_ENDED_SID}'");
    assert_eq!(s.text(&q).unwrap(), "sign_out");
    let q = format!("SELECT COUNT(*) FROM invites WHERE invite_id = '{HOLD_UNBOUND_INVITE}' AND voided_at IS NULL");
    assert_eq!(s.i64(&q), 1);
    assert_eq!(
        s.i64(&format!(
            "SELECT COUNT(*) FROM ceremonies WHERE user_id = '{B}'"
        )),
        1
    );
    assert_eq!(
        s.i64(&format!(
            "SELECT COUNT(*) FROM ceremonies WHERE user_id = '{A}'"
        )),
        0
    );
    assert_eq!(
        s.i64(&format!("SELECT COUNT(*) FROM codes WHERE user_id = '{B}'")),
        1
    );
    assert_eq!(
        s.i64(&format!("SELECT COUNT(*) FROM codes WHERE user_id = '{A}'")),
        0
    );
}

#[test]
fn reinvite_removes_all_passkeys_and_inserts_bound_invite() {
    let sql = member_sql(A, "Ann", false, 2, 1)
        + &member_sql(B, "Bob", false, 1, 2)
        + &holdings_sql(A, B);
    let mut s = Seeded::new(&sql);
    let new = invite_for(A, 7);
    let done = s.tx(|tx| reinvite(tx, &uid(A), Some(&new), NOW)).unwrap();
    assert_eq!(done.passkeys_removed, 2);
    assert_eq!(done.ended.sessions, 2);
    assert_eq!(done.ended.invites, 1);
    assert_eq!(
        s.i64(&format!(
            "SELECT COUNT(*) FROM credentials WHERE user_id = '{A}'"
        )),
        0
    );
    assert_eq!(
        s.i64(&format!(
            "SELECT COUNT(*) FROM credentials WHERE user_id = '{B}'"
        )),
        1
    );
    let q = format!(
        "SELECT COUNT(*) FROM invites WHERE invite_id = '{}' AND for_user_id = '{A}' AND voided_at IS NULL",
        new.invite_id
    );
    assert_eq!(s.i64(&q), 1);
    let q = format!("SELECT voided_at FROM invites WHERE invite_id = '{HOLD_PENDING_INVITE}'");
    assert_eq!(s.i64(&q), NOW);
    let q = format!("SELECT COUNT(*) FROM ceremonies WHERE invite_id = '{HOLD_PENDING_INVITE}'");
    assert_eq!(s.i64(&q), 0);
    let q = format!(
        "SELECT end_reason FROM sessions WHERE public_sid = '{}'",
        HOLD_LIVE_SIDS[0]
    );
    assert_eq!(s.text(&q).unwrap(), REASON_REINVITED);
    let pending = s.tx(|tx| HoldingIds::live(tx, &uid(A)));
    assert_eq!(pending.invites, [new.invite_id]);
    assert_eq!(
        s.text(&format!("SELECT state FROM users WHERE user_id = '{A}'"))
            .unwrap(),
        "active"
    );
}

#[test]
fn set_roles_only_touches_assignable() {
    let sql = member_sql(A, "Ann", false, 1, 1)
        + &format!("INSERT INTO user_roles VALUES ('{A}', 'a'), ('{A}', 'old');");
    let mut s = Seeded::new(&sql);
    let change = s
        .tx(|tx| set_roles(tx, &uid(A), &roles(&["b"]), &roles(&["a", "b"]), NOW))
        .unwrap();
    assert_eq!(
        change,
        RoleChange {
            added: vec![role("b")],
            removed: vec![role("a")]
        }
    );
    let held = s.tx(|tx| member(tx, &uid(A))).unwrap().roles;
    assert_eq!(held, [role("b"), role("old")]);
    assert_eq!(
        s.i64(&format!(
            "SELECT updated_at FROM users WHERE user_id = '{A}'"
        )),
        NOW
    );
}

#[test]
fn set_roles_reports_sorted_changes() {
    let sql = member_sql(A, "Ann", false, 1, 1)
        + &format!("INSERT INTO user_roles VALUES ('{A}', 'm'), ('{A}', 'c');");
    let mut s = Seeded::new(&sql);
    let all = roles(&["a", "c", "m", "z"]);
    let change = s
        .tx(|tx| set_roles(tx, &uid(A), &roles(&["z", "a"]), &all, NOW))
        .unwrap();
    assert_eq!(change.added, [role("a"), role("z")]);
    assert_eq!(change.removed, [role("c"), role("m")]);
}

#[test]
fn noop_mutations_report_unchanged() {
    let sql = member_sql(A, "Ann", true, 1, 1)
        + &member_sql(B, "Bob", true, 1, 2)
        + &member_sql(C, "Cy", false, 1, 3)
        + &disabled(C)
        + &format!("INSERT INTO user_roles VALUES ('{A}', 'a'), ('{A}', 'old');");
    let mut s = Seeded::new(&sql);
    let before = s.snap();
    let again = s.tx(|tx| disable(tx, &uid(C), NOW)).unwrap();
    assert_eq!(again, Disabled::default());
    assert!(!s.tx(|tx| enable(tx, &uid(A), NOW)).unwrap());
    assert!(!s.tx(|tx| set_realm_admin(tx, &uid(A), true, NOW)).unwrap());
    let change = s
        .tx(|tx| set_roles(tx, &uid(A), &roles(&["a"]), &roles(&["a", "b"]), NOW))
        .unwrap();
    assert_eq!(change, RoleChange::default());
    assert!(change.is_empty());
    before.assert_unchanged_except(&s.snap(), &[]);
    // And the changing counterparts do report a change.
    s.tx(|tx| sql_batch(tx, &disabled(B)));
    assert!(s.tx(|tx| enable(tx, &uid(B), NOW)).unwrap());
    assert!(s.tx(|tx| set_realm_admin(tx, &uid(B), false, NOW)).unwrap());
    assert!(s.tx(|tx| set_realm_admin(tx, &uid(B), true, NOW)).unwrap());
}

fn raw_invite(id: &str, n: u8, expires: i64, consumed: &str, voided: &str) -> String {
    format!(
        "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, name_hint, created_by, \
         created_at, expires_at, consumed_at, voided_at) VALUES ('{id}', x'{h}', '[\"staff\"]', 0, \
         'Hint {n}', 'x', {n}, {expires}, {consumed}, {voided});\n\
         INSERT INTO ceremonies VALUES (x'{h}', 'register_invite', x'{h}', x'{h}', NULL, '{id}', x'00', 9999);\n",
        h = format!("{n:02x}").repeat(32),
    )
}

const P1: &str = "inv_01jf7000000000000000000001";
const P2: &str = "inv_01jf7000000000000000000002";
const P3: &str = "inv_01jf7000000000000000000003";
const P4: &str = "inv_01jf7000000000000000000004";
const P5: &str = "inv_01jf7000000000000000000006";

fn invite_mix() -> String {
    raw_invite(P1, 1, NOW + 100, "NULL", "NULL")
        + &raw_invite(P2, 2, NOW + 100, "50", "NULL")
        + &raw_invite(P3, 3, NOW + 100, "NULL", "50")
        + &raw_invite(P4, 4, NOW - 1, "NULL", "NULL")
}

#[test]
fn revoke_invite_only_pending() {
    let mut s = Seeded::new(&invite_mix());
    // Expiring exactly now counts as expired; an unknown id is not pending.
    let sql = raw_invite(P5, 5, NOW, "NULL", "NULL");
    s.tx(|tx| sql_batch(tx, &sql));
    let before = s.snap();
    for id in [P2, P3, P4, P5, "inv_01jf7000000000000000000099"] {
        let id = InviteId::parse(id).unwrap();
        assert!(!s.tx(|tx| revoke_invite(tx, &id, NOW)));
    }
    before.assert_unchanged_except(&s.snap(), &[]);
    let p1 = InviteId::parse(P1).unwrap();
    assert!(s.tx(|tx| revoke_invite(tx, &p1, NOW)));
    assert_eq!(
        s.i64(&format!(
            "SELECT voided_at FROM invites WHERE invite_id = '{P1}'"
        )),
        NOW
    );
    assert_eq!(
        s.i64(&format!(
            "SELECT COUNT(*) FROM ceremonies WHERE invite_id = '{P1}'"
        )),
        0
    );
    assert!(!s.tx(|tx| revoke_invite(tx, &p1, NOW)));
}

#[test]
fn pending_invite_pages_match_pending_invites() {
    let mut s = Seeded::new(
        &(invite_mix() + &raw_invite("inv_01jf7000000000000000000005", 5, NOW + 9, "NULL", "NULL")),
    );
    let (views, pending) = s.tx(|tx| {
        Ok((
            pending_invites_page(tx, NOW, None, 100)?,
            pending_invites(tx, NOW)?,
        ))
    });
    let ids: Vec<_> = views.iter().map(|v| v.invite_id).collect();
    assert_eq!(ids, pending.iter().map(|p| p.invite_id).collect::<Vec<_>>());
    assert_eq!(ids.len(), 2);
    assert_eq!(views[0].name_hint.as_deref(), Some("Hint 1"));
    assert_eq!(views[0].roles, [role("staff")]);
    assert_eq!(views[1].expires_at, NOW + 9);
}

#[test]
fn member_matches_list_members() {
    let sql = member_sql(A, "Ann", false, 2, 1)
        + &member_sql(B, "Bob", true, 0, 2)
        + &format!("INSERT INTO user_roles VALUES ('{B}', 'z'), ('{B}', 'a');");
    let mut s = Seeded::new(&sql);
    let all = s.tx(list_members);
    for row in &all {
        let one = s.tx(|tx| member(tx, &row.user_id)).unwrap();
        assert_eq!(&one, row);
    }
    assert!(s.tx(|tx| member(tx, &uid(NOBODY))).is_none());
    assert_eq!(all[1].state, UserState::Active);
}

#[test]
fn unknown_member_is_no_such_member() {
    let mut s = Seeded::new(&member_sql(A, "Ann", true, 1, 1));
    let n = uid(NOBODY);
    let none = Refusal::NoSuchMember;
    s.refused(none, |tx| may_disable(tx, &n));
    s.refused(none, |tx| may_revoke_admin(tx, &n));
    s.refused(none, |tx| may_reinvite(tx, &n));
    s.refused(none, |tx| disable(tx, &n, NOW));
    s.refused(none, |tx| enable(tx, &n, NOW));
    s.refused(none, |tx| {
        reinvite(tx, &n, Some(&invite_for(NOBODY, 1)), NOW)
    });
    s.refused(none, |tx| {
        set_roles(tx, &n, &roles(&["a"]), &roles(&["a"]), NOW)
    });
    s.refused(none, |tx| set_realm_admin(tx, &n, true, NOW));
    s.refused(none, |tx| set_realm_admin(tx, &n, false, NOW));
}

#[test]
#[should_panic(expected = "was handed invite")]
fn reinvite_with_invite_bound_elsewhere_panics() {
    let mut s =
        Seeded::new(&(member_sql(A, "Ann", false, 1, 1) + &member_sql(B, "Bob", false, 1, 2)));
    let _ = s
        .store
        .write_tx(|tx| reinvite(tx, &uid(A), Some(&invite_for(B, 1)), NOW));
}

#[test]
#[should_panic(expected = "outside the assignable set")]
fn set_roles_with_unassignable_wanted_panics() {
    let mut s = Seeded::new(&member_sql(A, "Ann", false, 1, 1));
    let _ = s
        .store
        .write_tx(|tx| set_roles(tx, &uid(A), &roles(&["x"]), &roles(&["a"]), NOW));
}
