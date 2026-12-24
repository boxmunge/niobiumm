#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::members::*;
use nbm_store::StoreError;
use nbm_testkit::seed::*;
use nbm_types::{InviteId, RoleName, UserId};
use rusqlite::Transaction;

const A: &str = "01jf1000000000000000000001";
const B: &str = "01jf1000000000000000000002";
const C: &str = "01jf1000000000000000000003";

fn uid(s: &str) -> UserId {
    UserId::parse(s).unwrap()
}

fn run(tx: &Transaction, sql: &str) {
    tx.execute_batch(sql).unwrap();
}

fn seeded(sql: &str) -> (tempfile_dir::Dir, nbm_store::Store) {
    let (d, path) = fresh();
    let mut store = admin(&path);
    store
        .write_tx(|tx| {
            run(tx, sql);
            Ok(())
        })
        .unwrap();
    (d, store)
}

#[test]
fn list_members_sorted_with_counts() {
    let sql = [
        member_sql(A, "Ann", false, 2, 30),
        member_sql(B, "Bob", false, 0, 10),
        member_sql(C, "Cy", true, 1, 20),
        format!("INSERT INTO user_roles VALUES ('{A}', 'zeta'), ('{A}', 'alpha'), ('{A}', 'mid');"),
    ]
    .concat();
    let (_d, store) = seeded(&sql);
    let rows = store.read_tx(list_members).unwrap();
    let order: Vec<_> = rows.iter().map(|r| (r.created_at, r.passkeys)).collect();
    assert_eq!(order, [(10, 0), (20, 1), (30, 2)]);
    let names: Vec<_> = rows[2].roles.iter().map(RoleName::as_str).collect();
    assert_eq!(names, ["alpha", "mid", "zeta"]);
    assert!(rows[1].realm_admin);
    assert_eq!(rows[0].display_name, "Bob");
}

/// A stored id is read bounded: an overlong one is refused as tampered, named by its first
/// characters only.
#[test]
fn list_members_reads_ids_bounded() {
    let long = "0".repeat(100_000);
    let sql = member_sql(A, "Ann", false, 0, 1)
        + &format!(
            "INSERT INTO users VALUES ('{long}', x'ffffffffffffffffffffffffffffffff', 'Long', 'active', 0, 2, 2);\n\
             INSERT INTO user_roles VALUES ('{long}', 'staff');"
        );
    let (_d, store) = seeded(&sql);
    let refused = store.read_tx(list_members);
    assert!(
        matches!(&refused, Err(StoreError::Tampered(m)) if m.len() < 200),
        "{refused:?}"
    );
    assert_eq!(store.read_tx(listing_role_rows).unwrap(), 1);
}

#[test]
fn last_sign_in_is_latest_credential_use_or_null() {
    let sql = [
        member_sql(A, "Ann", false, 3, 1),
        member_sql(B, "Bob", false, 0, 2),
    ]
    .concat()
        + "UPDATE credentials SET last_used_at = 5 WHERE id = 2;\n\
           UPDATE credentials SET last_used_at = 9 WHERE id = 3;";
    let (_d, store) = seeded(&sql);
    let rows = store.read_tx(list_members).unwrap();
    assert_eq!(rows[0].last_sign_in_at, Some(9));
    assert_eq!(rows[1].last_sign_in_at, None);
}

fn invite(id: &str, n: u8, expires: i64, extra: &str) -> String {
    format!(
        "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, created_by, created_at, \
         expires_at {cols}) VALUES ('inv_{id}', x'{h}', '[\"staff\"]', 0, 'x', 1, {expires} {vals});\n",
        cols = if extra.is_empty() { "" } else { ", consumed_at, voided_at" },
        vals = extra,
        h = format!("{n:02x}").repeat(32),
    )
}

#[test]
fn pending_invites_excludes_consumed_voided_expired() {
    let sql = invite("01jf7000000000000000000001", 1, 200, "")
        + &invite("01jf7000000000000000000002", 2, 200, ", 5, NULL")
        + &invite("01jf7000000000000000000003", 3, 200, ", NULL, 5")
        + &invite("01jf7000000000000000000004", 4, 50, "");
    let (_d, store) = seeded(&sql);
    let p = store.read_tx(|tx| pending_invites(tx, 100)).unwrap();
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].invite_id.to_string(), "inv_01jf7000000000000000000001");
    assert_eq!(p[0].roles[0].as_str(), "staff");
}

#[test]
fn malformed_invite_roles_is_tampered() {
    let sql =
        invite("01jf7000000000000000000001", 1, 200, "") + "UPDATE invites SET roles = 'not json';";
    let (_d, store) = seeded(&sql);
    match store.read_tx(|tx| pending_invites(tx, 100)) {
        Err(StoreError::Tampered(m)) => assert!(m.contains("invites"), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn end_session_is_idempotent_and_drops_gate_sessions() {
    let sql = [
        member_sql(A, "Ann", false, 0, 1),
        member_sql(B, "Bob", false, 0, 2),
        holdings_sql(A, B),
    ]
    .concat();
    let (_d, mut store) = seeded(&sql);
    let sid = HOLD_LIVE_SIDS[0];
    store
        .write_tx(|tx| {
            assert_eq!(live_sids(tx, &uid(A))?, HOLD_LIVE_SIDS.map(uid));
            end_session(tx, sid, "admin_disabled", 500)?;
            end_session(tx, sid, "other", 600)?;
            Ok(())
        })
        .unwrap();
    store
        .read_tx(|tx| {
            let (at, why): (i64, String) = tx
                .query_row(
                    "SELECT ended_at, end_reason FROM sessions WHERE public_sid = ?1",
                    [sid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!((at, why.as_str()), (500, "admin_disabled"));
            let gates: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM gate_sessions g JOIN sessions s \
                     ON s.session_hash = g.session_hash WHERE s.public_sid = ?1",
                    [sid],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(gates, 0);
            assert_eq!(live_sids(tx, &uid(A))?, [uid(HOLD_LIVE_SIDS[1])]);
            assert_eq!(live_gids(tx, &uid(A))?, HOLD_LIVE_GIDS.map(uid));
            Ok(())
        })
        .unwrap();
    store
        .write_tx(|tx| {
            revoke_family(tx, HOLD_LIVE_GIDS[0], "first", 1)?;
            revoke_family(tx, HOLD_LIVE_GIDS[0], "second", 2)?;
            assert_eq!(live_gids(tx, &uid(A))?, [uid(HOLD_LIVE_GIDS[1])]);
            let why: String = tx
                .query_row(
                    "SELECT revoke_reason FROM families WHERE public_gid = ?1",
                    [HOLD_LIVE_GIDS[0]],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(why, "first");
            Ok(())
        })
        .unwrap();
}

#[test]
fn void_invite_deletes_its_ceremonies_and_skips_consumed() {
    let sql = [
        member_sql(A, "Ann", false, 0, 1),
        member_sql(B, "Bob", false, 0, 2),
        holdings_sql(A, B),
        format!(
            "INSERT INTO ceremonies VALUES (x'aa{0}', 'register_invite', x'aa{0}', x'aa{0}', NULL, '{HOLD_CONSUMED_INVITE}', x'00', 9999);",
            "aa".repeat(31)
        ),
    ]
    .concat();
    let (_d, mut store) = seeded(&sql);
    store
        .write_tx(|tx| {
            let pending = InviteId::parse(HOLD_PENDING_INVITE).unwrap();
            assert_eq!(pending_invite_ids_for(tx, &uid(A))?, [pending]);
            void_invite(tx, &pending, 70)?;
            void_invite(tx, &InviteId::parse(HOLD_CONSUMED_INVITE).unwrap(), 70)?;
            let n = |q: &str| -> i64 { tx.query_row(q, [], |r| r.get(0)).unwrap() };
            assert_eq!(
                n(&format!("SELECT COUNT(*) FROM ceremonies WHERE invite_id = '{HOLD_PENDING_INVITE}'")),
                0
            );
            assert_eq!(
                n(&format!("SELECT COUNT(*) FROM ceremonies WHERE invite_id = '{HOLD_CONSUMED_INVITE}'")),
                1
            );
            assert_eq!(
                n(&format!("SELECT COUNT(*) FROM invites WHERE voided_at = 70 AND invite_id = '{HOLD_CONSUMED_INVITE}'")),
                0
            );
            assert!(pending_invite_ids_for(tx, &uid(A))?.is_empty());
            Ok(())
        })
        .unwrap();
}

fn new_invite(id: &str, hash: u8) -> NewInvite {
    NewInvite {
        invite_id: InviteId::parse(id).unwrap(),
        token_hash: [hash; 32],
        roles: vec![
            RoleName::parse("staff").unwrap(),
            RoleName::parse("ops").unwrap(),
        ],
        realm_admin: false,
        name_hint: Some("Dee".into()),
        for_user_id: None,
        created_by: "admin".into(),
        created_at: 1,
        expires_at: 500,
    }
}

#[test]
fn insert_invite_same_id_is_noop_and_same_hash_other_id_errors() {
    let (_d, mut store) = seeded("");
    let first = new_invite("inv_01jf7000000000000000000001", 1);
    store
        .write_tx(|tx| {
            insert_invite(tx, &first)?;
            insert_invite(
                tx,
                &NewInvite {
                    expires_at: 999,
                    ..first.clone()
                },
            )?;
            let p = pending_invites(tx, 100)?;
            assert_eq!(p.len(), 1);
            assert_eq!(p[0].expires_at, 500);
            let roles: String = tx
                .query_row("SELECT roles FROM invites", [], |r| r.get(0))
                .unwrap();
            assert_eq!(roles, r#"["staff","ops"]"#);
            Ok(())
        })
        .unwrap();
    let clash = new_invite("inv_01jf7000000000000000000002", 1);
    assert!(matches!(
        store.write_tx(|tx| insert_invite(tx, &clash)),
        Err(StoreError::Sqlite { .. })
    ));
    let json = serde_json::to_value(&first).unwrap();
    assert_eq!(json["token_hash"], "01".repeat(32));
    assert_eq!(serde_json::from_value::<NewInvite>(json).unwrap(), first);
}

#[test]
fn admin_counts_exclude_the_user() {
    let sql = [
        member_sql(A, "Ann", true, 1, 1),
        member_sql(B, "Bob", true, 0, 2),
    ]
    .concat();
    let (_d, store) = seeded(&sql);
    store
        .read_tx(|tx| {
            assert_eq!(other_active_admins(tx, &uid(A))?, 1);
            assert_eq!(other_signable_admins(tx, &uid(A))?, 0);
            assert_eq!(other_signable_admins(tx, &uid(B))?, 1);
            let f = user_facts(tx, &uid(A))?.unwrap();
            assert_eq!(
                (f.passkeys, f.realm_admin, f.state),
                (1, true, UserState::Active)
            );
            assert!(user_facts(tx, &uid(C))?.is_none());
            Ok(())
        })
        .unwrap();
}

#[test]
fn clear_user_access_leaves_other_users_rows() {
    let sql = [
        member_sql(A, "Ann", false, 2, 1),
        member_sql(B, "Bob", false, 0, 2),
        holdings_sql(A, B),
    ]
    .concat();
    let (_d, mut store) = seeded(&sql);
    store
        .write_tx(|tx| {
            clear_user_access(tx, &uid(A))?;
            let ids = credential_ids(tx, &uid(A))?;
            assert_eq!(ids.len(), 2);
            assert_eq!(delete_credentials(tx, &uid(A), &ids[..1])?, 1);
            assert_eq!(delete_credentials(tx, &uid(B), &ids)?, 0, "another user's ids are skipped");
            assert_eq!(delete_credentials(tx, &uid(A), &ids)?, 1, "an id already gone is skipped");
            assert!(credential_ids(tx, &uid(A))?.is_empty());
            set_state(tx, &uid(A), UserState::Disabled, 77)?;
            let n = |q: &str| -> i64 { tx.query_row(q, [], |r| r.get(0)).unwrap() };
            assert_eq!(n("SELECT COUNT(*) FROM gate_sessions"), 0);
            // the invite ceremony has no user and is the invite's to clear
            assert_eq!(n("SELECT COUNT(*) FROM ceremonies"), 2);
            assert_eq!(n(&format!("SELECT COUNT(*) FROM ceremonies WHERE user_id = '{B}'")), 1);
            assert_eq!(n("SELECT COUNT(*) FROM codes"), 1);
            assert_eq!(n(&format!("SELECT COUNT(*) FROM codes WHERE user_id = '{B}'")), 1);
            assert_eq!(n(&format!("SELECT COUNT(*) FROM users WHERE user_id = '{A}' AND state = 'disabled' AND updated_at = 77")), 1);
            assert_eq!(n(&format!("SELECT COUNT(*) FROM invites WHERE invite_id = '{HOLD_UNBOUND_INVITE}'")), 1);
            Ok(())
        })
        .unwrap();
}

#[test]
fn leftover_children_of_already_ended_parents_are_removed() {
    let sql = [
        member_sql(A, "Ann", false, 0, 1),
        member_sql(B, "Bob", false, 0, 2),
        holdings_sql(A, B),
        format!("UPDATE invites SET voided_at = 5 WHERE invite_id = '{HOLD_PENDING_INVITE}';"),
    ]
    .concat();
    let (_d, mut store) = seeded(&sql);
    store
        .write_tx(|tx| {
            let n = |q: &str| -> i64 { tx.query_row(q, [], |r| r.get(0)).unwrap() };
            // The seed's ended session still has its gate session.
            assert_eq!(n("SELECT COUNT(*) FROM gate_sessions"), 3);
            end_session(tx, HOLD_ENDED_SID, "again", 9)?;
            assert_eq!(n("SELECT COUNT(*) FROM gate_sessions"), 2);
            // The pre-voided invite still has its ceremony.
            let q = format!(
                "SELECT COUNT(*) FROM ceremonies WHERE invite_id = '{HOLD_PENDING_INVITE}'"
            );
            assert_eq!(n(&q), 1);
            void_invite(tx, &InviteId::parse(HOLD_PENDING_INVITE).unwrap(), 9)?;
            assert_eq!(n(&q), 0);
            Ok(())
        })
        .unwrap();
}

/// A stored name is shown, never refused: invisible and bidi characters are dropped, a long
/// name is cut to 64 characters, and a name with nothing left to show reads as a placeholder.
#[test]
fn stored_display_names_are_read_and_shown_safely() {
    let long = "x".repeat(100_000);
    let cases: [(&str, String); 5] = [
        ("Ann\u{202E}\u{200B}", "Ann".into()),
        ("\u{1}A\u{1}", "A".into()),
        ("", NAME_NOT_SHOWN.into()),
        ("\u{200B}\u{202E}", NAME_NOT_SHOWN.into()),
        (&long, "x".repeat(64)),
    ];
    for (stored, shown) in cases {
        let sql = member_sql(A, "Ann", false, 0, 1)
            + &format!("UPDATE users SET display_name = '{stored}';");
        let (_d, store) = seeded(&sql);
        let listed = store.read_tx(list_members).unwrap();
        assert_eq!(listed[0].display_name, shown);
        let facts = store
            .read_tx(|tx| user_facts(tx, &uid(A)))
            .unwrap()
            .unwrap();
        assert_eq!(facts.display_name, shown);
        let fam = store
            .read_tx(|tx| nbm_store::families::display_name(tx, &uid(A)))
            .unwrap();
        assert_eq!(fam.as_deref(), Some(shown.as_str()));
        let q = nbm_store::member_pages::MemberQuery {
            after: None,
            name: None,
            limit: 10,
        };
        let page = store
            .read_tx(|tx| nbm_store::member_pages::members_page(tx, &q))
            .unwrap();
        assert_eq!(page[0].display_name, shown);
        let names = store
            .read_tx(|tx| nbm_store::member_pages::display_names(tx, [&uid(A)]))
            .unwrap();
        assert_eq!(names[&uid(A)], shown);
    }
}

#[test]
fn listing_size_counts_members_and_pending_member_invites() {
    let sql = [
        member_sql(A, "Ann", false, 0, 1),
        member_sql(B, "Bob", false, 0, 2),
    ]
    .concat();
    let (_d, store) = seeded(&sql);
    assert_eq!(store.read_tx(|tx| listing_size(tx, 100)).unwrap(), 2);
}
