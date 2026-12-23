#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::{meta, migrate, migrate_with, open_store, Migration, OpenMode, StoreError};
use rusqlite::Connection;

const EXTRA_DDL: &str = "CREATE TABLE extra(a INTEGER) STRICT;";

fn v2_hash() -> [u8; 32] {
    let (_d, path) = fresh_v1();
    Connection::open(&path)
        .unwrap()
        .execute_batch(EXTRA_DDL)
        .unwrap();
    admin_hash_raw(&path)
}

fn admin_hash_raw(path: &std::path::Path) -> [u8; 32] {
    // Front mode applies no tamper policy, so it can hash a schema we haven't blessed.
    open_store(path, &realm(), OpenMode::Front)
        .unwrap()
        .schema_hash()
        .unwrap()
}

fn v3_hash() -> [u8; 32] {
    [9; 32]
}

fn ok_step(tx: &rusqlite::Transaction) -> Result<(), StoreError> {
    tx.execute_batch("CREATE TABLE extra(a INTEGER) STRICT;")
        .unwrap();
    Ok(())
}

fn failing_step(tx: &rusqlite::Transaction) -> Result<(), StoreError> {
    tx.execute_batch("CREATE TABLE half_done(a INTEGER) STRICT;")
        .unwrap();
    tx.execute_batch("ALTER TABLE users ADD COLUMN junk TEXT;")
        .unwrap();
    Err(StoreError::Tampered("injected fault after DDL".into()))
}

const TARGET: u32 = 2;

fn user_version(path: &std::path::Path) -> i64 {
    Connection::open(path)
        .unwrap()
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap()
}

#[test]
fn migrate_at_current_is_noop() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    let o = migrate(&mut s).unwrap();
    assert_eq!((o.from, o.to), (4, 4));
}

#[test]
fn successful_step_sets_version_and_meta_atomically() {
    let (_d, path) = fresh_v1();
    let mut s = admin(&path);
    let list = [Migration {
        to: 2,
        name: "add extra",
        expected_hash: v2_hash(),
        apply: ok_step,
    }];
    let o = migrate_with(&mut s, &list, TARGET, None).unwrap();
    assert_eq!((o.from, o.to), (1, 2));
    assert_eq!(user_version(&path), 2);
    assert_eq!(s.write_tx(meta::get).unwrap().store_schema, 2);
}

#[test]
fn migration_failure_leaves_old_schema() {
    let (_d, path) = fresh_v1();
    let mut s = admin(&path);
    let list = [Migration {
        to: 2,
        name: "fails after ddl",
        expected_hash: v2_hash(),
        apply: failing_step,
    }];
    assert!(migrate_with(&mut s, &list, TARGET, None).is_err());
    drop(s);
    assert_eq!(user_version(&path), 1);
    // Still openable, hash still v1 (no half_done table, no junk column).
    let mut s = open_store(&path, &realm(), OpenMode::Admin).unwrap();
    assert_eq!(s.write_tx(meta::get).unwrap().store_schema, 1);
}

#[test]
fn later_step_failure_keeps_earlier_steps() {
    let (_d, path) = fresh_v1();
    let mut s = admin(&path);
    let list = [
        Migration {
            to: 2,
            name: "ok",
            expected_hash: v2_hash(),
            apply: ok_step,
        },
        Migration {
            to: 3,
            name: "bad",
            expected_hash: v3_hash(),
            apply: failing_step,
        },
    ];
    assert!(migrate_with(&mut s, &list, 3, None).is_err());
    assert_eq!(user_version(&path), 2);
}

#[test]
fn schema_hash_matches_committed_constants() {
    let (_d, path) = fresh_v1();
    let h = admin(&path).schema_hash().unwrap();
    assert_eq!(h, nbm_store::SCHEMA_V1_HASH, "v1 DDL changed: {h:02x?}");
    let (_d, path) = fresh_at(2);
    let h = admin(&path).schema_hash().unwrap();
    assert_eq!(h, nbm_store::SCHEMA_V2_HASH, "v2 DDL changed: {h:02x?}");
    let (_d, path) = fresh_at(3);
    let h = admin(&path).schema_hash().unwrap();
    assert_eq!(h, nbm_store::SCHEMA_V3_HASH, "v3 DDL changed: {h:02x?}");
    let (_d, path) = fresh();
    let h = admin(&path).schema_hash().unwrap();
    assert_eq!(h, nbm_store::SCHEMA_V4_HASH, "v4 DDL changed: {h:02x?}");
}

#[test]
fn fresh_store_hash_equals_migrated_v1() {
    let (_d, v1) = fresh_v1();
    let mut s = admin(&v1);
    assert_eq!(migrate(&mut s).unwrap().to, 4);
    let migrated = s.schema_hash().unwrap();
    let (_d2, v4) = fresh();
    assert_eq!(admin(&v4).schema_hash().unwrap(), migrated);
    assert_eq!(migrated, nbm_store::SCHEMA_V4_HASH);
    drop(s);
    open_store(&v1, &realm(), OpenMode::Admin).unwrap();
}

#[test]
fn v2_store_migrates_to_v3_keeping_its_rows() {
    let (_d, path) = fresh_at(2);
    let mut s = admin(&path);
    s.write_tx(|tx| {
        tx.execute(
            "INSERT INTO ceremonies VALUES (?1, 'authenticate', ?2, ?3, NULL, NULL, x'', 99)",
            rusqlite::params![
                [1u8; 32].as_slice(),
                [2u8; 32].as_slice(),
                [3u8; 32].as_slice()
            ],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    let real = nbm_store::compiled_migrations();
    let o = migrate_with(&mut s, real, 3, None).unwrap();
    assert_eq!((o.from, o.to), (2, 3));
    assert_eq!(s.schema_hash().unwrap(), nbm_store::SCHEMA_V3_HASH);
    drop(s);
    assert_eq!(user_version(&path), 3);
    let mut s = admin(&path);
    assert_eq!(s.write_tx(meta::get).unwrap().store_schema, 3);
    let n: i64 = s
        .write_tx(|tx| {
            Ok(tx
                .query_row("SELECT COUNT(*) FROM ceremonies", [], |r| r.get(0))
                .unwrap())
        })
        .unwrap();
    assert_eq!(n, 1);
}

/// A user's passkey rows: `(id, credential_id)`.
fn credential_rows(s: &mut nbm_store::Store) -> Vec<(i64, Vec<u8>)> {
    s.write_tx(|tx| {
        let mut st = tx
            .prepare("SELECT id, credential_id FROM credentials ORDER BY id")
            .unwrap();
        Ok(st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap())
    })
    .unwrap()
}

fn add_credential(s: &mut nbm_store::Store, id: Option<i64>, cred: u8) {
    s.write_tx(|tx| {
        tx.execute(
            "INSERT INTO credentials (id, user_id, credential_id, passkey, name, \
             backup_eligible, backup_state, counter, created_at, flagged_counter_regression) \
             VALUES (?1, 'usr_01jf0000000000000000000001', ?2, x'00', 'k', 0, 0, 0, 1, 0)",
            rusqlite::params![id, vec![cred]],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
}

#[test]
fn v3_store_migrates_to_v4_keeping_its_passkeys_and_never_reuses_a_row_id() {
    let (_d, path) = fresh_at(3);
    let mut s = admin(&path);
    s.write_tx(|tx| {
        tx.execute(
            "INSERT INTO users VALUES ('usr_01jf0000000000000000000001', ?1, 'A', 'active', 0, 1, 1)",
            [[9u8; 16].as_slice()],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    add_credential(&mut s, Some(3), 1);
    add_credential(&mut s, Some(7), 2);
    let before = credential_rows(&mut s);
    let o = migrate(&mut s).unwrap();
    assert_eq!((o.from, o.to), (3, 4));
    assert_eq!(s.schema_hash().unwrap(), nbm_store::SCHEMA_V4_HASH);
    assert_eq!(credential_rows(&mut s), before);
    // The highest row is removed; the next passkey still gets a row id never used before.
    s.write_tx(|tx| {
        tx.execute("DELETE FROM credentials WHERE id = 7", [])
            .unwrap();
        Ok(())
    })
    .unwrap();
    add_credential(&mut s, None, 3);
    let ids: Vec<i64> = credential_rows(&mut s)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(ids, [3, 8]);
}

fn real_v2_fault(_tx: &rusqlite::Transaction) -> Result<(), StoreError> {
    Err(StoreError::Migration("fault after user_version".into()))
}

#[test]
fn v2_migration_fault_leaves_v1() {
    let (_d, path) = fresh_v1();
    let mut s = admin(&path);
    let real = nbm_store::compiled_migrations();
    assert!(migrate_with(&mut s, real, 2, Some(real_v2_fault)).is_err());
    drop(s);
    assert_eq!(user_version(&path), 1);
    let s = open_store(&path, &realm(), OpenMode::Admin).unwrap();
    assert_eq!(s.schema_hash().unwrap(), nbm_store::SCHEMA_V1_HASH);
}

#[test]
fn newer_store_than_binary_fails_closed() {
    let (_d, path) = fresh();
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 5)
        .unwrap();
    assert!(matches!(
        open_store(&path, &realm(), OpenMode::Admin),
        Err(StoreError::TooNew(5))
    ));
}

fn fault(_tx: &rusqlite::Transaction) -> Result<(), StoreError> {
    Err(StoreError::Migration("fault after user_version".into()))
}

#[test]
fn fault_after_user_version_before_commit_rolls_back() {
    let (_d, path) = fresh_v1();
    let mut s = admin(&path);
    let list = [Migration {
        to: 2,
        name: "ok",
        expected_hash: v2_hash(),
        apply: ok_step,
    }];
    assert!(migrate_with(&mut s, &list, 2, Some(fault)).is_err());
    drop(s);
    assert_eq!(user_version(&path), 1);
    open_store(&path, &realm(), OpenMode::Admin).unwrap();
}

#[test]
fn wrong_expected_hash_rolls_back() {
    let (_d, path) = fresh_v1();
    let mut s = admin(&path);
    let list = [Migration {
        to: 2,
        name: "drift",
        expected_hash: [1; 32],
        apply: ok_step,
    }];
    let e = migrate_with(&mut s, &list, 2, None).unwrap_err();
    assert!(e.to_string().contains("drift"), "{e}");
    drop(s);
    assert_eq!(user_version(&path), 1);
    open_store(&path, &realm(), OpenMode::Admin).unwrap();
}

#[test]
fn gap_in_migrations_is_an_error() {
    let (_d, path) = fresh_v1();
    let mut s = admin(&path);
    // Store at v1, target v2, no step provided.
    let e = migrate_with(&mut s, &[], 2, None).unwrap_err();
    assert!(matches!(e, StoreError::Migration(_)), "{e:?}");
    assert_eq!(user_version(&path), 1);
}

#[test]
fn populated_v1_store_migrates_and_serves_v2_queries() {
    use nbm_store::enrolments::{self, NewEnrolment};
    use nbm_types::{ClientId, InviteId};
    let (_d, path) = fresh_v1();
    let mut s = admin(&path);
    s.write_tx(|tx| {
        tx.execute(
            "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, created_by, \
             created_at, expires_at) VALUES ('inv_01jf0000000000000000000001', ?1, '[]', 0, 'x', 1, 9000)",
            [[1u8; 32].as_slice()],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO codes VALUES (?1, 'cl_01jf0000000000000000000002', 'https://app.example.com/cb', 'c', NULL, 'openid', ?2, '01jf1000000000000000000001', 1, '[]', 9999)",
            rusqlite::params![[2u8; 32].as_slice(), [3u8; 32].as_slice()],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    assert_eq!(migrate(&mut s).unwrap().to, nbm_store::STORE_SCHEMA);
    s.write_tx(|tx| {
        let e = NewEnrolment {
            invite_id: InviteId::parse("inv_01jf0000000000000000000002").unwrap(),
            token_hash: [4; 32],
            client_id: ClientId::parse("cl_01jf0000000000000000000002").unwrap(),
            roles: vec![],
            name_hint: None,
            created_at: 10,
            expires_at: 600,
        };
        enrolments::insert(tx, &e)?;
        assert_eq!(enrolments::live_count(tx, 20, &[e.client_id])?, 1);
        // The pre-migration invite stays an ordinary, redeemable member invite.
        assert_eq!(nbm_store::members::pending_invites(tx, 20)?.len(), 1);
        let code = nbm_store::codes::take(tx, &[2; 32], 20, None)?.unwrap();
        assert_eq!(code.enrolment, None);
        Ok(())
    })
    .unwrap();
}
