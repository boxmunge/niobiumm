#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod common;
use common::*;
use nbm_store::{create_store, meta, open_store, outbox, Head, OpenMode, StoreError};
use rusqlite::Connection;

fn raw(path: &std::path::Path) -> Connection {
    Connection::open(path).unwrap()
}

#[test]
fn create_then_open_both_modes() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    let m = s.write_tx(meta::get).unwrap();
    assert_eq!(m.realm_id, REALM);
    assert_eq!(m.data_generation, [7u8; 32]);
    assert_eq!(m.store_schema, nbm_store::STORE_SCHEMA);
    assert_eq!(
        m.journal_head,
        Head {
            seq: 0,
            hash: [0; 32]
        }
    );
    assert!(m.attested_head.is_none() && m.restore_epoch.is_none());
    assert_ne!(m.rate_salt, [0u8; 32]);
    open_store(&path, &realm(), OpenMode::Front).unwrap();
    let mode = std::fs::metadata(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(mode.permissions().mode() & 0o777, 0o660);
}

#[test]
fn create_refuses_existing_file() {
    let (_d, path) = fresh();
    assert!(matches!(
        nbm_store::create_store(&path, &realm(), [1; 32]),
        Err(StoreError::Io { .. })
    ));
}

#[test]
fn admin_open_refuses_symlink() {
    let (d, path) = fresh();
    let link = d.path().join("link.sqlite");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(matches!(
        open_store(&link, &realm(), OpenMode::Admin),
        Err(StoreError::Tampered(_))
    ));
}

#[test]
fn admin_open_refuses_symlinked_wal() {
    let (d, path) = fresh();
    let target = d.path().join("elsewhere");
    std::fs::write(&target, b"").unwrap();
    let mut wal = path.clone().into_os_string();
    wal.push("-wal");
    std::os::unix::fs::symlink(&target, &wal).unwrap();
    assert!(matches!(
        open_store(&path, &realm(), OpenMode::Admin),
        Err(StoreError::Tampered(_))
    ));
}

#[test]
fn stray_trigger_detected_as_tampered() {
    let (_d, path) = fresh();
    raw(&path)
        .execute_batch("CREATE TRIGGER evil AFTER INSERT ON users BEGIN DELETE FROM sessions; END;")
        .unwrap();
    assert!(matches!(
        open_store(&path, &realm(), OpenMode::Admin),
        Err(StoreError::Tampered(_))
    ));
}

#[test]
fn stray_view_detected() {
    let (_d, path) = fresh();
    raw(&path)
        .execute_batch("CREATE VIEW v AS SELECT 1;")
        .unwrap();
    assert!(matches!(
        open_store(&path, &realm(), OpenMode::Admin),
        Err(StoreError::Tampered(_))
    ));
}

#[test]
fn stray_index_and_column_detected() {
    let (_d, path) = fresh();
    raw(&path)
        .execute_batch("CREATE INDEX evil ON users(display_name);")
        .unwrap();
    assert!(matches!(
        open_store(&path, &realm(), OpenMode::Admin),
        Err(StoreError::Tampered(_))
    ));
    let (_d, path) = fresh();
    raw(&path)
        .execute_batch("ALTER TABLE users ADD COLUMN x TEXT;")
        .unwrap();
    assert!(matches!(
        open_store(&path, &realm(), OpenMode::Admin),
        Err(StoreError::Tampered(_))
    ));
}

#[test]
fn schema_change_inside_write_tx_detected() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    raw(&path)
        .execute_batch("CREATE TRIGGER evil AFTER INSERT ON users BEGIN DELETE FROM sessions; END;")
        .unwrap();
    let r = s.write_tx(|_| Ok(()));
    assert!(matches!(r, Err(StoreError::Tampered(_))), "{r:?}");
}

#[test]
fn unchanged_schema_write_tx_ok_and_front_has_no_policy() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    s.write_tx(|_| Ok(())).unwrap();
    raw(&path)
        .execute_batch("CREATE VIEW v AS SELECT 1;")
        .unwrap();
    // Front mode applies no tamper policy.
    let mut f = open_store(&path, &realm(), OpenMode::Front).unwrap();
    f.write_tx(|_| Ok(())).unwrap();
}

#[test]
fn wrong_realm_id_detected() {
    let (_d, path) = fresh();
    let other = nbm_types::RealmId::parse(OTHER).unwrap();
    assert!(matches!(
        open_store(&path, &other, OpenMode::Admin),
        Err(StoreError::Tampered(_))
    ));
}

#[test]
fn store_too_new_detected() {
    let (_d, path) = fresh();
    raw(&path).pragma_update(None, "user_version", 5).unwrap();
    assert!(matches!(
        open_store(&path, &realm(), OpenMode::Admin),
        Err(StoreError::TooNew(5))
    ));
}

#[test]
fn not_a_database_is_tampered() {
    let (_d, path) = fresh();
    std::fs::write(&path, vec![0x41u8; 4096]).unwrap();
    assert!(matches!(
        open_store(&path, &realm(), OpenMode::Admin),
        Err(StoreError::Tampered(_))
    ));
}

#[test]
fn trusted_schema_off_and_defensive_on() {
    let (_d, path) = fresh();
    for mode in [OpenMode::Admin, OpenMode::Front] {
        let s = open_store(&path, &realm(), mode).unwrap();
        let q = |p: &str| -> i64 { s.pragma_i64(p).unwrap() };
        assert_eq!(q("trusted_schema"), 0);
        assert_eq!(q("cell_size_check"), 1);
        assert_eq!(q("foreign_keys"), 1);
        assert_eq!(q("synchronous"), 2);
        // Admin waits for the write lock with its own busy handler instead (open.rs).
        let busy = if matches!(mode, OpenMode::Front) {
            5000
        } else {
            0
        };
        assert_eq!(q("busy_timeout"), busy);
        assert_eq!(q("cache_size"), 64);
        assert_eq!(q("temp_store"), 2);
        assert_eq!(s.pragma_text("journal_mode").unwrap(), "wal");
        assert!(s.defensive().unwrap());
    }
}

#[test]
fn journal_head_and_outbox_roundtrip() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    let head = Head {
        seq: 9,
        hash: [3; 32],
    };
    s.write_tx(|tx| meta::set_journal_head(tx, head)).unwrap();
    let (m, ids) = s
        .write_tx(|tx| {
            let a = outbox::stage(tx, b"{\"a\":1}")?;
            let b = outbox::stage(tx, b"{\"b\":2}")?;
            Ok((meta::get(tx)?, (a, b)))
        })
        .unwrap();
    assert_eq!(m.journal_head, head);
    assert!(ids.0 < ids.1);
    let rows = s.write_tx(|tx| outbox::read(tx, 1)).unwrap();
    assert_eq!(rows, vec![(ids.0, b"{\"a\":1}".to_vec())]);
    s.write_tx(|tx| outbox::delete(tx, &[ids.0])).unwrap();
    let rows = s.write_tx(|tx| outbox::read(tx, 10)).unwrap();
    assert_eq!(rows, vec![(ids.1, b"{\"b\":2}".to_vec())]);
}

#[test]
fn error_converts_to_nbm_error_naming_path() {
    let (d, _) = fresh();
    let missing = d.path().join("nope.sqlite");
    let e = open_store(&missing, &realm(), OpenMode::Admin).unwrap_err();
    let t: nbm_types::NbmError = e.into();
    assert_eq!(t.code, nbm_types::ErrorCode::Internal);
    assert!(t.message.contains("nope.sqlite"), "{}", t.message);
    let t: nbm_types::NbmError = StoreError::Tampered("x".into()).into();
    assert_eq!(t.code, nbm_types::ErrorCode::RealmNotReady);
}

#[tokio::test]
async fn pool_runs_closures() {
    let pool = nbm_store::Pool::new();
    assert_eq!(pool.run(|| 21 * 2).await, 42);
}

#[test]
fn symlinked_parent_dir_gives_actionable_error() {
    let (d, _) = fresh();
    let real = d.path().join("real");
    std::fs::create_dir(&real).unwrap();
    create_store(&real.join("s.sqlite"), &realm(), [1; 32]).unwrap();
    let link = d.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let e = open_store(&link.join("s.sqlite"), &realm(), OpenMode::Admin).unwrap_err();
    assert!(matches!(e, StoreError::SymlinkedPath(_)), "{e:?}");
    let t: nbm_types::NbmError = e.into();
    assert!(t.fix.contains("canonical --root"), "{}", t.fix);
}

#[test]
fn symlinked_wal_created_after_create_is_tampered() {
    let (d, path) = fresh();
    let target = d.path().join("elsewhere");
    std::fs::write(&target, b"").unwrap();
    std::os::unix::fs::symlink(&target, d.path().join("store.sqlite-wal")).unwrap();
    assert!(matches!(
        open_store(&path, &realm(), OpenMode::Admin),
        Err(StoreError::Tampered(_))
    ));
}

#[test]
fn too_new_fix_text_is_contract_wording() {
    let t: nbm_types::NbmError = StoreError::TooNew(2).into();
    assert_eq!(
        t.fix,
        "Upgrade the identity service, or restore a snapshot taken by this version."
    );
}

#[test]
fn schema_edit_with_restored_schema_version_detected() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    s.write_tx(|_| Ok(())).unwrap();
    let c = raw(&path);
    let sv: i64 = c
        .pragma_query_value(None, "schema_version", |r| r.get(0))
        .unwrap();
    c.execute_batch("CREATE TRIGGER evil AFTER INSERT ON users BEGIN DELETE FROM sessions; END;")
        .unwrap();
    c.pragma_update(None, "schema_version", sv).unwrap();
    let after: i64 = c
        .pragma_query_value(None, "schema_version", |r| r.get(0))
        .unwrap();
    assert_eq!(after, sv);
    let r = s.write_tx(|_| Ok(()));
    assert!(matches!(r, Err(StoreError::Tampered(_))), "{r:?}");
}

#[test]
fn oversized_outbox_row_errors_for_admin() {
    let (_d, path) = fresh();
    let c = raw(&path);
    c.execute(
        "INSERT INTO journal_outbox (event_json) VALUES (zeroblob(2097152))",
        [],
    )
    .unwrap();
    drop(c);
    let mut s = admin(&path);
    let r = s.write_tx(|tx| outbox::read(tx, 10));
    assert!(matches!(r, Err(StoreError::Sqlite { .. })), "{r:?}");
}

/// Every file in the store's directory, with its bytes, but what an Admin open makes beside
/// the store: admin's empty placeholder journal, an empty `-wal` and the `-shm` index.
fn dir_bytes(dir: &std::path::Path) -> Vec<(std::ffi::OsString, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter(|e| {
            let e = e.as_ref().unwrap();
            let name = e.file_name().to_string_lossy().into_owned();
            let empty = e.metadata().unwrap().len() == 0;
            !(name.ends_with("-shm")
                || (empty && (name.ends_with("-journal") || name.ends_with("-wal"))))
        })
        .map(|e| {
            let e = e.unwrap();
            (e.file_name(), std::fs::read(e.path()).unwrap())
        })
        .collect();
    v.sort();
    v
}

#[test]
fn store_one_version_newer_is_refused_and_left_byte_identical() {
    let (d, path) = fresh();
    let newer = i64::from(nbm_store::STORE_SCHEMA) + 1;
    {
        let c = raw(&path);
        c.pragma_update(None, "user_version", newer).unwrap();
        c.execute("UPDATE meta SET store_schema = ?1", [newer])
            .unwrap();
    }
    let before = dir_bytes(d.path());
    assert_eq!(before.len(), 1, "only the store file is on disk");
    let refused = open_store(&path, &realm(), OpenMode::Admin);
    assert!(matches!(refused, Err(StoreError::TooNew(v)) if i64::from(v) == newer));
    drop(refused);
    // Front opens without the tamper policy; its meta read is where it refuses. Opening and
    // dropping must not change the file either.
    drop(open_store(&path, &realm(), OpenMode::Front).unwrap());
    assert_eq!(dir_bytes(d.path()), before);
}

/// A journal SQLite would treat as hot: a valid header and no page records.
fn place_journal(path: &std::path::Path) -> std::path::PathBuf {
    let mut j = vec![0u8; 512];
    j[..8].copy_from_slice(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
    j[16..20].copy_from_slice(&1u32.to_be_bytes());
    j[20..24].copy_from_slice(&512u32.to_be_bytes());
    j[24..28].copy_from_slice(&4096u32.to_be_bytes());
    let mut p = path.as_os_str().to_os_string();
    p.push("-journal");
    std::fs::write(&p, j).unwrap();
    p.into()
}

#[test]
fn rollback_journal_beside_the_store_is_never_played_back() {
    // Front refuses it; admin replaces it with its own empty placeholder, unread.
    let (_d, path) = fresh();
    let before = std::fs::read(&path).unwrap();
    let journal = place_journal(&path);
    let r = open_store(&path, &realm(), OpenMode::Front);
    assert!(matches!(r, Err(StoreError::Tampered(_))), "{r:?}");
    assert!(std::fs::metadata(&journal).unwrap().len() > 0);
    drop(open_store(&path, &realm(), OpenMode::Admin).unwrap());
    assert_eq!(std::fs::metadata(&journal).unwrap().len(), 0);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop(open_store(&path, &realm(), OpenMode::Front).unwrap());
}

#[test]
fn store_not_in_wal_mode_is_refused_and_left_byte_identical() {
    let (d, path) = fresh();
    {
        let c = raw(&path);
        let m: String = c
            .pragma_update_and_check(None, "journal_mode", "DELETE", |r| r.get(0))
            .unwrap();
        assert_eq!(m, "delete");
    }
    let before = dir_bytes(d.path());
    assert_eq!(before.len(), 1, "only the store file is on disk");
    let r = open_store(&path, &realm(), OpenMode::Admin);
    assert!(matches!(r, Err(StoreError::NotWal(_))), "{r:?}");
    drop(r);
    assert_eq!(dir_bytes(d.path()), before);
}
