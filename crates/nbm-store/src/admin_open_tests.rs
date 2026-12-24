//! Admin opens, builds and switches stores only where nobody else can place files beside
//! them, and reads only the schema it hashed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
use crate::hot_journal::tests::{place_journal, super_journal_for};
use crate::open::sidecar;
use crate::to_wal::switch_copy;
use crate::{create_store, open_store, OpenMode, StoreError};
use nbm_types::RealmId;
use rusqlite::Connection;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const ID: &str = "rlm_01jf0000000000000000000000";

fn id() -> RealmId {
    RealmId::parse(ID).unwrap()
}

/// A store in a fresh private directory, and that directory.
fn store() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(d.path()).unwrap();
    let path = dir.join(format!("{ID}.sqlite"));
    create_store(&path, &id(), [7; 32]).unwrap();
    (d, dir, path)
}

fn chmod(p: &Path, mode: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

fn to_rollback_mode(path: &Path) {
    let c = Connection::open(path).unwrap();
    let mode: String = c
        .pragma_update_and_check(None, "journal_mode", "DELETE", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
}

#[test]
fn switch_copy_refuses_a_directory_others_can_add_files_to() {
    let (_d, dir, path) = store();
    to_rollback_mode(&path);
    let target = super_journal_for(&path, &dir);
    place_journal(&path, &target);
    chmod(&dir, 0o1770);
    let r = switch_copy(&path, &id());
    chmod(&dir, 0o700);
    assert!(matches!(r, Err(StoreError::Io { .. })), "{r:?}");
    assert!(target.exists() && sidecar(&path, "-journal").exists());
}

#[test]
fn switch_copy_refuses_a_journal_beside_the_copy() {
    let (_d, dir, path) = store();
    to_rollback_mode(&path);
    let target = super_journal_for(&path, &dir);
    place_journal(&path, &target);
    let r = switch_copy(&path, &id());
    assert!(matches!(r, Err(StoreError::Tampered(_))), "{r:?}");
    assert!(target.exists() && sidecar(&path, "-journal").exists());
}

#[test]
fn a_store_is_built_only_where_nobody_else_can_add_files() {
    let d = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(d.path()).unwrap();
    chmod(&dir, 0o3770);
    let path = dir.join(format!("{ID}.sqlite"));
    let r = create_store(&path, &id(), [7; 32]);
    chmod(&dir, 0o700);
    assert!(matches!(r, Err(StoreError::Io { .. })), "{r:?}");
    assert!(!path.exists());
}

#[test]
fn an_admin_open_refuses_a_shared_directory_without_the_sticky_bit() {
    let (_d, dir, path) = store();
    chmod(&dir, 0o2770);
    let r = open_store(&path, &id(), OpenMode::Admin);
    chmod(&dir, 0o3770);
    let e = r.unwrap_err();
    assert!(e.to_string().contains("sticky"), "{e}");
    open_store(&path, &id(), OpenMode::Admin).unwrap();
}

#[test]
fn a_file_swapped_in_before_the_connection_opened_is_never_read() {
    // The store's name changes hands between the checks and the connection (admin's own
    // rename or unlink of a store, then another file and a hot journal at the names). The
    // connection lands on the new file; it must not read it, so the journal is not played
    // back.
    let (_d, dir, path) = store();
    let target = super_journal_for(&path, &dir);
    let (p, t) = (path.clone(), target.clone());
    crate::open::BEFORE_CONNECT.with(|h| {
        *h.borrow_mut() = Some(Box::new(move |_: &Path| {
            let copy = p.with_extension("copy");
            fs::copy(&p, &copy).unwrap();
            fs::rename(&copy, &p).unwrap();
            let _ = fs::remove_file(sidecar(&p, "-journal"));
            place_journal(&p, &t);
        }));
    });
    let r = open_store(&path, &id(), OpenMode::Admin);
    assert!(matches!(r, Err(StoreError::Tampered(_))), "{r:?}");
    assert!(target.exists() && sidecar(&path, "-journal").exists());
}

#[test]
fn an_admin_open_makes_a_missing_placeholder_and_replaces_a_planted_journal() {
    // A store put back by a restore, or one from a release that had no placeholder, has
    // none: the open makes it. A journal someone else put there is replaced unread.
    let (_d, dir, path) = store();
    let j = sidecar(&path, "-journal");
    assert!(!j.exists());
    drop(open_store(&path, &id(), OpenMode::Admin).unwrap());
    assert!(j.exists());
    fs::remove_file(&j).unwrap();
    drop(open_store(&path, &id(), OpenMode::Admin).unwrap());
    assert!(j.exists());
    fs::remove_file(&j).unwrap();
    let target = super_journal_for(&path, &dir);
    place_journal(&path, &target);
    assert!(matches!(
        open_store(&path, &id(), OpenMode::Front),
        Err(StoreError::Tampered(_))
    ));
    drop(open_store(&path, &id(), OpenMode::Admin).unwrap());
    assert!(target.exists());
    assert_eq!(fs::metadata(&j).unwrap().len(), 0);
    drop(open_store(&path, &id(), OpenMode::Front).unwrap());
}

#[test]
fn a_trigger_parsed_before_its_row_went_away_never_runs_in_an_admin_transaction() {
    let (_d, _dir, path) = store();
    let mut admin = open_store(&path, &id(), OpenMode::Admin).unwrap();
    let other = Connection::open(&path).unwrap();
    other
        .execute_batch(
            "INSERT INTO deny_jti (jti, expires_at) VALUES ('kept', 1);
             CREATE TRIGGER t AFTER UPDATE ON config_copy BEGIN DELETE FROM deny_jti; END;",
        )
        .unwrap();
    // Admin's connection loads the schema with the trigger in it...
    assert!(admin.schema_hash().is_ok());
    // ...then the row goes, leaving the schema cookie as it was.
    other
        .execute_batch(
            "PRAGMA writable_schema = ON;
             DELETE FROM sqlite_master WHERE type = 'trigger';
             PRAGMA writable_schema = OFF;",
        )
        .unwrap();
    admin
        .write_tx(|tx| {
            tx.execute("UPDATE config_copy SET revision = revision", [])
                .map_err(|e| StoreError::sqlite(tx, e))
        })
        .unwrap();
    let kept: i64 = other
        .query_row("SELECT count(*) FROM deny_jti", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kept, 1);
}

#[test]
fn meta_is_read_at_most_two_rows_deep() {
    let (_d, _dir, path) = store();
    let other = Connection::open(&path).unwrap();
    let long = "x".repeat(2 << 20);
    other
        .execute_batch("PRAGMA ignore_check_constraints = ON")
        .unwrap();
    for (singleton, realm) in [(2, ID), (3, long.as_str())] {
        other
            .execute(
                "INSERT INTO meta (singleton, realm_id, data_generation, journal_head_seq, \
                 journal_head_hash, store_schema, rate_salt) \
                 VALUES (?1, ?2, zeroblob(32), 0, zeroblob(32), 4, zeroblob(32))",
                rusqlite::params![singleton, realm],
            )
            .unwrap();
    }
    let e = open_store(&path, &id(), OpenMode::Admin).unwrap_err();
    assert!(
        matches!(&e, StoreError::Tampered(m) if m.contains("exactly one row")),
        "{e:?}"
    );
}

#[test]
fn a_fifo_made_at_the_shm_name_after_the_first_checks_is_refused_unopened() {
    // Nobody may write the FIFO, so SQLite's read-write open of it fails and its read-only
    // retry would wait for a writer: the open must refuse it before the first read.
    let (_d, _dir, path) = store();
    let (tx, rx) = std::sync::mpsc::channel();
    let p = path.clone();
    std::thread::spawn(move || {
        crate::open::BEFORE_CONNECT.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |at: &Path| {
                let shm = sidecar(at, "-shm");
                let _ = fs::remove_file(&shm);
                let made = std::process::Command::new("mkfifo")
                    .args(["-m", "0440"])
                    .arg(&shm)
                    .status()
                    .unwrap();
                assert!(made.success());
            }));
        });
        let r = open_store(&p, &id(), OpenMode::Admin).map(drop);
        let _ = tx.send(r);
    });
    let r = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the open must not wait on the FIFO");
    assert!(
        matches!(&r, Err(StoreError::Tampered(m)) if m.contains("not a regular file")),
        "{r:?}"
    );
}
