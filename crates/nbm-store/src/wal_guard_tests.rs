#![allow(clippy::unwrap_used)]
use super::*;
use crate::{create_store, meta, open_store, OpenMode};
use nbm_types::RealmId;
use std::fs;
use std::path::PathBuf;

const ID: &str = "rlm_01jf0000000000000000000000";

fn id() -> RealmId {
    RealmId::parse(ID).unwrap()
}

fn new_store(dir: &Path, gen: [u8; 32]) -> PathBuf {
    let path = fs::canonicalize(dir).unwrap().join(format!("{ID}.sqlite"));
    create_store(&path, &id(), gen).unwrap();
    path
}

/// Commits a change that stays in the `-wal`, then stops as a crash would: the connection
/// is leaked, so nothing is checkpointed on close.
fn crash_with_frames(store: Store) {
    store
        .conn()
        .execute_batch("PRAGMA wal_autocheckpoint = 0; UPDATE meta SET journal_head_seq = 1;")
        .unwrap();
    std::mem::forget(store);
}

fn wal_len(path: &Path) -> u64 {
    fs::metadata(sidecar(path, "-wal")).map_or(0, |m| m.len())
}

#[test]
fn a_wal_with_frames_beside_a_put_back_store_is_refused() {
    let old = tempfile::tempdir().unwrap();
    let old_path = new_store(old.path(), [1; 32]);
    crash_with_frames(open_store(&old_path, &id(), OpenMode::Admin).unwrap());
    assert!(wal_len(&old_path) > 0);
    // The put-back snapshot takes the old store's place; the old -wal stays.
    let snap = tempfile::tempdir().unwrap();
    let snap_path = new_store(snap.path(), [2; 32]);
    fs::copy(&snap_path, &old_path).unwrap();
    let e = refuse_foreign_wal(&old_path, &id(), Some([1; 32])).unwrap_err();
    assert!(
        matches!(&e, StoreError::Tampered(m) if m.contains("-wal")),
        "{e}"
    );
    // Without the -wal the put-back is an ordinary restore.
    fs::remove_file(sidecar(&old_path, "-wal")).unwrap();
    let _ = fs::remove_file(sidecar(&old_path, "-shm"));
    refuse_foreign_wal(&old_path, &id(), Some([1; 32])).unwrap();
    assert_eq!(main_file_generation(&old_path, &id()).unwrap(), [2; 32]);
}

#[test]
fn a_store_that_crashed_after_a_new_generation_was_checkpointed_opens() {
    let d = tempfile::tempdir().unwrap();
    let path = new_store(d.path(), [1; 32]);
    let mut store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    store
        .write_tx(|tx| meta::set_snapshot_identity(tx, [3; 32], None))
        .unwrap();
    store.checkpoint_truncate().unwrap();
    assert_eq!(wal_len(&path), 0);
    crash_with_frames(store);
    assert!(wal_len(&path) > 0);
    assert_eq!(main_file_generation(&path, &id()).unwrap(), [3; 32]);
    refuse_foreign_wal(&path, &id(), Some([3; 32])).unwrap();
    let reopened = open_store(&path, &id(), OpenMode::Admin).unwrap();
    let m = reopened.read_tx(meta::get).unwrap();
    assert_eq!((m.data_generation, m.journal_head.seq), ([3; 32], 1));
}

#[test]
fn without_the_checkpoint_the_main_file_still_holds_the_old_generation() {
    let d = tempfile::tempdir().unwrap();
    let path = new_store(d.path(), [1; 32]);
    let mut store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    store
        .conn()
        .execute_batch("PRAGMA wal_autocheckpoint = 0;")
        .unwrap();
    store
        .write_tx(|tx| meta::set_snapshot_identity(tx, [3; 32], None))
        .unwrap();
    std::mem::forget(store);
    assert_eq!(main_file_generation(&path, &id()).unwrap(), [1; 32]);
}

#[test]
fn an_absent_or_empty_wal_holds_nothing() {
    let d = tempfile::tempdir().unwrap();
    let path = new_store(d.path(), [1; 32]);
    refuse_foreign_wal(&path, &id(), None).unwrap();
    fs::write(sidecar(&path, "-wal"), b"").unwrap();
    refuse_foreign_wal(&path, &id(), Some([9; 32])).unwrap();
}

/// Overwrites every page after the first, where the tables live, as a read torn by a
/// concurrent checkpoint could see them.
fn tear_pages(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    bytes.iter_mut().skip(4096).for_each(|b| *b = 0xA5);
    fs::write(path, bytes).unwrap();
}

#[test]
fn an_unreadable_main_file_is_a_read_error_not_a_mismatch() {
    let d = tempfile::tempdir().unwrap();
    let path = new_store(d.path(), [1; 32]);
    tear_pages(&path);
    // A read error, not a SQLite verdict: front would take "malformed" for a finding.
    let e = main_file_generation(&path, &id()).unwrap_err();
    assert!(
        matches!(&e, StoreError::Io { source, .. } if source.kind() == std::io::ErrorKind::Other),
        "{e}"
    );
    fs::write(sidecar(&path, "-wal"), b"frames").unwrap();
    let e = refuse_foreign_wal(&path, &id(), Some([1; 32])).unwrap_err();
    assert!(!matches!(e, StoreError::Tampered(_)), "{e}");
}

/// A main file that reads as torn for a moment, as it does while `front` checkpoints, is
/// read again until it settles: the read waits the moment out rather than failing.
#[test]
fn a_main_file_torn_for_a_moment_is_read_once_it_settles() {
    let d = tempfile::tempdir().unwrap();
    let path = new_store(d.path(), [1; 32]);
    let whole = d.path().join("whole");
    fs::copy(&path, &whole).unwrap();
    tear_pages(&path);
    let settle = {
        let (whole, path) = (whole.clone(), path.clone());
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            fs::rename(&whole, &path).unwrap();
        })
    };
    let read = main_file_generation(&path, &id());
    settle.join().unwrap();
    assert_eq!(read.unwrap(), [1; 32]);
}

#[test]
fn a_main_file_generation_of_the_wrong_length_is_a_mismatch() {
    let d = tempfile::tempdir().unwrap();
    let path = new_store(d.path(), [1; 32]);
    let c = Connection::open(&path).unwrap();
    c.execute_batch(
        "PRAGMA ignore_check_constraints = ON; UPDATE meta SET data_generation = x'0102';",
    )
    .unwrap();
    drop(c);
    let e = main_file_generation(&path, &id()).unwrap_err();
    assert!(matches!(e, StoreError::Tampered(_)), "{e}");
}

#[test]
fn the_main_file_is_read_with_views_off_and_its_schema_checked() {
    let d = tempfile::tempdir().unwrap();
    let path = new_store(d.path(), [1; 32]);
    let c = Connection::open(&path).unwrap();
    c.execute_batch(
        "ALTER TABLE meta RENAME TO meta_old; \
         CREATE VIEW meta AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) \
         SELECT zeroblob(32) AS data_generation FROM n;",
    )
    .unwrap();
    drop(c);
    // A schema that stays changed on an unchanged file is a finding, not a read error.
    let e = main_file_generation(&path, &id()).unwrap_err();
    assert!(
        matches!(&e, StoreError::Tampered(m) if m.contains("schema check failed")),
        "{e}"
    );
}

/// A schema check that fails while the file keeps changing (as during a checkpoint) is a
/// read error, read again later, never a finding.
#[test]
fn a_schema_check_failing_on_a_changing_file_is_a_read_error() {
    let d = tempfile::tempdir().unwrap();
    let path = new_store(d.path(), [1; 32]);
    let c = Connection::open(&path).unwrap();
    c.execute_batch("CREATE TABLE extra (x);").unwrap();
    drop(c);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let toucher = {
        let (stop, path) = (stop.clone(), path.clone());
        std::thread::spawn(move || {
            use std::os::unix::fs::PermissionsExt;
            let mut mode = 0o640;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                mode ^= 0o004;
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        })
    };
    let e = main_file_generation(&path, &id()).unwrap_err();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    toucher.join().unwrap();
    assert!(
        matches!(&e, StoreError::Io { .. }) && e.to_string().contains("schema check failed"),
        "{e}"
    );
}

/// An open that keeps the `-wal` leaves its frames and the main file as they were even when
/// the store fails its checks (here a table the schema doesn't have, held in the `-wal`).
#[test]
fn an_open_keeping_the_wal_that_fails_its_checks_leaves_both_files_as_they_were() {
    let d = tempfile::tempdir().unwrap();
    let path = new_store(d.path(), [1; 32]);
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        )
        .unwrap();
        c.execute_batch("PRAGMA wal_autocheckpoint = 0; CREATE TABLE extra (x);")
            .unwrap();
    }
    let (main, wal) = (
        fs::read(&path).unwrap(),
        fs::read(sidecar(&path, "-wal")).unwrap(),
    );
    assert!(!wal.is_empty());
    let e = crate::open_store(&path, &id(), crate::OpenMode::Admin)
        .err()
        .unwrap();
    assert!(matches!(e, StoreError::Tampered(_)), "{e}");
    assert!(fs::read(&path).unwrap() == main, "main file unchanged");
    assert!(
        fs::read(sidecar(&path, "-wal")).unwrap() == wal,
        "-wal unchanged"
    );
}
