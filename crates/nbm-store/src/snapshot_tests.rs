#![allow(clippy::unwrap_used)]
use super::*;
use crate::{create_store, open_store, within, OpenMode};
use nbm_types::RealmId;
use std::path::PathBuf;
use std::time::Duration;

const ID: &str = "rlm_01jf0000000000000000000000";

fn id() -> RealmId {
    RealmId::parse(ID).unwrap()
}

/// A store of about `pages` pages of member rows, and the directory it is in.
fn store_of(pages: usize) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let path = fs::canonicalize(d.path())
        .unwrap()
        .join(format!("{ID}.sqlite"));
    create_store(&path, &id(), [1; 32]).unwrap();
    let c = Connection::open(&path).unwrap();
    let tx = c.unchecked_transaction().unwrap();
    for n in 0..pages.saturating_mul(3) {
        tx.execute(
            "INSERT INTO users VALUES (?1, ?2, ?3, 'active', 0, 1, 1)",
            rusqlite::params![
                format!("u{n}"),
                u128::try_from(n).unwrap().to_be_bytes().to_vec(),
                "n".repeat(1200)
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    drop(c);
    (d, path)
}

fn pause_steps(by: Duration) {
    STEP_PAUSE.with(|p| p.set(by));
}

/// A copy slowed to many seconds still finishes while another connection keeps writing:
/// the source's read transaction is held, so the writes never restart it.
#[test]
fn a_slowed_copy_finishes_while_the_store_is_written() {
    let (_d, path) = store_of(2_000);
    let store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let (path, stop) = (path.clone(), std::sync::Arc::clone(&stop));
        std::thread::spawn(move || {
            let c = Connection::open(&path).unwrap();
            c.busy_timeout(Duration::from_secs(5)).unwrap();
            let mut writes = 0u32;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                c.execute("UPDATE config_copy SET written_at = written_at + 1", [])
                    .unwrap();
                writes = writes.saturating_add(1);
                std::thread::sleep(Duration::from_millis(5));
            }
            writes
        })
    };
    pause_steps(Duration::from_millis(40));
    let dest = path.with_file_name("snap.sqlite");
    let made = within(Duration::from_secs(60), || {
        write_snapshot(&store, &dest, [2; 32], None)
    });
    pause_steps(Duration::ZERO);
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(writer.join().unwrap() > 20);
    made.unwrap();
    open_store(&dest, &id(), OpenMode::Admin).unwrap();
}

/// A copy still running when the call's budget ends is stopped and refused as one to retry,
/// with nothing kept.
#[test]
fn a_copy_past_its_budget_is_refused_to_retry() {
    let (_d, path) = store_of(2_000);
    let store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    pause_steps(Duration::from_millis(50));
    let dest = path.with_file_name("snap.sqlite");
    let started = std::time::Instant::now();
    let made = within(Duration::from_millis(200), || {
        write_snapshot(&store, &dest, [2; 32], None)
    });
    pause_steps(Duration::ZERO);
    assert!(
        matches!(&made, Err(StoreError::Refused(e)) if e.code == ErrorCode::StoreSettling),
        "{made:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!dest.exists());
}

/// Rows written once the copy's store is fixed are not in the copy, and the copy reports its
/// size.
#[test]
fn rows_written_after_the_copy_is_fixed_are_not_copied() {
    let (_d, path) = store_of(50);
    let store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    let count = |p: &Path| -> i64 {
        Connection::open(p)
            .unwrap()
            .query_row("SELECT count(*) FROM users", [], |r| r.get(0))
            .unwrap()
    };
    let before = count(&path);
    let writer = path.clone();
    let mut fixed = move || {
        Connection::open(&writer)
            .unwrap()
            .execute(
                "INSERT INTO users VALUES ('late', x'ffffffffffffffffffffffffffffffff', 'n', 'active', 0, 1, 1)",
                [],
            )
            .unwrap();
    };
    let mut hooks = CopyHooks {
        on_fixed: Some(&mut fixed),
        ..CopyHooks::default()
    };
    let dest = path.with_file_name("snap.sqlite");
    let made = write_snapshot_with(&store, &dest, [2; 32], None, &mut hooks).unwrap();
    assert_eq!(count(&path), before + 1);
    assert_eq!(count(&dest), before);
    assert_eq!(made.bytes, hooks.progress.bytes());
    assert_eq!(hooks.progress.copied, hooks.progress.pages);
    assert!(made.bytes > 0);
}

/// A copy its caller stops is refused as one to retry, with nothing kept.
#[test]
fn a_copy_its_caller_stops_keeps_nothing() {
    let (_d, path) = store_of(2_000);
    let store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    let stop = || true;
    let mut hooks = CopyHooks {
        stop: Some(&stop),
        ..CopyHooks::default()
    };
    let dest = path.with_file_name("snap.sqlite");
    let made = write_snapshot_with(&store, &dest, [2; 32], None, &mut hooks);
    assert!(
        matches!(&made, Err(StoreError::Refused(e)) if e.code == ErrorCode::StoreSettling),
        "{made:?}"
    );
    assert!(hooks.progress.copied < hooks.progress.pages);
    assert!(!dest.exists());
}

/// The copy's connection has admin's settings: a `meta` value past admin's length limit is
/// refused, not read whole.
#[test]
fn the_copy_reads_no_value_past_admins_length_limit() {
    let (_d, path) = store_of(1);
    let store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;              UPDATE meta SET rate_salt = zeroblob(2 * 1024 * 1024);",
        )
        .unwrap();
    let dest = path.with_file_name("snap.sqlite");
    let e = write_snapshot(&store, &dest, [2; 32], None).unwrap_err();
    let too_big = matches!(&e, StoreError::Sqlite { source, .. }
        if source.sqlite_error_code() == Some(rusqlite::ErrorCode::TooBig));
    assert!(too_big, "{e:?}");
    assert!(!dest.exists());
}

/// A closed copy whose `meta` page does not hold its new row is refused.
#[test]
fn a_copy_whose_meta_page_holds_another_row_is_refused() {
    let (_d, path) = store_of(1);
    let store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    let dest = path.with_file_name("snap.sqlite");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dest)
        .unwrap();
    build(&store, &dest, [2; 32], None, &mut CopyHooks::default()).unwrap();
    check_copy(&dest, ID, &[], [2; 32]).unwrap();
    assert!(matches!(
        check_copy(&dest, ID, &[], [3; 32]),
        Err(StoreError::Tampered(_))
    ));
}

/// A source whose `meta` table is rooted anywhere but page 2 is not copied.
#[test]
fn a_store_whose_meta_is_not_on_page_two_is_not_copied() {
    let (_d, path) = store_of(1);
    let store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    let c = Connection::open(&path).unwrap();
    let other: i64 = c
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE name = 'config_copy'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    c.execute_batch(&format!(
        "PRAGMA writable_schema = ON;          UPDATE sqlite_master SET rootpage = {other} WHERE name = 'meta';          PRAGMA writable_schema = OFF;"
    ))
    .unwrap();
    drop(c);
    let dest = path.with_file_name("snap.sqlite");
    let e = write_snapshot(&store, &dest, [2; 32], None).unwrap_err();
    assert!(matches!(e, StoreError::Tampered(_)), "{e:?}");
    assert!(!dest.exists());
}

/// A store on a filesystem that compresses its files takes far less disk space than its
/// length, yet holds every page: it is exported. (macOS compresses a file on request.)
#[cfg(target_os = "macos")]
#[test]
fn a_store_that_takes_little_disk_space_for_its_length_is_exported() {
    use std::os::unix::fs::MetadataExt;
    let d = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(d.path()).unwrap();
    let plain = dir.join("plain.sqlite");
    create_store(&plain, &id(), [1; 32]).unwrap();
    let path = dir.join(format!("{ID}.sqlite"));
    let ok = std::process::Command::new("ditto")
        .arg("--hfsCompression")
        .arg(&plain)
        .arg(&path)
        .status()
        .unwrap();
    assert!(ok.success());
    let m = fs::metadata(&path).unwrap();
    assert!(
        m.blocks() * 512 * 4 < m.len(),
        "the copy is not compressed: {} blocks for {} bytes",
        m.blocks(),
        m.len()
    );
    let store = open_store(&path, &id(), OpenMode::Admin).unwrap();
    let dest = dir.join("snap.sqlite");
    write_snapshot(&store, &dest, [2; 32], None).unwrap();
}
