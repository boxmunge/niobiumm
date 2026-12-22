//! A store never needs a temporary file. The containers run with a read-only root filesystem,
//! so SQLite finds no writable temp directory: a savepoint whose sub-journal outgrew its memory
//! spill limit failed with an I/O error, which rolled the whole transaction back and surfaced
//! as `no such savepoint` (seen on a passkey enrolment through a read-only container root).
//!
//! The process-wide `temp_store_directory` is pointed at a directory of our own whose mtime is
//! set to the epoch: SQLite creates and unlinks its temp files there, so any temp file moves
//! the mtime. This test is alone in its binary because that setting is global.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::{open_store, OpenMode};
use rusqlite::Connection;
use std::fs::File;
use std::time::{Duration, SystemTime};

const ROWS: usize = 120;
const BLOB: i64 = 3000;

fn mtime(dir: &std::path::Path) -> SystemTime {
    std::fs::metadata(dir).unwrap().modified().unwrap()
}

#[test]
fn savepoint_larger_than_the_spill_limit_needs_no_temp_file() {
    let (d, path) = fresh();
    let tmp = d.path().join("sqlite-tmp");
    std::fs::create_dir(&tmp).unwrap();
    Connection::open_in_memory()
        .unwrap()
        .pragma_update(None, "temp_store_directory", tmp.to_str().unwrap())
        .unwrap();
    for mode in [OpenMode::Admin, OpenMode::Front] {
        let mut s = open_store(&path, &realm(), mode).unwrap();
        // Rows that exist before the savepoint, so changing them fills its sub-journal.
        s.write_tx(|tx| {
            for _ in 0..ROWS {
                tx.execute(
                    "INSERT INTO journal_outbox (event_json) VALUES (randomblob(?1))",
                    [BLOB],
                )
                .unwrap();
            }
            Ok(())
        })
        .unwrap();
        let epoch = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
        File::open(&tmp).unwrap().set_modified(epoch).unwrap();
        let r = s.write_tx(|tx| {
            tx.execute_batch("SAVEPOINT effects").unwrap();
            tx.execute(
                "UPDATE journal_outbox SET event_json = randomblob(?1)",
                [BLOB],
            )
            .unwrap();
            tx.execute_batch("ROLLBACK TO effects; RELEASE effects")
                .unwrap();
            tx.execute("DELETE FROM journal_outbox", []).unwrap();
            Ok(())
        });
        r.unwrap();
        assert_eq!(
            mtime(&tmp),
            epoch,
            "{mode:?}: SQLite created a temporary file, which a read-only container cannot"
        );
    }
}
