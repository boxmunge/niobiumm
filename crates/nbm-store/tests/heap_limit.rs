//! With temp structures in memory (`temp_store=MEMORY`), a large sort or statement journal
//! grows the heap. The role's SQLite heap limit turns an overrun into a clean `SQLITE_NOMEM`
//! error, not a kill by the container's memory limit.
//!
//! This test is alone in its binary because the limit is process-wide and can only be lowered.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::{cap_heap, open_store, OpenMode, StoreError};
use nbm_types::{ErrorCode, NbmError};

const TINY: u64 = 4 * 1024 * 1024;
const SORT: &str =
    "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 200000)
     SELECT randomblob(64) AS b FROM c ORDER BY b";

#[test]
fn a_sort_past_the_heap_limit_fails_with_a_clean_error() {
    let (_d, path) = fresh();
    let s = open_store(&path, &realm(), OpenMode::Front).unwrap();
    cap_heap(TINY).unwrap();
    let err = s
        .read_tx(|tx| {
            tx.query_row(SORT, [], |r| r.get::<_, Vec<u8>>(0))
                .map_err(|source| StoreError::Sqlite {
                    path: path.clone(),
                    source,
                })
        })
        .unwrap_err();
    let e = NbmError::from(err);
    assert_eq!(e.code, ErrorCode::Internal);
    assert!(e.message.contains("memory limit"), "{}", e.message);
    // The connection survives the refusal: a small query still answers.
    let one = s
        .read_tx(|tx| {
            tx.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
                .map_err(|source| StoreError::Sqlite {
                    path: path.clone(),
                    source,
                })
        })
        .unwrap();
    assert_eq!(one, 1);
    // The limit is only ever lowered: asking to raise it is refused, never ignored.
    assert!(cap_heap(TINY * 2).is_err());
}
