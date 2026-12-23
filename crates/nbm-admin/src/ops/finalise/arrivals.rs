//! The members and passkeys that arrived after the snapshot, for the replay counts. They are
//! tracked in TEMP tables of the replay transaction, so admin holds none of their ids
//! itself: the rows live in SQLite's capped heap, where an overflow fails the statement
//! cleanly. A credential id is kept as its SHA-256, so each row is small whatever the id.
use crate::recover::forward::sq;
use nbm_store::StoreError;
use rusqlite::{params, Transaction};
use sha2::{Digest, Sha256};

fn sha(id: &[u8]) -> Vec<u8> {
    Sha256::digest(id).to_vec()
}

/// Empty tables for a new replay.
pub(super) fn begin(tx: &Transaction) -> Result<(), StoreError> {
    tx.execute_batch(
        "DROP TABLE IF EXISTS temp.replay_joined;
         DROP TABLE IF EXISTS temp.replay_added;
         CREATE TEMP TABLE replay_joined (user_id TEXT PRIMARY KEY) WITHOUT ROWID;
         CREATE TEMP TABLE replay_added
             (id_sha256 BLOB PRIMARY KEY, user_id TEXT NOT NULL) WITHOUT ROWID;",
    )
    .map_err(|e| sq(tx, e))
}

fn run(tx: &Transaction, sql: &str, p: impl rusqlite::Params) -> Result<(), StoreError> {
    tx.execute(sql, p).map(drop).map_err(|e| sq(tx, e))
}

/// A `user.created`.
pub(super) fn joined(tx: &Transaction, user: &str) -> Result<(), StoreError> {
    let sql = "INSERT OR IGNORE INTO temp.replay_joined VALUES (?1)";
    run(tx, sql, [user])
}

/// A `credential.added`: the last one for an id names its owner.
pub(super) fn added(tx: &Transaction, cred: &[u8], user: &str) -> Result<(), StoreError> {
    let sql = "INSERT OR REPLACE INTO temp.replay_added VALUES (?1, ?2)";
    run(tx, sql, params![sha(cred), user])
}

/// A `credential.removed`.
pub(super) fn removed(tx: &Transaction, cred: &[u8]) -> Result<(), StoreError> {
    let sql = "DELETE FROM temp.replay_added WHERE id_sha256 = ?1";
    run(tx, sql, [sha(cred)])
}

/// A `user.reinvited`: the member's passkeys added so far are gone.
pub(super) fn reinvited(tx: &Transaction, user: &str) -> Result<(), StoreError> {
    run(
        tx,
        "DELETE FROM temp.replay_added WHERE user_id = ?1",
        [user],
    )
}

fn count(tx: &Transaction, sql: &str) -> Result<u64, StoreError> {
    let n: i64 = tx.query_row(sql, [], |r| r.get(0)).map_err(|e| sq(tx, e))?;
    u64::try_from(n).map_err(|_| StoreError::Tampered("negative count".into()))
}

/// `(users_joined, passkeys_added)`: the tracked users and passkeys the store doesn't hold.
/// Replay never adds either, so the store at the end answers for every entry. The stored
/// credentials are streamed and struck off by their hash; what remains was never stored.
pub(super) fn counts(tx: &Transaction) -> Result<(u64, u64), StoreError> {
    let users = count(
        tx,
        "SELECT COUNT(*) FROM temp.replay_joined j \
         WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.user_id = j.user_id)",
    )?;
    let mut stmt = tx
        .prepare("SELECT credential_id FROM credentials")
        .map_err(|e| sq(tx, e))?;
    let mut rows = stmt.query([]).map_err(|e| sq(tx, e))?;
    while let Some(row) = rows.next().map_err(|e| sq(tx, e))? {
        let id: Vec<u8> = row.get(0).map_err(|e| sq(tx, e))?;
        removed(tx, &id)?;
    }
    let passkeys = count(tx, "SELECT count(rowid) FROM temp.replay_added")?;
    Ok((users, passkeys))
}
