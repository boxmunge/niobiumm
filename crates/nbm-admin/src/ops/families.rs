//! Revoking a client's refresh families inside an op's commit transaction, set-wise: one
//! statement and a count, never one journal line per family, so the commit's size never
//! depends on how many families the client holds.
use nbm_journal::Event;
use nbm_store::StoreError;
use nbm_types::ClientId;
use rusqlite::Transaction;
use serde_json::{json, Value};

/// The `details` key of a `client.secret_rotated` line that revoked the client's families.
/// Recovery revokes them again from such a line (see `recover::forward`).
pub const FAMILIES_REVOKED: &str = "families_revoked";

fn sq(tx: &Transaction, e: rusqlite::Error) -> StoreError {
    StoreError::Sqlite {
        path: tx.path().map(std::path::PathBuf::from).unwrap_or_default(),
        source: e,
    }
}

/// Revokes every live family of `client` created at or before `up_to` with `reason` (at
/// `now`) and returns how many it revoked. Revoking in the commit's own transaction means a
/// family `front` creates concurrently is either revoked or not touched.
///
/// # Errors
/// Any SQLite failure; the commit then rolls back.
pub fn revoke_client(
    tx: &Transaction,
    client: &ClientId,
    up_to: i64,
    now: i64,
    reason: &str,
) -> Result<u64, StoreError> {
    let n = tx
        .execute(
            "UPDATE families SET revoked_at = ?1, revoke_reason = ?2 \
             WHERE client_id = ?3 AND revoked_at IS NULL AND created_at <= ?4",
            rusqlite::params![now, reason, client.to_string(), up_to],
        )
        .map_err(|e| sq(tx, e))?;
    u64::try_from(n).map_err(|_| StoreError::Tampered("a family count is negative".into()))
}

/// The `client.secret_rotated` line that stands for revoking `n` of `client`'s families.
#[must_use]
pub fn rotated_line(client: &ClientId, n: u64) -> (Event, Value, Value) {
    (
        Event::ClientSecretRotated,
        json!({"client_id": client}),
        json!({FAMILIES_REVOKED: n}),
    )
}
