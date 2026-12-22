//! Revoking a client's refresh families inside an op's commit transaction, with one
//! `family.revoked` journal line per family revoked.
use nbm_journal::Event;
use nbm_store::StoreError;
use nbm_types::ClientId;
use rusqlite::Transaction;
use serde_json::{json, Value};

fn sq(tx: &Transaction, e: rusqlite::Error) -> StoreError {
    StoreError::Sqlite {
        path: tx.path().map(std::path::PathBuf::from).unwrap_or_default(),
        source: e,
    }
}

/// Revokes every live family of `client` with `reason` and returns its journal lines.
/// Reading and revoking in the commit's own transaction means a family `front` creates
/// concurrently is either revoked and journaled or not touched.
///
/// # Errors
/// Any SQLite failure; the commit then rolls back.
pub fn revoke_client(
    tx: &Transaction,
    client: &ClientId,
    now: i64,
    reason: &str,
) -> Result<Vec<(Event, Value, Value)>, StoreError> {
    let gids: Vec<String> = {
        let mut stmt = tx
            .prepare(
                "SELECT public_gid FROM families WHERE client_id = ?1 AND revoked_at IS NULL \
                 ORDER BY family_id",
            )
            .map_err(|e| sq(tx, e))?;
        let rows = stmt
            .query_map([client.to_string()], |r| r.get::<_, String>(0))
            .map_err(|e| sq(tx, e))?;
        rows.map(|r| r.map_err(|e| sq(tx, e)))
            .collect::<Result<_, _>>()?
    };
    tx.execute(
        "UPDATE families SET revoked_at = ?1, revoke_reason = ?2 \
         WHERE client_id = ?3 AND revoked_at IS NULL",
        rusqlite::params![now, reason, client.to_string()],
    )
    .map_err(|e| sq(tx, e))?;
    Ok(gids
        .into_iter()
        .map(|g| {
            (
                Event::FamilyRevoked,
                json!({"gid": g, "reason": reason}),
                json!({}),
            )
        })
        .collect())
}
