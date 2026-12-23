//! One commit's share of the outbox (spec §4.3 step 2).
use crate::commit::{OUTBOX_BATCH, OUTBOX_BATCH_BYTES};
use crate::staged::{Refusal, StagedEvent, MAX_STAGED_BYTES};
use nbm_store::StoreError;
use rusqlite::types::ValueRef;
use rusqlite::Transaction;

/// One outbox row: its `staging_id` and the parsed event or the refusal.
pub(crate) type StagedRow = (i64, Result<StagedEvent, Refusal>);

/// One commit's share of the outbox, and whether rows remain after it.
pub(crate) struct Batch {
    pub rows: Vec<StagedRow>,
    pub more: bool,
}

/// Spec §4.3 step 2: rows in staging order, at most `OUTBOX_BATCH` of them and at most
/// `OUTBOX_BATCH_BYTES` (always at least one). A row over `MAX_STAGED_BYTES`, or not text
/// or blob, is refused without loading its bytes.
pub(crate) fn read_staged(tx: &Transaction) -> Result<Batch, StoreError> {
    let sq = |e| StoreError::Sqlite {
        path: tx.path().map(std::path::PathBuf::from).unwrap_or_default(),
        source: e,
    };
    let limit = i64::try_from(OUTBOX_BATCH.saturating_add(1))
        .map_err(|_| StoreError::Tampered("batch size".into()))?;
    let max =
        i64::try_from(MAX_STAGED_BYTES).map_err(|_| StoreError::Tampered("row limit".into()))?;
    let mut stmt = tx
        .prepare(
            "SELECT staging_id, CASE WHEN typeof(event_json) IN ('text', 'blob') \
             AND octet_length(event_json) <= ?2 THEN event_json END, \
             typeof(event_json) IN ('text', 'blob') \
             FROM journal_outbox ORDER BY staging_id LIMIT ?1",
        )
        .map_err(sq)?;
    let mut query = stmt.query(rusqlite::params![limit, max]).map_err(sq)?;
    let mut batch = Batch {
        rows: Vec::new(),
        more: false,
    };
    let mut bytes = 0_usize;
    while let Some(r) = query.next().map_err(sq)? {
        let id: i64 = r.get(0).map_err(sq)?;
        let typed: bool = r.get(2).map_err(sq)?;
        let value = r.get_ref(1).map_err(sq)?;
        let size = match value {
            ValueRef::Text(b) | ValueRef::Blob(b) => b.len(),
            _ => 0,
        };
        let full = batch.rows.len() >= OUTBOX_BATCH
            || (!batch.rows.is_empty() && bytes.saturating_add(size) > OUTBOX_BATCH_BYTES);
        if full {
            batch.more = true;
            break;
        }
        bytes = bytes.saturating_add(size);
        let parsed = match value {
            ValueRef::Text(b) | ValueRef::Blob(b) => StagedEvent::parse(b),
            _ if typed => Err(Refusal::TooLarge),
            _ => Err(Refusal::BadJson),
        };
        batch.rows.push((id, parsed));
    }
    Ok(batch)
}
