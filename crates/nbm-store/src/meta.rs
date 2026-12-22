//! The `meta` row. Everything read here is untrusted: shapes are validated, not assumed.
use crate::error::StoreError;
use rusqlite::{OptionalExtension, Transaction};

/// A journal head mirror: the last committed `seq` and its line hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub seq: u64,
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub realm_id: String,
    pub data_generation: [u8; 32],
    pub journal_head: Head,
    /// Set only in a snapshot copy; `None` in a live store.
    pub attested_head: Option<Head>,
    /// `None` until the first finalise.
    pub restore_epoch: Option<i64>,
    pub store_schema: u32,
    pub rate_salt: [u8; 32],
}

fn tampered(what: &str) -> StoreError {
    StoreError::Tampered(format!("meta.{what} has an invalid shape"))
}

fn blob32(v: Vec<u8>, what: &str) -> Result<[u8; 32], StoreError> {
    v.try_into().map_err(|_| tampered(what))
}

fn head(seq: i64, hash: Vec<u8>, what: &str) -> Result<Head, StoreError> {
    Ok(Head {
        seq: u64::try_from(seq).map_err(|_| tampered(what))?,
        hash: blob32(hash, what)?,
    })
}

/// Reads the one `meta` row.
///
/// # Errors
/// `Tampered` when the row is missing or malformed; `Sqlite` on other failures.
pub fn get(tx: &Transaction) -> Result<Meta, StoreError> {
    #[allow(clippy::type_complexity)]
    let raw: Option<(
        String,
        Vec<u8>,
        i64,
        Vec<u8>,
        Option<i64>,
        Option<Vec<u8>>,
        Option<i64>,
        i64,
        Vec<u8>,
    )> = tx
        .query_row(
            "SELECT realm_id, data_generation, journal_head_seq, journal_head_hash, \
             attested_head_seq, attested_head_hash, restore_epoch, store_schema, rate_salt \
             FROM meta",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            },
        )
        .optional()
        .map_err(|e| StoreError::sqlite(tx, e))?;
    let (realm_id, gen, jseq, jhash, aseq, ahash, epoch, schema, salt) =
        raw.ok_or_else(|| StoreError::Tampered("meta row is missing".into()))?;
    let attested_head = match (aseq, ahash) {
        (Some(s), Some(h)) => Some(head(s, h, "attested_head")?),
        (None, None) => None,
        _ => return Err(tampered("attested_head")),
    };
    Ok(Meta {
        realm_id,
        data_generation: blob32(gen, "data_generation")?,
        journal_head: head(jseq, jhash, "journal_head")?,
        attested_head,
        restore_epoch: epoch,
        store_schema: u32::try_from(schema).map_err(|_| tampered("store_schema"))?,
        rate_salt: blob32(salt, "rate_salt")?,
    })
}

/// Sets `meta.journal_head_*` (written by `admin` after each journal commit).
///
/// # Errors
/// `Sqlite` on failure, or `Tampered` when `head.seq` doesn't fit the column.
pub fn set_journal_head(tx: &Transaction, head: Head) -> Result<(), StoreError> {
    let seq = i64::try_from(head.seq)
        .map_err(|_| StoreError::Tampered("journal head seq exceeds i64".into()))?;
    let n = tx
        .execute(
            "UPDATE meta SET journal_head_seq = ?1, journal_head_hash = ?2",
            rusqlite::params![seq, head.hash.as_slice()],
        )
        .map_err(|e| StoreError::sqlite(tx, e))?;
    if n == 1 {
        Ok(())
    } else {
        Err(StoreError::Tampered("meta row is missing".into()))
    }
}

/// Sets `data_generation` and `attested_head` (`None` clears both columns). Used on a
/// snapshot copy, which is a new data generation.
///
/// # Errors
/// `Sqlite` on failure, `Tampered` when `attested.seq` doesn't fit the column or the
/// `meta` table doesn't hold exactly one row.
pub fn set_snapshot_identity(
    tx: &Transaction,
    generation: [u8; 32],
    attested: Option<Head>,
) -> Result<(), StoreError> {
    let (seq, hash) = match attested {
        Some(h) => (
            Some(
                i64::try_from(h.seq)
                    .map_err(|_| StoreError::Tampered("attested head seq exceeds i64".into()))?,
            ),
            Some(h.hash.to_vec()),
        ),
        None => (None, None),
    };
    let n = tx
        .execute(
            "UPDATE meta SET data_generation = ?1, attested_head_seq = ?2, attested_head_hash = ?3",
            rusqlite::params![generation.as_slice(), seq, hash],
        )
        .map_err(|e| StoreError::sqlite(tx, e))?;
    one_row(n)
}

/// Sets `meta.restore_epoch` (finalise step 6).
///
/// # Errors
/// `Sqlite` on failure, `Tampered` unless exactly one `meta` row is updated.
pub fn set_restore_epoch(tx: &Transaction, epoch: i64) -> Result<(), StoreError> {
    let n = tx
        .execute("UPDATE meta SET restore_epoch = ?1", [epoch])
        .map_err(|e| StoreError::sqlite(tx, e))?;
    one_row(n)
}

fn one_row(updated: usize) -> Result<(), StoreError> {
    if updated == 1 {
        Ok(())
    } else {
        Err(StoreError::Tampered(
            "meta must hold exactly one row".into(),
        ))
    }
}
