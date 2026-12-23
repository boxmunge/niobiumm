//! Which failed sign-ins get a `signin.failed` audit record (spec §12, §13).
//!
//! A sign-in carries no proven identity, so its records are bounded by the realm's members,
//! not by the callers: a failure that identified no member gets none (its `ceremony_failed`
//! log line stands in), and one that named a member is recorded at most
//! [`PER_MEMBER_PER_WINDOW`] times per member per [`WINDOW_SECS`]. The count lives in a
//! `rate_buckets` row, which the tick purges once its window ends.
use crate::rate::{window_start, MAX_BUCKET_ROWS};
use nbm_store::StoreError;
use nbm_types::UserId;
use rusqlite::{params, Transaction};
use sha2::{Digest, Sha256};

/// Records per claimed member per window.
pub const PER_MEMBER_PER_WINDOW: i64 = 5;
/// The window, in seconds (within the tick's 10-minute bucket purge).
pub const WINDOW_SECS: i64 = 600;

/// Why a failed sign-in has no audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unrecorded {
    /// The answer named no member of the realm.
    NoMember,
    /// The named member already has this window's records.
    MemberBudgetSpent,
    /// The bucket table is full, so the member's records can't be counted.
    TableFull,
}

impl Unrecorded {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoMember => "no_member",
            Self::MemberBudgetSpent => "member_budget_spent",
            Self::TableFull => "rate_table_full",
        }
    }
}

fn sqlite(tx: &Transaction, source: rusqlite::Error) -> StoreError {
    StoreError::Sqlite {
        path: tx.path().map(Into::into).unwrap_or_default(),
        source,
    }
}

fn key(salt: &[u8; 32], user: UserId) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(b"signin_failed_audit");
    h.update([0u8]);
    h.update(user.to_string().as_bytes());
    h.finalize().into()
}

/// Takes one record from `user`'s budget at `now`: `Ok(None)` when the record may be written.
///
/// # Errors
/// `Sqlite` on failure.
pub fn take(
    tx: &Transaction,
    salt: &[u8; 32],
    user: Option<UserId>,
    now: i64,
) -> Result<Option<Unrecorded>, StoreError> {
    let Some(user) = user else {
        return Ok(Some(Unrecorded::NoMember));
    };
    let (k, start) = (key(salt, user), window_start(now, WINDOW_SECS));
    let updated = tx
        .execute(
            "UPDATE rate_buckets SET count = count + 1 \
             WHERE key_hash = ?1 AND window_start = ?2 AND count < ?3",
            params![k.as_slice(), start, PER_MEMBER_PER_WINDOW],
        )
        .map_err(|e| sqlite(tx, e))?;
    if updated == 1 {
        return Ok(None);
    }
    let exists: bool = tx
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM rate_buckets WHERE key_hash = ?1 AND window_start = ?2)",
            params![k.as_slice(), start],
            |r| r.get(0),
        )
        .map_err(|e| sqlite(tx, e))?;
    if exists {
        return Ok(Some(Unrecorded::MemberBudgetSpent));
    }
    let rows: i64 = tx
        .query_row("SELECT COUNT(*) FROM rate_buckets", [], |r| r.get(0))
        .map_err(|e| sqlite(tx, e))?;
    if rows >= i64::from(MAX_BUCKET_ROWS) {
        return Ok(Some(Unrecorded::TableFull));
    }
    tx.execute(
        "INSERT INTO rate_buckets (key_hash, window_start, count) VALUES (?1, ?2, 1)",
        params![k.as_slice(), start],
    )
    .map_err(|e| sqlite(tx, e))?;
    Ok(None)
}

#[cfg(test)]
#[path = "failure_audit_tests.rs"]
mod tests;
