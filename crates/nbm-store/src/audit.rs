//! The per-realm audit table (spec §12): append-only and hash-chained like the journal.
//! `hash = sha256(prev_hash || canonical_json(row without hash))`, where the row carries
//! `prev_hash` as lowercase hex. The first row's `prev_hash` is 32 zero bytes.
use crate::error::StoreError;
use nbm_types::canonical_json;
use rusqlite::{OptionalExtension, Transaction};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// One audit record. `details` never holds a secret, token, code or cookie value (spec §12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub at: i64,
    /// `user`, `admin_socket` or `system`.
    pub actor_kind: String,
    pub actor_id: Option<String>,
    pub event: String,
    pub target: Option<String>,
    pub source_ip: Option<String>,
    pub request_id: Option<String>,
    pub details: Value,
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(64), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// The value a row's hash covers.
#[must_use]
pub fn hashed_value(seq: i64, prev_hash: &[u8; 32], e: &AuditEntry) -> Value {
    json!({
        "seq": seq, "at": e.at, "actor_kind": e.actor_kind, "actor_id": e.actor_id,
        "event": e.event, "target": e.target, "source_ip": e.source_ip,
        "request_id": e.request_id, "details": e.details, "prev_hash": hex(prev_hash),
    })
}

/// The chain hash of one row.
#[must_use]
pub fn row_hash(seq: i64, prev_hash: &[u8; 32], e: &AuditEntry) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev_hash);
    h.update(canonical_json(&hashed_value(seq, prev_hash, e)));
    h.finalize().into()
}

/// Appends one record after the last row, chaining on its hash, and returns its `seq`.
///
/// # Errors
/// `Sqlite`, or `Tampered` when the last row's hash or `seq` has the wrong shape.
pub fn append(tx: &Transaction, e: &AuditEntry) -> Result<i64, StoreError> {
    let last: Option<(i64, Vec<u8>)> = tx
        .query_row(
            "SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|err| StoreError::sqlite(tx, err))?;
    let (seq, prev) = match last {
        None => (1, [0u8; 32]),
        Some((s, h)) => {
            let prev: [u8; 32] = h
                .try_into()
                .map_err(|_| StoreError::Tampered("the last audit row's hash".into()))?;
            let next = s
                .checked_add(1)
                .ok_or_else(|| StoreError::Tampered("the last audit row's seq".into()))?;
            (next, prev)
        }
    };
    let hash = row_hash(seq, &prev, e);
    tx.execute(
        "INSERT INTO audit (seq, at, actor_kind, actor_id, event, target, source_ip, \
         request_id, details, prev_hash, hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        rusqlite::params![
            seq,
            e.at,
            e.actor_kind,
            e.actor_id,
            e.event,
            e.target,
            e.source_ip,
            e.request_id,
            String::from_utf8_lossy(&canonical_json(&e.details)),
            prev.as_slice(),
            hash.as_slice()
        ],
    )
    .map_err(|err| StoreError::sqlite(tx, err))?;
    Ok(seq)
}

/// One audit row as the admin page lists it. Of `details` only `user_id` is read (the member a
/// realm-targeted row is about); the ip and request id are not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRow {
    pub seq: i64,
    pub at: i64,
    pub actor_kind: String,
    pub actor_id: Option<String>,
    pub event: String,
    pub target: Option<String>,
    /// `details.user_id`, when the row has one.
    pub member_id: Option<String>,
}

/// The newest `limit` rows, newest first.
///
/// # Errors
/// `Sqlite` on failure.
pub fn recent(tx: &Transaction, limit: u32) -> Result<Vec<AuditRow>, StoreError> {
    let mut stmt = tx
        .prepare(
            "SELECT seq, at, actor_kind, actor_id, event, target, \
             json_extract(details, '$.user_id') FROM audit \
             ORDER BY seq DESC LIMIT ?1",
        )
        .map_err(|e| StoreError::sqlite(tx, e))?;
    let rows = stmt
        .query_map([limit], |r| {
            Ok(AuditRow {
                seq: r.get(0)?,
                at: r.get(1)?,
                actor_kind: r.get(2)?,
                actor_id: r.get(3)?,
                event: r.get(4)?,
                target: r.get(5)?,
                member_id: r.get(6)?,
            })
        })
        .map_err(|e| StoreError::sqlite(tx, e))?;
    rows.map(|r| r.map_err(|e| StoreError::sqlite(tx, e)))
        .collect()
}

/// One audit row as stored, with its chain fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAudit {
    pub seq: i64,
    pub entry: AuditEntry,
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
}

/// Where the chain broke, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainBreak {
    pub seq: i64,
    pub reason: &'static str,
}

/// What an export pass covered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRange {
    pub records: u32,
    pub first_seq: Option<i64>,
    pub last_seq: Option<i64>,
    /// Whether a row with `seq > last_seq` exists.
    pub more: bool,
}

struct RawRow {
    seq: i64,
    at: i64,
    actor_kind: Vec<u8>,
    actor_id: Option<Vec<u8>>,
    event: Vec<u8>,
    target: Option<Vec<u8>>,
    source_ip: Option<Vec<u8>>,
    request_id: Option<Vec<u8>>,
    details: Vec<u8>,
    prev_hash: Vec<u8>,
    hash: Vec<u8>,
}

const SELECT_ROW: &str = "SELECT seq, at, actor_kind, actor_id, event, target, source_ip, \
     request_id, details, prev_hash, hash FROM audit";

/// Text columns are read as bytes so invalid UTF-8 (which STRICT allows) surfaces as a
/// `ChainBreak` in `verify`, not as a SQLite error that would block the export for good.
fn read_row(r: &rusqlite::Row) -> rusqlite::Result<RawRow> {
    let bytes = |i| -> rusqlite::Result<Vec<u8>> { Ok(r.get_ref(i)?.as_bytes()?.to_vec()) };
    let opt = |i| -> rusqlite::Result<Option<Vec<u8>>> {
        Ok(r.get_ref(i)?.as_bytes_or_null()?.map(<[u8]>::to_vec))
    };
    Ok(RawRow {
        seq: r.get(0)?,
        at: r.get(1)?,
        actor_kind: bytes(2)?,
        actor_id: opt(3)?,
        event: bytes(4)?,
        target: opt(5)?,
        source_ip: opt(6)?,
        request_id: opt(7)?,
        details: bytes(8)?,
        prev_hash: r.get(9)?,
        hash: r.get(10)?,
    })
}

fn text(b: Vec<u8>) -> Option<String> {
    String::from_utf8(b).ok()
}

fn opt_text(b: Option<Vec<u8>>) -> Option<Option<String>> {
    b.map_or(Some(None), |b| text(b).map(Some))
}

/// Checks one row against the previous row's seq and hash.
fn verify(raw: RawRow, prev_seq: i64, prev: &[u8; 32]) -> Result<StoredAudit, ChainBreak> {
    let brk = |reason| ChainBreak {
        seq: raw.seq,
        reason,
    };
    if prev_seq.checked_add(1) != Some(raw.seq) {
        return Err(brk("seq is not contiguous"));
    }
    let (Ok(prev_hash), Ok(hash)) = (
        <[u8; 32]>::try_from(raw.prev_hash.as_slice()),
        <[u8; 32]>::try_from(raw.hash.as_slice()),
    ) else {
        return Err(brk("a hash is not 32 bytes"));
    };
    if &prev_hash != prev {
        return Err(brk("prev_hash differs from the previous record's hash"));
    }
    let (Some(actor_kind), Some(actor_id), Some(event), Some(target), Some(source_ip)) = (
        text(raw.actor_kind),
        opt_text(raw.actor_id),
        text(raw.event),
        opt_text(raw.target),
        opt_text(raw.source_ip),
    ) else {
        return Err(brk("a text column is not valid UTF-8"));
    };
    let (Some(request_id), Some(details)) = (opt_text(raw.request_id), text(raw.details)) else {
        return Err(brk("a text column is not valid UTF-8"));
    };
    let Ok(details) = serde_json::from_str::<Value>(&details) else {
        return Err(brk("details is not JSON"));
    };
    let entry = AuditEntry {
        at: raw.at,
        actor_kind,
        actor_id,
        event,
        target,
        source_ip,
        request_id,
        details,
    };
    if row_hash(raw.seq, &prev_hash, &entry) != hash {
        return Err(brk("hash does not match the record"));
    }
    Ok(StoredAudit {
        seq: raw.seq,
        entry,
        prev_hash,
        hash,
    })
}

/// Streams rows with `seq > after_seq` in seq order, at most `max`, verifying each against the
/// one before it (row `after_seq` itself when `after_seq > 0`; the zero hash when 0), and hands
/// each verified row to `each`. A break stops at the first bad row. `more` is whether a row with
/// `seq > last_seq` exists. Memory is constant in the row count.
///
/// # Errors
/// `Sqlite` on failure, or whatever `each` returns.
pub fn export_after(
    tx: &Transaction,
    after_seq: i64,
    max: u32,
    each: &mut dyn FnMut(&StoredAudit) -> Result<(), StoreError>,
) -> Result<Result<ExportRange, ChainBreak>, StoreError> {
    let sql_err = |e| StoreError::sqlite(tx, e);
    let (mut prev_seq, mut prev_hash) = (0_i64, [0u8; 32]);
    if after_seq > 0 {
        let anchor: Option<Vec<u8>> = tx
            .query_row("SELECT hash FROM audit WHERE seq = ?1", [after_seq], |r| {
                r.get(0)
            })
            .optional()
            .map_err(sql_err)?;
        // A missing or malformed anchor is reported at the first row after `after_seq`, so a
        // break is never at a seq <= `after_seq` and `after_seq <break seq>` always progresses.
        let reason = match anchor.as_deref().map(<[u8; 32]>::try_from) {
            Some(Ok(h)) => {
                (prev_seq, prev_hash) = (after_seq, h);
                None
            }
            Some(Err(_)) => Some("the record before it has a malformed hash"),
            None => Some("the record before it is missing"),
        };
        if let Some(reason) = reason {
            let next: Option<i64> = tx
                .query_row(
                    "SELECT min(seq) FROM audit WHERE seq > ?1",
                    [after_seq],
                    |r| r.get(0),
                )
                .map_err(sql_err)?;
            return Ok(match next {
                Some(seq) => Err(ChainBreak { seq, reason }),
                None => Ok(ExportRange {
                    records: 0,
                    first_seq: None,
                    last_seq: None,
                    more: false,
                }),
            });
        }
    }
    let mut stmt = tx
        .prepare(&format!(
            "{SELECT_ROW} WHERE seq > ?1 ORDER BY seq LIMIT ?2"
        ))
        .map_err(sql_err)?;
    let mut rows = stmt
        .query(rusqlite::params![after_seq, max])
        .map_err(sql_err)?;
    let (mut records, mut first_seq) = (0_u32, None);
    while let Some(row) = rows.next().map_err(sql_err)? {
        let raw = read_row(row).map_err(sql_err)?;
        let stored = match verify(raw, prev_seq, &prev_hash) {
            Ok(s) => s,
            Err(b) => return Ok(Err(b)),
        };
        each(&stored)?;
        (prev_seq, prev_hash) = (stored.seq, stored.hash);
        first_seq.get_or_insert(stored.seq);
        records = records.saturating_add(1);
    }
    let more: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM audit WHERE seq > ?1)",
            [prev_seq],
            |r| r.get(0),
        )
        .map_err(sql_err)?;
    let last_seq = (records > 0).then_some(prev_seq);
    Ok(Ok(ExportRange {
        records,
        first_seq,
        last_seq,
        more,
    }))
}
