//! Finalise checks 1–3 (contract v2 §9.3): the journal chain and its witness,
//! `expected_journal_head`, the restored store, and the gap classification. Read-only: a
//! failed check changes nothing.
use super::{not_ready, refuse, Args};
use crate::paths::Paths;
use crate::timefmt::rfc3339;
use nbm_journal::file::MAX_LINE_BYTES;
use nbm_journal::{read_head, Anchor, Event, History, JournalError, JournalFile, JournalLine};
use nbm_store::witness::{head_to_value, hex32};
use nbm_store::{audit, meta, open_store, restore, Head, Meta, OpenMode, StoreError};
use nbm_types::{ErrorCode, NbmError, RealmId};
use rusqlite::Transaction;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    Complete,
    Gap,
    Missing,
}

impl Mode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Gap => "gap",
            Self::Missing => "missing",
        }
    }
}

/// What the journal covers. `old` is the current file's head (for the anchor plan);
/// `generation` and `prior_epoch` are the restored store's `data_generation` and
/// `meta.restore_epoch`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Coverage {
    pub mode: Mode,
    pub start: Option<Head>,
    pub old: Option<Head>,
    pub prior_epoch: Option<i64>,
    pub generation: [u8; 32],
    /// Staged changes of the replaced store may never have reached the journal.
    pub unflushed: bool,
}

const DAMAGE_FIX: &str =
    "Restore the journal from the newest off-box copy, then run finalise again.";

fn damaged_at(slug: &str, n: u64) -> NbmError {
    let m = format!("The revocation journal for {slug} is damaged or was changed at entry {n}.");
    refuse(ErrorCode::Conflict, "/args/realm", m, DAMAGE_FIX)
}

/// The entry number N for a corrupt `line` of `path`: `first_seq + line - 1`; for line 1, the
/// line's own seq only when it is a valid `journal.started` (so its link broke), else 1.
fn corrupt_entry(path: &Path, line: u64) -> u64 {
    let mut buf = Vec::new();
    let read = std::fs::File::open(path)
        .and_then(|f| BufReader::new(f.take(MAX_LINE_BYTES)).read_until(b'\n', &mut buf));
    let Some(first) = read
        .ok()
        .and_then(|_| serde_json::from_slice::<JournalLine>(&buf).ok())
    else {
        return line;
    };
    if line > 1 {
        return first.seq.saturating_add(line.saturating_sub(1));
    }
    let link = first.subject.get("superseded_file").cloned();
    let plan = json!({"line": first.to_value(), "superseded": link.unwrap_or(Value::Null)});
    if Anchor::from_value(&plan).is_ok() {
        first.seq
    } else {
        line
    }
}

/// Every journal or witness failure of checks 1–2 in finalise's own copy: chain, link and
/// witness failures are "damaged at entry N".
fn journal_err(slug: &str, e: JournalError) -> NbmError {
    let n = match &e {
        JournalError::Corrupt { path, line, .. } => Some(corrupt_entry(path, *line)),
        JournalError::BehindWitness { witness_seq, .. } => Some(*witness_seq),
        JournalError::WitnessMismatch { seq, .. } => Some(*seq),
        JournalError::Torn { path, .. } => JournalFile::summarise(path)
            .ok()
            .map(|s| s.head.seq.saturating_add(1)),
        _ => None,
    };
    if let Some(n) = n {
        return damaged_at(slug, n);
    }
    eprintln!("admin: restore.finalise of {slug}: {e}");
    match e {
        JournalError::TooNew { .. } => not_ready(slug, "journal_too_new"),
        JournalError::BadRecord { .. } => refuse(
            ErrorCode::Conflict,
            "/args/realm",
            format!("The witness head of {slug} is not in its exact format, so the journal can't be checked against it."),
            "Repair the witness head file named in admin's log, then run finalise again.",
        ),
        _ => refuse(
            ErrorCode::Internal,
            "/args/realm",
            format!("The journal or witness files of {slug} can't be read."),
            "Check the file named in admin's log and the directory permissions, then run finalise again.",
        ),
    }
}

fn integrity(slug: &str) -> NbmError {
    refuse(
        ErrorCode::Conflict,
        "/args/realm",
        format!("The restored store of {slug} failed its integrity check."),
        "Restore a different snapshot of the realm, then run finalise again.",
    )
}

/// The seal appends an audit row chained on the last one, so a forged last row must be
/// refused now, before anything changes.
fn audit_tail(tx: &Transaction) -> Result<(), StoreError> {
    let forged = |why: String| StoreError::Tampered(format!("audit tail: {why}"));
    let last: Option<i64> = tx
        .query_row("SELECT max(seq) FROM audit", [], |r| r.get(0))
        .map_err(|e| forged(e.to_string()))?;
    let Some(last) = last else { return Ok(()) };
    let before = last
        .checked_sub(1)
        .filter(|_| last < i64::MAX)
        .ok_or_else(|| forged("seq out of range".into()))?;
    match audit::export_after(tx, before, 1, &mut |_| Ok(()))? {
        Ok(_) => Ok(()),
        Err(b) => Err(forged(format!("row {}: {}", b.seq, b.reason))),
    }
}

/// How finalise reports a store finding.
pub(super) fn store_error(slug: &str) -> impl Fn(StoreError) -> NbmError + '_ {
    move |e| match e {
        StoreError::Tampered(_) | StoreError::SymlinkedPath(_) | StoreError::NotWal(_) => {
            integrity(slug)
        }
        StoreError::TooNew(_) => not_ready(slug, "store_too_new"),
        other => other.into(),
    }
}

/// Check 2's store half: the defensive open, `PRAGMA integrity_check` and the audit tail.
pub(super) fn store_meta(paths: &Paths, id: &RealmId, slug: &str) -> Result<Meta, NbmError> {
    let to_nbm = store_error(slug);
    let store = open_store(&paths.store(id), id, OpenMode::Admin).map_err(&to_nbm)?;
    restore::integrity_check(&store).map_err(&to_nbm)?;
    store
        .read_tx(|tx| {
            audit_tail(tx)?;
            meta::get(tx)
        })
        .map_err(&to_nbm)
}

fn gap(
    slug: &str,
    mode: Mode,
    superseded_at: Option<i64>,
    attested: bool,
) -> Result<NbmError, NbmError> {
    let (message, time) = match superseded_at {
        Some(at) => {
            let t = rfc3339(at)?;
            (format!("This backup of {slug} was taken before its revocation journal was re-anchored, so revocations between {t} and the re-anchor are unknown."), t)
        }
        None if mode == Mode::Missing => (format!("Realm {slug} has no revocation journal, so revocations made after this backup can't be re-applied."), "this backup was taken".into()),
        None if !attested => (format!("The restored store of {slug} has no attested journal head (a raw copy, not an export.snapshot)."), "this backup was taken".into()),
        None => (format!("The revocation journal of {slug} doesn't contain the restored store's attested head (a journal older than the backup, or a head no snapshot recorded)."), "this backup was taken".into()),
    };
    let fix = format!("Put back the newest off-box copy of the journal, or confirm that revocations after {time} can't be re-applied and run finalise with accept_journal_gap.");
    Ok(refuse(
        ErrorCode::Conflict,
        "/args/accept_journal_gap",
        message,
        &fix,
    ))
}

/// A snapshot taken after a cut holds what `front` wrote after it, which replay never
/// visits: refused against this call's `replay_until_seq` and against every earlier
/// finalise's cut (a snapshot taken between that cut and that finalise's seal).
fn snapshot_vs_cuts(
    slug: &str,
    start: u64,
    until: Option<u64>,
    windows: &[(u64, u64)],
) -> Result<(), NbmError> {
    if let Some(u) = until.filter(|u| start > *u) {
        return Err(refuse(
            ErrorCode::Conflict,
            "/args/replay_until_seq",
            format!("This backup of {slug} was taken at journal entry {start}, after the cut at entry {u}, so it already holds what the identity service wrote after the cut."),
            "Restore a snapshot taken at or before the cut, then run finalise again.",
        ));
    }
    match windows.iter().find(|(cut, sealed)| *cut < start && start < *sealed) {
        None => Ok(()),
        Some((cut, sealed)) => Err(refuse(
            ErrorCode::Conflict,
            "/args/realm",
            format!("This backup of {slug} was taken at journal entry {start}, between the cut an earlier restore.finalise made at entry {cut} and that finalise's seal at entry {sealed}, so it holds changes that finalise rejected."),
            &format!("Restore a snapshot taken at or before entry {cut}, or one taken after entry {sealed}, then run finalise again."),
        )),
    }
}

/// Checks 1–3, in their fixed order, all before the gap is classified. One history pass does
/// them all, so the store, which says what to look for, is read first; its failures are
/// still reported after the journal's.
pub(crate) fn check(
    paths: &Paths,
    id: &RealmId,
    slug: &str,
    a: &Args,
) -> Result<Coverage, NbmError> {
    let witness = read_head(&paths.witness_dir(), id);
    let w = witness.as_ref().ok().copied().flatten();
    let meta = store_meta(paths, id, slug);
    let want = a
        .expected_journal_head
        .as_ref()
        .filter(|e| e.seq != 0 || e.hash.as_str() != hex32(&[0; 32]));
    // The attested head counts only with a `snapshot.taken` of this generation.
    let attested = meta.as_ref().ok().and_then(|m| m.attested_head);
    let taken_subject = meta.as_ref().ok().and_then(|m| {
        let gen = hex32(&Sha256::digest(m.data_generation).into());
        let head = head_to_value(m.attested_head?);
        Some(json!({"generation_sha256": gen, "head": head}))
    });
    let (mut expected_found, mut taken) = (false, false);
    // Each earlier cut: (the cut, the seq of the `journal.rejected` that recorded it).
    let mut windows: Vec<(u64, u64)> = Vec::new();
    // The age of the file holding the attested head's line, and the `at` of its last line.
    let mut start: Option<(usize, i64)> = None;
    let opened = History::open_with(&paths.journal_dir(), id, w, |age, line| {
        let head = line.head();
        expected_found |= want.is_some_and(|e| e.seq == head.seq && e.hash == line.hash.as_str());
        if attested == Some(head) || start.is_some_and(|(f, _)| f == age) {
            start = Some((age, line.at));
        }
        taken |=
            line.event == Event::SnapshotTaken && taken_subject.as_ref() == Some(&line.subject);
        if line.event == Event::JournalRejected {
            if let Some(cut) = line.subject.get("after_seq").and_then(Value::as_u64) {
                windows.push((cut, line.seq));
            }
        }
    });
    // The fixed order: chain damage first; then a witness file that can't be read; then the
    // journal's verdict on the witness; the store's failure (read above) last.
    let verdict = |e: &JournalError| {
        matches!(
            e,
            JournalError::BehindWitness { .. } | JournalError::WitnessMismatch { .. }
        )
    };
    let history = match opened {
        Err(e) if !verdict(&e) => return Err(journal_err(slug, e)),
        r => r,
    };
    let witness = witness.map_err(|e| journal_err(slug, e))?;
    let history = history.map_err(|e| journal_err(slug, e))?;
    if let (Some(w), None) = (witness, &history) {
        return Err(damaged_at(slug, w.seq));
    }
    let m = meta?;
    if let Some(e) = want.filter(|_| !expected_found) {
        let m = format!(
            "The revocation journal for {slug} doesn't match the last off-box copy at entry {}.",
            e.seq
        );
        return Err(refuse(
            ErrorCode::Conflict,
            "/args/expected_journal_head",
            m,
            DAMAGE_FIX,
        ));
    }
    let start = start.filter(|_| taken);
    let (mode, superseded_at) = match (&history, start) {
        (None, _) => (Mode::Missing, None),
        (Some(_), Some((0, _))) => (Mode::Complete, None),
        (Some(_), s) => (Mode::Gap, s.map(|(_, at)| at)),
    };
    if mode != Mode::Complete && !a.accept_journal_gap {
        return Err(gap(slug, mode, superseded_at, m.attested_head.is_some())?);
    }
    let unflushed = crate::unflushed::pending(paths, id);
    if mode == Mode::Complete && unflushed && !a.accept_journal_gap {
        return Err(refuse(
            ErrorCode::Conflict,
            "/args/accept_journal_gap",
            format!("Changes made in {slug} shortly before its store was put back may not have reached the revocation journal, so they can't be re-applied."),
            "If the store that was replaced still exists, put it back and start the identity service until health shows journal_pending 0 for this realm, then restore again; otherwise confirm that those changes are lost and run finalise with accept_journal_gap.",
        ));
    }
    let start = start.and(m.attested_head);
    if let Some(s) = start {
        snapshot_vs_cuts(slug, s.seq, a.replay_until_seq, &windows)?;
    }
    Ok(Coverage {
        mode,
        start,
        old: history.map(|h| h.head()),
        prior_epoch: m.restore_epoch,
        generation: m.data_generation,
        unflushed,
    })
}

#[cfg(test)]
#[path = "checks_tests.rs"]
mod tests;
