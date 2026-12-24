//! Finalise checks 1–3 (contract v2 §9.3): the journal chain and its witness,
//! `expected_journal_head`, the restored store, and the gap classification. Read-only: a
//! failed check changes nothing.
use super::{not_ready, refuse, Args};
use crate::paths::Paths;
use crate::timefmt::rfc3339;
use nbm_journal::file::MAX_LINE_BYTES;
use nbm_journal::{
    read_gen, read_head, witness_gen_path, Anchor, Event, History, JournalError, JournalFile,
    JournalLine,
};
use nbm_store::witness::{head_to_value, hex32};
use nbm_store::{audit, content, meta, restore, Head, Meta, StoreError};
use nbm_types::{ErrorCode, NbmError, RealmId};
use rusqlite::Transaction;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::time::{Duration, Instant};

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
    /// The store's member digest as check 2 read it.
    pub members: [u8; 32],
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

/// The integrity check of a store of `size` bytes ran out of its `limit` after `took`.
fn too_slow(slug: &str, size: u64, took: Duration, limit: Duration) -> NbmError {
    refuse(
        ErrorCode::ExportTooSlow,
        "/args/realm",
        format!("The restored store of {slug} holds {size} bytes, and its integrity check did not finish within the {} seconds it has ({} s elapsed): the data disk is too slow for a store of this size. Nothing was changed; this does not mean the store is damaged.", limit.as_secs(), took.as_secs()),
        "Run restore.finalise again when the disk is less busy, or give admin's data a faster disk.",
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
    store_read(paths, id, slug, false, restore::INTEGRITY_LIMIT).map(|(m, _)| m)
}

/// [`store_meta`], with the store's member digest (`nbm_store::content`) when `digest`, and
/// `limit` for the integrity check.
fn store_read(
    paths: &Paths,
    id: &RealmId,
    slug: &str,
    digest: bool,
    limit: Duration,
) -> Result<(Meta, Option<[u8; 32]>), NbmError> {
    let to_nbm = store_error(slug);
    crate::wal_verdict::own_wal(paths, id, true).map_err(|e| match e {
        StoreError::Tampered(m) => refuse(
            ErrorCode::Conflict,
            "/args/realm",
            format!("The restored store of {slug} can't be used: {m}."),
            "Put the snapshot back as contract §9.2 step 3 describes, then run restore.finalise again.",
        ),
        other => to_nbm(other),
    })?;
    let store = crate::wal_verdict::open_checked(paths, id).map_err(&to_nbm)?;
    let started = Instant::now();
    restore::integrity_check(&store, limit).map_err(|e| match e {
        StoreError::Sqlite { source, .. }
            if source.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) =>
        {
            let size = std::fs::metadata(paths.store(id)).map_or(0, |m| m.len());
            too_slow(slug, size, started.elapsed(), limit)
        }
        e => to_nbm(e),
    })?;
    store
        .read_tx(|tx| {
            audit_tail(tx)?;
            let d = digest.then(|| content::member_digest(tx)).transpose()?;
            Ok((meta::get(tx)?, d))
        })
        .map_err(&to_nbm)
}

/// The `details.content` a `snapshot.taken` entry records for a copy whose member digest is
/// `digest`.
pub(crate) fn content_detail(digest: &[u8; 32]) -> Value {
    json!({"v": content::MEMBER_DIGEST_VERSION, "sha256": hex32(digest)})
}

/// Whether the members a `snapshot.taken` entry recorded (`details.content`) differ from
/// those of the store, whose digest is `digest`. Only an entry of this binary's digest version
/// can be compared.
///
/// # Errors
/// `conflict` for an entry of another version (recorded by a newer release): it can't be
/// checked here.
fn content_changed(slug: &str, recorded: &Value, digest: &[u8; 32]) -> Result<bool, NbmError> {
    match recorded.get("v").and_then(Value::as_u64) {
        Some(v) if v == content::MEMBER_DIGEST_VERSION => Ok(*recorded != content_detail(digest)),
        v => Err(refuse(
            ErrorCode::Conflict,
            "/args/realm",
            format!(
                "The export.snapshot entry of {slug}'s restored store records its members in a form this version of admin can't check (version {}), so it can't confirm the store is that copy.",
                v.map_or_else(|| "missing".to_owned(), |v| v.to_string())
            ),
            "Finalise the restore with the release that took the snapshot, or a later one.",
        )),
    }
}

/// Whether plain flushes are stopped for low free space on the journal filesystem (or space
/// that can't be measured), which keeps a realm's unflushed record in place.
fn flush_stopped(paths: &Paths) -> bool {
    !matches!(crate::space::free(paths), Ok(free) if free >= crate::space::FLUSH_STOP_BYTES)
}

/// The refusal of a complete journal while the replaced store's staged changes may not have
/// reached it; `space` when flushing is stopped for free space, which is then the remedy.
fn unflushed_refusal(slug: &str, space: bool) -> NbmError {
    let message = format!("Changes made in {slug} shortly before its store was put back may not have reached the revocation journal, so they can't be re-applied.");
    let fix = if space {
        format!("Flushing to the journal is stopped because its filesystem has under {} MiB free (health: journal_space_low). Free space there first and let admin flush; if the store that was replaced still exists, put it back and start the identity service until health shows journal_pending 0 for this realm, then restore again. Otherwise confirm that those changes are lost and run finalise with accept_journal_gap.", crate::space::FLUSH_STOP_BYTES / (1024 * 1024))
    } else {
        "If the store that was replaced still exists, put it back and start the identity service until health shows journal_pending 0 for this realm, then restore again; otherwise confirm that those changes are lost and run finalise with accept_journal_gap.".to_owned()
    };
    refuse(
        ErrorCode::Conflict,
        "/args/accept_journal_gap",
        message,
        &fix,
    )
}

/// Why the journal doesn't cover the restored store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    Missing,
    /// The attested head is in a superseded file; the re-anchor's time.
    Superseded(i64),
    Unattested,
    NotInJournal,
    /// No witness head, beside the realm's other files on this box.
    NoWitnessHead,
}

fn gap(slug: &str, why: Why) -> Result<NbmError, NbmError> {
    let backup = || "this backup was taken".to_owned();
    let (message, time) = match why {
        Why::Superseded(at) => {
            let t = rfc3339(at)?;
            (format!("This backup of {slug} was taken before its revocation journal was re-anchored, so revocations between {t} and the re-anchor are unknown."), t)
        }
        Why::Missing => (format!("Realm {slug} has no revocation journal, so revocations made after this backup can't be re-applied."), backup()),
        Why::Unattested => (format!("The restored store of {slug} has no attested journal head (a raw copy, not an export.snapshot)."), backup()),
        Why::NotInJournal => (format!("The revocation journal of {slug} doesn't contain the restored store's attested head (a journal older than the backup, or a head no snapshot recorded)."), backup()),
        Why::NoWitnessHead => (format!("The witness head of {slug} is missing while this box still holds the realm's generation witness or configuration, so the journal can't be shown to be the last one committed."), "the end of this journal".into()),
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
/// finalise's cut (a snapshot taken between that cut and that finalise's seal). A snapshot
/// is placed by its `snapshot.taken` entry, journaled after the copy: the head it attests
/// says nothing about what was written into the store directly after that head.
fn snapshot_vs_cuts(
    slug: &str,
    taken: u64,
    until: Option<u64>,
    windows: &[(u64, u64)],
) -> Result<(), NbmError> {
    if let Some(u) = until.filter(|u| taken > *u) {
        return Err(refuse(
            ErrorCode::Conflict,
            "/args/replay_until_seq",
            format!("This backup of {slug} was journaled as taken at entry {taken}, after the cut at entry {u}, so it may already hold what the identity service wrote after the cut."),
            "Restore a snapshot whose taken_seq is at or before the cut, then run finalise again.",
        ));
    }
    match windows.iter().find(|(cut, sealed)| *cut < taken && taken < *sealed) {
        None => Ok(()),
        Some((cut, sealed)) => Err(refuse(
            ErrorCode::Conflict,
            "/args/realm",
            format!("This backup of {slug} was journaled as taken at entry {taken}, between the cut an earlier restore.finalise made at entry {cut} and that finalise's seal at entry {sealed}, so it may hold changes that finalise rejected."),
            &format!("Restore a snapshot whose taken_seq is at or before entry {cut}, or after entry {sealed}, then run finalise again."),
        )),
    }
}

/// A store whose place in the journal is unknown can't be cut: replay doesn't know where
/// to start, so nothing after the cut could be taken out of it. Nor may it hold what an
/// earlier cut rejected, unless it carries the generation the witness recorded at the
/// latest seal (a copy made after every earlier finalise).
fn unknown_vs_cuts(
    slug: &str,
    until: Option<u64>,
    windows: &[(u64, u64)],
    after_last_seal: bool,
) -> Result<(), NbmError> {
    if let Some(u) = until {
        return Err(refuse(
            ErrorCode::Conflict,
            "/args/replay_until_seq",
            format!("The restored store of {slug} can't be placed in its revocation journal, so the cut at entry {u} can't be applied to it."),
            "Restore an export.snapshot whose taken_seq is at or before the cut, with its journal, then run finalise again.",
        ));
    }
    // The history may be visited in any file order: the latest cut is the latest seal's.
    let latest = windows.iter().max_by_key(|(_, sealed)| *sealed);
    match latest.filter(|_| !after_last_seal) {
        None => Ok(()),
        Some((cut, sealed)) => Err(refuse(
            ErrorCode::Conflict,
            "/args/realm",
            format!("The restored store of {slug} can't be placed in its revocation journal, and an earlier restore.finalise cut the entries after {cut} (sealed at entry {sealed}), so this store may hold changes that finalise rejected."),
            "Restore an export.snapshot of the realm, with its journal, then run finalise again.",
        )),
    }
}

/// The realm's own files on this box beside its journal: a box that lost only the witness
/// head is not a rebuilt one.
fn lives_here(paths: &Paths, id: &RealmId) -> bool {
    let present = |p: std::path::PathBuf| p.symlink_metadata().is_ok();
    present(witness_gen_path(&paths.witness_dir(), id)) || present(paths.config(id))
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
    let read = store_read(paths, id, slug, true, restore::INTEGRITY_LIMIT);
    let (meta, digest) = match read {
        Ok((m, d)) => (Ok(m), d),
        Err(e) => (Err(e), None),
    };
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
    let mut expected_found = false;
    // The seq of the `snapshot.taken` entry naming this store, and the content it recorded.
    let mut taken: Option<u64> = None;
    let mut recorded: Option<Value> = None;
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
        if line.event == Event::SnapshotTaken && taken_subject.as_ref() == Some(&line.subject) {
            taken = Some(line.seq);
            recorded = line.details.get("content").cloned();
        }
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
    // An entry that recorded the copy's member rows places only a store that still holds
    // them; entries from before it did place by generation and head alone.
    let changed = match (&recorded, digest) {
        (Some(r), Some(d)) if taken.is_some() => content_changed(slug, r, &d)?,
        _ => false,
    };
    // Accepting a gap would not make such a store the snapshot: no confirmation waives it.
    if changed {
        return Err(refuse(
            ErrorCode::SnapshotChanged,
            "/args/realm",
            format!("The restored store of {slug} doesn't hold the members, passkeys and roles its export.snapshot held when it was taken (changed since, or not that copy)."),
            "Put the export.snapshot file back as it was exported (contract §9.2 step 3), then run restore.finalise again.",
        ));
    }
    let start = start.filter(|_| taken.is_some());
    let no_head =
        w.is_none() && history.as_ref().is_some_and(|h| h.head().seq > 0) && lives_here(paths, id);
    let why = match (&history, start) {
        (None, _) => Some(Why::Missing),
        (Some(_), Some((age, at))) if age > 0 => Some(Why::Superseded(at)),
        (Some(_), Some(_)) if no_head => Some(Why::NoWitnessHead),
        (Some(_), Some(_)) => None,
        (Some(_), None) if m.attested_head.is_none() => Some(Why::Unattested),
        (Some(_), None) => Some(Why::NotInJournal),
    };
    let mode = match why {
        None => Mode::Complete,
        Some(Why::Missing) => Mode::Missing,
        Some(_) => Mode::Gap,
    };
    // The cut tests come first: no confirmation can waive them.
    match (start.and(taken), m.attested_head) {
        (Some(t), Some(_)) => snapshot_vs_cuts(slug, t, a.replay_until_seq, &windows)?,
        _ => {
            let gen = read_gen(&paths.witness_dir(), id).ok().flatten();
            let after = gen == Some(m.data_generation);
            unknown_vs_cuts(slug, a.replay_until_seq, &windows, after)?;
        }
    }
    if let Some(why) = why.filter(|_| !a.accept_journal_gap) {
        return Err(gap(slug, why)?);
    }
    let unflushed = crate::unflushed::pending(paths, id);
    if mode == Mode::Complete && unflushed && !a.accept_journal_gap {
        return Err(unflushed_refusal(slug, flush_stopped(paths)));
    }
    let start = start.and(m.attested_head);
    Ok(Coverage {
        mode,
        start,
        old: history.map(|h| h.head()),
        prior_epoch: m.restore_epoch,
        generation: m.data_generation,
        unflushed,
        members: digest.ok_or_else(|| {
            crate::ops::commit_op::internal(
                format!("check 2 of {slug} read no member digest"),
                "Report this as a bug.",
            )
        })?,
    })
}

#[cfg(test)]
#[path = "checks_tests.rs"]
mod tests;
