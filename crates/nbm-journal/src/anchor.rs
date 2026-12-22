//! The re-anchor: a fresh current file holding one `journal.started` line, with
//! the old file kept under its superseded name and linked from that line.
use crate::chain::{ChainState, Kind};
use crate::error::JournalError;
use crate::fault_point;
use crate::file::{JournalFile, JOURNAL_MODE};
use crate::history::{is_superseded_name, superseded_name};
use crate::line::{hex_sha, Event, JournalLine, Origin, ZERO_HASH};
use nbm_store::Head;
use nbm_types::{ErrorCode, NbmError, RealmId};
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// A planned re-anchor: the `journal.started` line and the name the old file gets (`None`
/// when there is no old file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    pub line: JournalLine,
    pub superseded: Option<String>,
}

impl Anchor {
    /// Plans the line that follows `old` (the current file's head), or starts at seq 1 with
    /// a zero `prev` and null links when there is no old file. `stamp` is
    /// `yyyymmddThhmmssZ`, for the superseded name.
    ///
    /// # Errors
    /// `internal` when `stamp` doesn't give a superseded name or `seq` would overflow.
    pub fn plan(
        realm_id: &RealmId,
        old: Option<Head>,
        stamp: &str,
        at: i64,
        actor: Value,
    ) -> Result<Anchor, NbmError> {
        let fail = |m: &str| NbmError::new(ErrorCode::Internal, None, m, "Report this as a bug.");
        let superseded = old.map(|_| superseded_name(realm_id, stamp));
        if superseded
            .as_ref()
            .is_some_and(|n| !is_superseded_name(realm_id, n))
        {
            return Err(fail("the re-anchor stamp is malformed"));
        }
        let subject = json!({
            "superseded_file": superseded,
            "superseded_last_seq": old.map(|h| h.seq),
            "superseded_last_hash": old.map(|h| hex_sha(&h.hash).as_str().to_owned()),
        });
        let zero = Head {
            seq: 0,
            hash: ZERO_HASH,
        };
        let line = JournalLine::seal(
            old.unwrap_or(zero),
            at,
            Origin::Admin,
            realm_id,
            Event::JournalStarted,
            subject,
            actor,
            json!({}),
        )
        .ok_or_else(|| fail("the journal seq overflows"))?;
        Ok(Anchor { line, superseded })
    }

    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({"line": self.line.to_value(), "superseded": self.superseded})
    }

    /// Reads a recorded plan back, checking the line as a journal's first line and that
    /// `superseded` is the name the line links.
    ///
    /// # Errors
    /// Why the record isn't a valid plan.
    pub fn from_value(v: &Value) -> Result<Anchor, String> {
        let line: JournalLine = serde_json::from_value(v.get("line").cloned().unwrap_or_default())
            .map_err(|e| format!("anchor line: {e}"))?;
        ChainState::new(Kind::Realm).accept(&line)?;
        if line.event != Event::JournalStarted {
            return Err("the anchor line isn't journal.started".into());
        }
        let superseded = match v.get("superseded") {
            Some(Value::Null) => None,
            Some(Value::String(s)) if is_superseded_name(&line.realm_id, s) => Some(s.clone()),
            _ => return Err("anchor superseded must be null or a superseded name".into()),
        };
        if line.subject.get("superseded_file").and_then(Value::as_str) != superseded.as_deref() {
            return Err("anchor superseded differs from the line's link".into());
        }
        Ok(Anchor { line, superseded })
    }
}

fn invalid(path: &Path, msg: &str) -> JournalError {
    JournalError::io(
        path,
        io::Error::new(io::ErrorKind::InvalidData, msg.to_owned()),
    )
}

fn io_at(p: &Path) -> impl Fn(io::Error) -> JournalError + '_ {
    move |e| JournalError::io(p, e)
}

fn sync_dir(dir: &Path) -> Result<(), JournalError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_at(dir))
}

fn exists(path: &Path) -> Result<bool, JournalError> {
    path.try_exists().map_err(io_at(path))
}

/// Whether `path` starts with exactly `want`.
fn starts_with(path: &Path, want: &[u8]) -> Result<bool, JournalError> {
    let mut got = Vec::with_capacity(want.len());
    let file = File::open(path).map_err(io_at(path))?;
    let limit = u64::try_from(want.len()).map_err(|e| invalid(path, &e.to_string()))?;
    file.take(limit)
        .read_to_end(&mut got)
        .map_err(io_at(path))?;
    Ok(got == want)
}

/// Performs the re-anchor `a`, idempotently from whatever an interrupted run left: done if
/// the current file starts with the plan's line; otherwise writes the temp file, renames
/// the current file aside, renames the temp into place and fsyncs the directory.
///
/// # Errors
/// `Io` (`InvalidData` when the superseded name is taken, the old file is gone or no longer
/// ends at the plan's link, or the plan has no old file but the realm has one), or the old
/// file's verification error.
///
/// The caller holds finalise exclusion: nothing else writes the journal directory meanwhile.
pub fn reanchor(journal_dir: &Path, realm_id: &RealmId, a: &Anchor) -> Result<Head, JournalError> {
    let cur = journal_dir.join(format!("{realm_id}.jsonl"));
    if a.line.realm_id != *realm_id {
        return Err(invalid(&cur, "the re-anchor plan is for another realm"));
    }
    let want = a.line.to_line_bytes();
    let has_cur = exists(&cur)?;
    if has_cur && starts_with(&cur, &want)? {
        // An interrupted run may have renamed without the directory fsync.
        sync_dir(journal_dir)?;
        return Ok(a.line.head());
    }
    let aside = a.superseded.as_ref().map(|n| journal_dir.join(n));
    let has_aside = aside.as_deref().map(exists).transpose()?;
    // The old file: still current, or already set aside by an interrupted run.
    let old = match (&aside, has_cur, has_aside) {
        (None, false, _) => None,
        (Some(_), true, Some(false)) => Some(cur.as_path()),
        (Some(s), false, Some(true)) => Some(s.as_path()),
        (Some(s), true, _) => return Err(invalid(s, "the superseded name is taken")),
        (Some(s), false, _) => return Err(invalid(s, "the journal to set aside is gone")),
        (None, true, _) => return Err(invalid(&cur, "the plan has no old journal")),
    };
    if let Some(p) = old {
        let link = a.line.seq.checked_sub(1).map(|seq| Head {
            seq,
            hash: a.line.prev_bytes(),
        });
        if Some(JournalFile::verify_chain(p)?) != link {
            return Err(invalid(p, "the journal doesn't end at the plan's link"));
        }
    }
    let tmp = journal_dir.join(format!("{realm_id}.jsonl.anchor"));
    // A stale temp (or a symlink there) is removed, never followed: `create_new` is O_EXCL.
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(JournalError::io(&tmp, e)),
        _ => {}
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(JOURNAL_MODE)
        .open(&tmp)
        .map_err(io_at(&tmp))?;
    f.write_all(&want)
        .and_then(|()| f.sync_all())
        .map_err(io_at(&tmp))?;
    fault_point!("finalise.anchor_tmp");
    if let (Some(s), true) = (&aside, has_cur) {
        std::fs::rename(&cur, s).map_err(io_at(&cur))?;
        // Durable before the swap, so no reordering can lose the old file.
        sync_dir(journal_dir)?;
        fault_point!("finalise.anchor_aside");
    }
    std::fs::rename(&tmp, &cur).map_err(io_at(&tmp))?;
    sync_dir(journal_dir)?;
    fault_point!("finalise.anchor_swapped");
    Ok(a.line.head())
}
