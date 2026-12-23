//! A realm's journal history: the current file plus every superseded file linked through a
//! `journal.started` first line, verified and read oldest first.
//!
//! It streams: nothing but the file list and the current head stays in memory. A linked
//! file that doesn't exist ends the chain (a rebuilt box keeps only the current file); a
//! linked file whose last line isn't the link's head is damage.
use crate::chain::Kind;
use crate::error::JournalError;
use crate::file::{extends, scan};
use crate::line::{parse_hex32, Event, JournalLine, ZERO_HASH};
use nbm_store::Head;
use nbm_types::{NbmError, RealmId};
use serde_json::Value;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// The verified history of one realm's journal.
#[derive(Debug, Clone)]
pub struct History {
    /// Oldest first; the current `<realm_id>.jsonl` last.
    files: Vec<PathBuf>,
    /// The current file's head.
    head: Head,
}

/// The name a re-anchor gives the file it sets aside: `<realm_id>.jsonl.superseded-<stamp>`,
/// where `stamp` is `yyyymmddThhmmssZ`.
#[must_use]
pub fn superseded_name(realm_id: &RealmId, stamp: &str) -> String {
    format!("{realm_id}.jsonl.superseded-{stamp}")
}

/// Exactly [`superseded_name`]'s shape for this realm: so a link can't leave the journal
/// directory, name another realm's file, or name the current file.
pub(crate) fn is_superseded_name(realm_id: &RealmId, name: &str) -> bool {
    let Some(stamp) = name.strip_prefix(&superseded_name(realm_id, "")) else {
        return false;
    };
    let b = stamp.as_bytes();
    b.len() == 16
        && b.iter().enumerate().all(|(i, c)| match i {
            8 => *c == b'T',
            15 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
}

/// Opens `path`; `None` when it doesn't exist.
fn open_file(path: &Path) -> Result<Option<File>, JournalError> {
    match File::open(path) {
        Ok(f) => Ok(Some(f)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(JournalError::io(path, e)),
    }
}

/// Verifies one whole file (a partial last line is `Torn`), calling `each` per line. Returns
/// the first line and the head.
fn verify(
    path: &Path,
    file: &File,
    mut each: impl FnMut(&JournalLine) -> Result<(), JournalError>,
) -> Result<(Option<JournalLine>, Head), JournalError> {
    let mut first = None;
    let s = scan(path, file, Kind::Realm, |line, _| {
        if first.is_none() {
            first = Some(line.clone());
        }
        each(line)
    })?;
    if let Some(offset) = s.torn_at {
        return Err(JournalError::Torn {
            path: path.to_path_buf(),
            offset,
        });
    }
    Ok((first, s.verified.state.head))
}

/// The superseded file `first` links to and the head that file must end at; `None` when
/// the file doesn't start with a linking `journal.started`.
fn link(
    realm_id: &RealmId,
    path: &Path,
    first: &JournalLine,
) -> Result<Option<(String, Head)>, JournalError> {
    let bad = |reason: String| JournalError::corrupt(path, 1, reason);
    if first.realm_id != *realm_id {
        return Err(bad(format!("the journal belongs to {}", first.realm_id)));
    }
    if first.event != Event::JournalStarted {
        return Ok(None);
    }
    let field = |k: &str| first.subject.get(k);
    let Some(name) = field("superseded_file").and_then(Value::as_str) else {
        return Ok(None);
    };
    if !is_superseded_name(realm_id, name) {
        return Err(bad(format!(
            "journal.started names {name:?}, not a superseded file of this realm"
        )));
    }
    let seq = field("superseded_last_seq").and_then(Value::as_u64);
    let hash = field("superseded_last_hash")
        .and_then(Value::as_str)
        .and_then(parse_hex32);
    match (seq, hash) {
        (Some(seq), Some(hash)) => Ok(Some((name.to_owned(), Head { seq, hash }))),
        _ => Err(bad("journal.started has a partial link".into())),
    }
}

impl History {
    /// Reads and verifies `<realm_id>.jsonl` and every file linked from it. `None` when the
    /// current file doesn't exist.
    ///
    /// # Errors
    /// `Io`, `Torn`, `TooNew`, or `Corrupt` (a bad line, a link outside the superseded
    /// pattern, or a linked file that doesn't end at the link's head: line 1 of the linker).
    pub fn open(journal_dir: &Path, realm_id: &RealmId) -> Result<Option<History>, JournalError> {
        Self::open_with(journal_dir, realm_id, None, |_, _| {})
    }

    /// As [`History::open`], calling `each(age, line)` on each verified line in the same
    /// pass: the newest file first (`age` 0 is the current file, 1 the file it links to, and
    /// so on), each file's lines in order. Then, from the same pass, as
    /// [`JournalFile::verify_against_witness`](crate::JournalFile::verify_against_witness)
    /// on the current file when there is one and a `witness`. `each` may have seen lines of
    /// a history that then fails: nothing it gathers counts unless this returns `Ok`.
    ///
    /// # Errors
    /// As [`History::open`], then `BehindWitness` or `WitnessMismatch`.
    pub fn open_with(
        journal_dir: &Path,
        realm_id: &RealmId,
        witness: Option<Head>,
        mut each: impl FnMut(usize, &JournalLine),
    ) -> Result<Option<History>, JournalError> {
        let current = journal_dir.join(format!("{realm_id}.jsonl"));
        let want = witness.map_or(0, |w| w.seq);
        // The current file's line at the witness seq.
        let mut found = (want == 0).then_some(ZERO_HASH);
        let mut path = current.clone();
        let mut files: Vec<PathBuf> = Vec::new();
        let mut head = None;
        // The linking file and the head its link names.
        let mut expect: Option<(PathBuf, Head)> = None;
        loop {
            let Some(file) = open_file(&path)? else {
                if files.is_empty() {
                    return Ok(None);
                }
                break;
            };
            let (first, last) = verify(&path, &file, |l| {
                if files.is_empty() && l.seq == want {
                    found = Some(l.head().hash);
                }
                each(files.len(), l);
                Ok(())
            })?;
            if let Some((linker, want)) = expect.take() {
                if last != want {
                    let reason = format!("the linked file ends at seq {}, not the link", last.seq);
                    return Err(JournalError::corrupt(&linker, 1, reason));
                }
            }
            head.get_or_insert(last);
            files.push(path.clone());
            let Some(first) = first else {
                break;
            };
            match link(realm_id, &path, &first)? {
                None => break,
                Some((name, want)) => {
                    // Seqs fall strictly from file to file, so the walk ends.
                    expect = Some((path, want));
                    path = journal_dir.join(name);
                }
            }
        }
        files.reverse();
        if let (Some(w), Some(h)) = (witness, head) {
            extends(&current, h, found, w)?;
        }
        Ok(head.map(|head| History { files, head }))
    }

    #[must_use]
    pub fn files(&self) -> &[PathBuf] {
        &self.files
    }

    #[must_use]
    pub fn head(&self) -> Head {
        self.head
    }

    /// Streams every line, oldest file first, with the index of its file in [`files`].
    /// Each file is verified again as it is read, each one must continue the last, and the
    /// current file must still end at [`History::head`].
    ///
    /// `f` sees a line before the lines after it are checked, so damage found later ends
    /// the walk after `f` has seen earlier lines. Callers must not commit any effect of the
    /// walk until `for_each` returns `Ok`.
    ///
    /// # Errors
    /// The first error from `f`, or any verification error as in [`History::open`]
    /// (`Corrupt` when the current file no longer ends at the opened head, at its last line).
    ///
    /// [`files`]: History::files
    pub fn for_each(
        &self,
        mut f: impl FnMut(usize, &JournalLine) -> Result<(), NbmError>,
    ) -> Result<(), NbmError> {
        let mut prev: Option<Head> = None;
        // The last file read and its line count, for the final head check.
        let mut end: Option<(&Path, u64)> = None;
        for (i, path) in self.files.iter().enumerate() {
            let file = File::open(path).map_err(|e| JournalError::io(path, e))?;
            let mut failed = None;
            let mut count: u64 = 0;
            let walked = verify(path, &file, |line| {
                count = count.saturating_add(1);
                let breaks = prev.take().is_some_and(|p| {
                    line.prev_bytes() != p.hash || Some(line.seq) != p.seq.checked_add(1)
                });
                if breaks {
                    return Err(JournalError::corrupt(
                        path,
                        1,
                        "no longer continues its link",
                    ));
                }
                f(i, line).map_err(|e| {
                    failed = Some(e);
                    JournalError::corrupt(path, 0, "stopped by the caller")
                })
            });
            if let Some(e) = failed {
                return Err(e);
            }
            let (first, last) = walked?;
            if i > 0 && first.is_none() {
                return Err(JournalError::corrupt(path, 1, "is now empty").into());
            }
            prev = Some(last);
            end = Some((path, count));
        }
        match (prev, end) {
            (Some(last), Some((path, count))) if last != self.head => {
                let reason = format!(
                    "ends at seq {}, not at seq {} where the history was opened",
                    last.seq, self.head.seq
                );
                Err(JournalError::corrupt(path, count.max(1), reason).into())
            }
            _ => Ok(()),
        }
    }
}
