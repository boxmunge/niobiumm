//! A journal file: exclusive `flock`, a verified cached head, fsynced appends and the
//! crash-recovery tail fix (spec §4.3).
use crate::chain::{ChainState, Kind};
use crate::error::JournalError;
use crate::line::{parse_line, Event, JournalLine, LineError, ZERO_HASH};
use crate::tail::{self, Verified};
use nbm_store::Head;
use nbm_types::RealmId;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Journal files are `admin`'s alone.
pub(crate) const JOURNAL_MODE: u32 = 0o600;

/// The longest line (without its `\n`) a journal may hold. Neither the spec nor the
/// contract sets one; the largest legitimate line is a `realm.applied` whose configuration
/// came from one socket request line (at most 524,288 bytes, contract §6.1), so 4 MiB leaves a wide margin
/// while bounding what one damaged or hostile line can make a reader hold.
pub const MAX_LINE_BYTES: u64 = 4 * 1024 * 1024;

/// The result of reading a file from the start.
pub(crate) struct Scan {
    /// The chain state after the last complete line, with where that line is.
    pub(crate) verified: Verified,
    /// Where a trailing partial line starts, if there is one.
    pub(crate) torn_at: Option<u64>,
}

/// Reads and verifies every complete line, calling `each(line, bytes_without_newline)`.
pub(crate) fn scan(
    path: &Path,
    file: &File,
    kind: Kind,
    mut each: impl FnMut(&JournalLine, &[u8]) -> Result<(), JournalError>,
) -> Result<Scan, JournalError> {
    let io_err = |e| JournalError::io(path, e);
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(0)).map_err(io_err)?;
    let mut verified = Verified::new(kind);
    let mut buf = Vec::new();
    let mut offset: u64 = 0;
    let mut line_no: u64 = 0;
    loop {
        buf.clear();
        let n = (&mut reader)
            .take(MAX_LINE_BYTES.saturating_add(1))
            .read_until(b'\n', &mut buf)
            .map_err(io_err)?;
        let Some((last, body)) = buf.split_last() else {
            break;
        };
        if *last != b'\n' {
            if u64::try_from(buf.len()).map_or(true, |len| len > MAX_LINE_BYTES) {
                let reason = format!("the line is longer than {MAX_LINE_BYTES} bytes");
                return Err(JournalError::corrupt(
                    path,
                    line_no.saturating_add(1),
                    reason,
                ));
            }
            return Ok(Scan {
                verified,
                torn_at: Some(offset),
            });
        }
        line_no = line_no.saturating_add(1);
        #[cfg(test)]
        crate::tail::tests::LINES_READ.with(|c| c.set(c.get().saturating_add(1)));
        let (line, hash) = parse_line(body).map_err(|e| match e {
            LineError::TooNew(jv) => JournalError::TooNew {
                path: path.to_path_buf(),
                line: line_no,
                jv,
            },
            LineError::Bad(r) => JournalError::corrupt(path, line_no, r),
        })?;
        verified
            .state
            .accept_hashed(&line, hash)
            .map_err(|r| JournalError::corrupt(path, line_no, r))?;
        each(&line, body)?;
        let n =
            u64::try_from(n).map_err(|_| JournalError::corrupt(path, line_no, "line length"))?;
        verified.saw(&line, offset, n);
        offset = offset.saturating_add(n);
    }
    Ok(Scan {
        verified,
        torn_at: None,
    })
}

fn scan_complete(path: &Path, kind: Kind) -> Result<ChainState, JournalError> {
    let file = File::open(path).map_err(|e| JournalError::io(path, e))?;
    let s = scan(path, &file, kind, |_, _| Ok(()))?;
    match s.torn_at {
        Some(offset) => Err(JournalError::Torn {
            path: path.to_path_buf(),
            offset,
        }),
        None => Ok(s.verified.state),
    }
}

/// Every line of a verified file that ends in a complete line.
pub(crate) fn read_lines(path: &Path, kind: Kind) -> Result<Vec<JournalLine>, JournalError> {
    let file = File::open(path).map_err(|e| JournalError::io(path, e))?;
    let mut lines = Vec::new();
    let s = scan(path, &file, kind, |line, _| {
        lines.push(line.clone());
        Ok(())
    })?;
    match s.torn_at {
        Some(offset) => Err(JournalError::Torn {
            path: path.to_path_buf(),
            offset,
        }),
        None => Ok(lines),
    }
}

/// What a read-only pass over a realm journal found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// The last complete line's head (`seq` 0 and the zero hash when empty).
    pub head: Head,
    /// The last complete line's `at`; `None` for an empty journal.
    pub last_at: Option<i64>,
    /// The file ends in a partial line.
    pub torn: bool,
    /// The `at` of the latest `journal.refused` line, if any.
    pub last_refused_at: Option<i64>,
}

fn other(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// A rescan failure as an `io::Error`: only a failed verification (chain, canonical form,
/// sequence) is `InvalidData`, which callers treat as tampering; a read failure keeps its
/// own kind, and a line from a newer version is `Unsupported` (not tampering: the realm is
/// `journal_too_new`), so both are retried rather than blamed on the file's contents.
fn scan_failure(e: JournalError) -> io::Error {
    match e {
        JournalError::Io { source, .. } => source,
        e @ JournalError::TooNew { .. } => {
            io::Error::new(io::ErrorKind::Unsupported, e.to_string())
        }
        other_err => other(other_err.to_string()),
    }
}

/// An open journal file. While it exists it holds an exclusive `flock` on the file; the
/// head is read from the file once and then kept up to date by `append`.
#[derive(Debug)]
pub struct JournalFile {
    path: PathBuf,
    file: File,
    /// The verified chain state and where the last complete line is.
    v: Verified,
    torn_at: Option<u64>,
    /// An append failed part-way: the cached head may be wrong until `reconcile_tail`.
    poisoned: bool,
}

/// Whether a whole file ending at `head`, whose line at the witness `seq` has the hash
/// `found`, extends `witness`.
pub(crate) fn extends(
    path: &Path,
    head: Head,
    found: Option<[u8; 32]>,
    witness: Head,
) -> Result<Head, JournalError> {
    if head.seq < witness.seq {
        return Err(JournalError::BehindWitness {
            path: path.to_path_buf(),
            file_seq: head.seq,
            witness_seq: witness.seq,
        });
    }
    if found != Some(witness.hash) {
        return Err(JournalError::WitnessMismatch {
            path: path.to_path_buf(),
            seq: witness.seq,
        });
    }
    Ok(head)
}

/// One read's summary, a torn tail's offset, and the hash of the line at the asked seq.
type Pass = (Summary, Option<u64>, Option<[u8; 32]>);

/// [`JournalFile::verify_against_witness`]'s verdict from one read of the file.
fn verdict(
    path: &Path,
    s: &Summary,
    torn_at: Option<u64>,
    found: Option<[u8; 32]>,
    witness: Head,
) -> Result<Head, JournalError> {
    match torn_at {
        Some(offset) => Err(JournalError::Torn {
            path: path.to_path_buf(),
            offset,
        }),
        None => extends(path, s.head, found, witness),
    }
}

impl JournalFile {
    /// Creates a new, empty realm journal. Fails if the file exists: a missing journal for
    /// an existing realm is a gap (spec §11), never something to paper over.
    ///
    /// # Errors
    /// `Io` (including when the file already exists) or `Locked`.
    pub fn create(path: &Path) -> Result<Self, JournalError> {
        Self::create_kind(path, Kind::Realm)
    }

    /// Opens an existing realm journal, locks it and verifies the whole chain. A trailing
    /// partial line is allowed here (see [`JournalFile::torn_tail`]) so that recovery can
    /// fix it; `append` refuses until it has.
    ///
    /// # Errors
    /// `Io`, `Locked`, `TooNew` or `Corrupt`.
    pub fn open(path: &Path) -> Result<Self, JournalError> {
        Self::open_kind(path, Kind::Realm)
    }

    pub(crate) fn create_kind(path: &Path, kind: Kind) -> Result<Self, JournalError> {
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(true)
            .mode(JOURNAL_MODE)
            .open(path)
            .map_err(|e| JournalError::io(path, e))?;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| JournalError::io(dir, e))?;
        Self::locked(path, file, kind)
    }

    pub(crate) fn open_kind(path: &Path, kind: Kind) -> Result<Self, JournalError> {
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(path)
            .map_err(|e| JournalError::io(path, e))?;
        Self::locked(path, file, kind)
    }

    fn locked(path: &Path, file: File, kind: Kind) -> Result<Self, JournalError> {
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(JournalError::Locked {
                    path: path.to_path_buf(),
                })
            }
            Err(TryLockError::Error(e)) => return Err(JournalError::io(path, e)),
        }
        // A file unchanged since this process last verified it needs no second pass.
        let (v, torn_at) = match tail::lookup(path, &file, kind) {
            Some(v) => (v, None),
            None => {
                let s = scan(path, &file, kind, |_, _| Ok(()))?;
                if s.torn_at.is_none() {
                    tail::record(path, &file, &s.verified);
                }
                (s.verified, s.torn_at)
            }
        };
        Ok(Self {
            path: path.to_path_buf(),
            file,
            v,
            torn_at,
            poisoned: false,
        })
    }

    /// The last complete line's `seq` and hash (`seq` 0 and zero hash when empty).
    #[must_use]
    pub fn head(&self) -> Head {
        self.v.state.head
    }

    /// The last complete line's `at`; `None` while the journal is empty.
    #[must_use]
    pub fn last_at(&self) -> Option<i64> {
        self.v.last_at
    }

    /// The realm named by the journal's lines; `None` while it is empty.
    #[must_use]
    pub fn realm_id(&self) -> Option<&RealmId> {
        self.v.state.realm_id.as_ref()
    }

    /// The byte offset of a trailing partial line, if the file has one.
    #[must_use]
    pub fn torn_tail(&self) -> Option<u64> {
        self.torn_at
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The locked file handle, for the raw export copy, which reads it with `read_at`.
    /// Whether the path still names the file this handle holds (same device and inode).
    pub(crate) fn is_at_path(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        match (self.file.metadata(), std::fs::metadata(&self.path)) {
            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
            _ => false,
        }
    }

    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    /// An append failed part-way and the file must be reconciled before the next one.
    pub(crate) fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Syncs everything the file holds, as read at open: a line an earlier process wrote but
    /// could not sync may so far be in the page cache only. A failure leaves the handle as
    /// after a failed append (poisoned), so nothing is decided from its lines in this process.
    ///
    /// # Errors
    /// The sync's error.
    pub(crate) fn sync_or_poison(&mut self) -> io::Result<()> {
        sync_data(&self.file, &self.path).inspect_err(|_| self.poisoned = true)
    }

    pub(crate) fn chain_state(&self) -> &ChainState {
        &self.v.state
    }

    /// Verifies a realm journal's whole chain without locking it, returning its head.
    ///
    /// # Errors
    /// `Io`, `Torn` (a trailing partial line), `TooNew` or `Corrupt`.
    pub fn verify_chain(path: &Path) -> Result<Head, JournalError> {
        scan_complete(path, Kind::Realm).map(|s| s.head)
    }

    /// Verifies a realm journal's chain without locking it and reports where it ends. A
    /// trailing partial line is reported, not refused.
    ///
    /// # Errors
    /// `Io`, `TooNew` or `Corrupt`.
    pub fn summarise(path: &Path) -> Result<Summary, JournalError> {
        Self::pass(path, None, true).map(|(s, _, _)| s)
    }

    /// As [`JournalFile::summarise`], plus, with a `witness`,
    /// [`JournalFile::verify_against_witness`]'s verdict on it from the same pass.
    ///
    /// # Errors
    /// As [`JournalFile::summarise`]; the verdict's as `verify_against_witness`'s.
    pub fn summarise_against(
        path: &Path,
        witness: Option<Head>,
    ) -> Result<(Summary, Option<Result<Head, JournalError>>), JournalError> {
        let (s, torn_at, found) = Self::pass(path, witness.map(|w| w.seq), true)?;
        let verdict = witness.map(|w| verdict(path, &s, torn_at, found, w));
        Ok((s, verdict))
    }

    /// One read: the summary, a torn tail's offset, and the hash of the line at seq `at`.
    /// With `cached`, a file unchanged since this process last verified it is not read
    /// again when that is enough to answer.
    fn pass(path: &Path, at: Option<u64>, cached: bool) -> Result<Pass, JournalError> {
        let file = File::open(path).map_err(|e| JournalError::io(path, e))?;
        if cached {
            if let Some(v) = tail::lookup(path, &file, Kind::Realm) {
                let head = v.state.head;
                let found = match at {
                    None => Some(None),
                    Some(0) => Some(Some(ZERO_HASH)),
                    Some(seq) if seq == head.seq => Some(Some(head.hash)),
                    Some(_) => None,
                };
                if let Some(found) = found {
                    let summary = Summary {
                        head,
                        last_at: v.last_at,
                        torn: false,
                        last_refused_at: v.last_refused_at,
                    };
                    return Ok((summary, None, found));
                }
            }
        }
        let mut found = (at == Some(0)).then_some(ZERO_HASH);
        let s = scan(path, &file, Kind::Realm, |line, _| {
            if Some(line.seq) == at {
                found = Some(line.head().hash);
            }
            Ok(())
        })?;
        if cached && s.torn_at.is_none() {
            tail::record(path, &file, &s.verified);
        }
        let summary = Summary {
            head: s.verified.state.head,
            last_at: s.verified.last_at,
            torn: s.torn_at.is_some(),
            last_refused_at: s.verified.last_refused_at,
        };
        Ok((summary, s.torn_at, found))
    }

    /// The `config` of the realm journal's last `realm.applied` line, if any. A trailing
    /// partial line is ignored (spec §2.2: the registry lists a realm without a configuration
    /// file with the gate hosts from here).
    ///
    /// # Errors
    /// `Io`, `TooNew` or `Corrupt`.
    pub fn last_applied_config(path: &Path) -> Result<Option<serde_json::Value>, JournalError> {
        let file = File::open(path).map_err(|e| JournalError::io(path, e))?;
        let mut last = None;
        scan(path, &file, Kind::Realm, |line, _| {
            if line.event == Event::RealmApplied {
                last = line.subject.get("config").cloned();
            }
            Ok(())
        })?;
        Ok(last)
    }

    /// Verifies the chain and that it extends `witness`: the line at the witness `seq`
    /// carries the witness hash (spec §11 check 2).
    ///
    /// # Errors
    /// As [`JournalFile::verify_chain`], plus `BehindWitness` or `WitnessMismatch`.
    pub fn verify_against_witness(path: &Path, witness: Head) -> Result<Head, JournalError> {
        let (s, torn_at, found) = Self::pass(path, Some(witness.seq), false)?;
        verdict(path, &s, torn_at, found, witness)
    }

    /// Appends `lines`, which must extend the head, then fsyncs.
    ///
    /// # Errors
    /// `InvalidInput` if a line doesn't follow the chain or the file has a torn tail or a
    /// failed append (run `reconcile_tail` first); any write or fsync error.
    pub fn append(&mut self, lines: &[JournalLine]) -> io::Result<()> {
        if let Some(offset) = self.torn_at {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} has a partial line at byte {offset}; reconcile its tail first",
                    self.path.display()
                ),
            ));
        }
        if self.poisoned {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "an earlier append to {} failed; reconcile its tail first",
                    self.path.display()
                ),
            ));
        }
        let mut next = self.v.clone();
        let mut bytes = Vec::new();
        for line in lines {
            next.state.accept(line).map_err(|r| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("line seq {} can't be appended: {r}", line.seq),
                )
            })?;
            let one = line.to_line_bytes();
            let (offset, len) = (next.end(), u64::try_from(one.len()).unwrap_or(u64::MAX));
            next.saw(line, offset, len);
            bytes.extend_from_slice(&one);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        // O_APPEND: the bytes land at the end, which we alone write while holding the lock.
        let written = (&self.file)
            .write_all(&bytes)
            .and_then(|()| sync_data(&self.file, &self.path));
        match written {
            Ok(()) => {
                self.v = next;
                tail::record(&self.path, &self.file, &self.v);
                Ok(())
            }
            Err(e) => {
                // A write that left the file exactly as it was (a full disk refuses the first
                // byte) changes nothing; anything else needs `reconcile_tail`.
                let untouched = self.file.metadata().is_ok_and(|m| m.len() == self.v.end());
                if !untouched {
                    self.poisoned = true;
                    tail::forget(&self.path);
                }
                Err(e)
            }
        }
    }

    /// Makes the file end with exactly `expected` (an intent's recorded lines, contiguous):
    /// truncates a trailing partial line, checks that every recorded line already present
    /// is byte-identical, and appends the ones that are missing. Never doubles a line.
    ///
    /// # Errors
    /// `InvalidData` if the file diverges from `expected` or fails verification; any I/O
    /// error.
    pub fn reconcile_tail(&mut self, expected: &[JournalLine]) -> io::Result<()> {
        let first = expected.first().map_or(u64::MAX, |l| l.seq);
        let mut present: Vec<(u64, Vec<u8>)> = Vec::new();
        tail::forget(&self.path);
        let s = scan(&self.path, &self.file, self.v.state.kind, |line, bytes| {
            if line.seq >= first {
                present.push((line.seq, bytes.to_vec()));
            }
            Ok(())
        })
        .map_err(scan_failure)?;
        if let Some(offset) = s.torn_at {
            self.file.set_len(offset)?;
            self.file.sync_all()?;
        }
        self.v = s.verified;
        self.torn_at = None;
        self.poisoned = false;

        let last = expected.last().map_or(0, |l| l.seq);
        if self.v.state.head.seq > last && !expected.is_empty() {
            return Err(other(format!(
                "{} has lines after seq {last}, the end of the recorded lines",
                self.path.display()
            )));
        }
        for (seq, bytes) in &present {
            let want = expected
                .iter()
                .find(|l| l.seq == *seq)
                .map(JournalLine::to_line_bytes);
            let matches = want.is_some_and(|w| w.strip_suffix(b"\n") == Some(bytes.as_slice()));
            if !matches {
                return Err(other(format!(
                    "{} line seq {seq} differs from the recorded line",
                    self.path.display()
                )));
            }
        }
        let head = self.v.state.head.seq;
        let missing: Vec<JournalLine> = expected.iter().filter(|l| l.seq > head).cloned().collect();
        self.append(&missing)?;
        tail::record(&self.path, &self.file, &self.v);
        Ok(())
    }
}

/// Syncs an append's bytes. Test hook: with `test-hooks`, `NBM_TEST_FAIL_SYNC` naming this
/// file makes the sync fail after the bytes were written, as a failing disk can.
fn sync_data(file: &File, path: &Path) -> io::Result<()> {
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("NBM_TEST_FAIL_SYNC").is_some_and(|p| Path::new(&p) == path) {
        return Err(io::Error::other("test hook: the sync failed"));
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = path;
    file.sync_data()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn rescan_failures_split_verification_from_io() {
        let path = PathBuf::from("/x/realm.jsonl");
        let io_err = JournalError::io(&path, io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(scan_failure(io_err).kind(), io::ErrorKind::PermissionDenied);
        let corrupt = JournalError::corrupt(&path, 3, "chain");
        assert_eq!(scan_failure(corrupt).kind(), io::ErrorKind::InvalidData);
        let too_new = JournalError::TooNew {
            path: path.clone(),
            line: 1,
            jv: 9,
        };
        assert_eq!(scan_failure(too_new).kind(), io::ErrorKind::Unsupported);
    }
}
