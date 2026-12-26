//! Journal errors. Every variant names the file, so the operator knows where to look.
use nbm_types::{ErrorCode, NbmError};
use std::path::PathBuf;

#[derive(Debug)]
pub enum JournalError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// Another holder has the exclusive `flock`.
    Locked { path: PathBuf },
    /// The file ends in a partial line (no `\n`) starting at `offset`: an interrupted append.
    Torn { path: PathBuf, offset: u64 },
    /// A line has a journal version newer than this binary understands.
    TooNew { path: PathBuf, line: u64, jv: u64 },
    /// A line is malformed, non-canonical, or breaks the chain. `line` is 1-based.
    Corrupt {
        path: PathBuf,
        line: u64,
        reason: String,
    },
    /// The file ends before the witness head: it was truncated or replaced by an older copy.
    BehindWitness {
        path: PathBuf,
        file_seq: u64,
        witness_seq: u64,
    },
    /// The line at the witness head's `seq` has a different hash.
    WitnessMismatch { path: PathBuf, seq: u64 },
    /// A file `admin` owns (witness head, intent) has an invalid shape.
    BadRecord { path: PathBuf, reason: String },
}

impl JournalError {
    pub(crate) fn io(path: &std::path::Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    pub(crate) fn corrupt(path: &std::path::Path, line: u64, reason: impl Into<String>) -> Self {
        Self::Corrupt {
            path: path.to_path_buf(),
            line,
            reason: reason.into(),
        }
    }

    pub(crate) fn bad_record(path: &std::path::Path, reason: impl Into<String>) -> Self {
        Self::BadRecord {
            path: path.to_path_buf(),
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Locked { path } => write!(
                f,
                "{} is locked by another process (is a second admin running?)",
                path.display()
            ),
            Self::Torn { path, offset } => write!(
                f,
                "{} ends in a partial line at byte {offset} (an interrupted append)",
                path.display()
            ),
            Self::TooNew { path, line, jv } => write!(
                f,
                "{} line {line} has journal version {jv}, newer than this binary",
                path.display()
            ),
            Self::Corrupt { path, line, reason } => {
                write!(
                    f,
                    "{} line {line} failed verification: {reason}",
                    path.display()
                )
            }
            Self::BehindWitness {
                path,
                file_seq,
                witness_seq,
            } => write!(
                f,
                "{} ends at seq {file_seq}, before the witness head at seq {witness_seq}",
                path.display()
            ),
            Self::WitnessMismatch { path, seq } => write!(
                f,
                "{} line at seq {seq} does not carry the witness head's hash",
                path.display()
            ),
            Self::BadRecord { path, reason } => write!(f, "{}: {reason}", path.display()),
        }
    }
}

impl std::error::Error for JournalError {}

impl From<JournalError> for NbmError {
    fn from(e: JournalError) -> Self {
        let message = e.to_string();
        let (code, fix) = match e {
            JournalError::Io { .. } => (
                ErrorCode::Internal,
                "Check the journal and witness directory permissions and disk space, then retry.",
            ),
            JournalError::Locked { .. } => (
                ErrorCode::Internal,
                "Stop the other admin process; only one may run.",
            ),
            JournalError::Torn { .. } => (
                ErrorCode::RealmNotReady,
                "Restart admin: start-up cuts a partial last line off instance.jsonl, and an interrupted operation's intent record settles a realm journal's. If it comes back, report it with admin's log.",
            ),
            JournalError::TooNew { .. } => (
                ErrorCode::RealmNotReady,
                "Upgrade the identity service to a version that reads this journal.",
            ),
            JournalError::Corrupt { .. }
            | JournalError::BehindWitness { .. }
            | JournalError::WitnessMismatch { .. }
            | JournalError::BadRecord { .. } => (
                ErrorCode::RealmNotReady,
                "Put back the newest off-box journal copy, then run restore.finalise.",
            ),
        };
        NbmError::new(code, None, message, fix)
    }
}
