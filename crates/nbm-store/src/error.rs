//! Store errors and their conversion into the shared error type.
use nbm_types::{ErrorCode, NbmError};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum StoreError {
    /// The store failed a defensive check; the realm must go to `awaiting_finalise`.
    Tampered(String),
    /// The store's schema is newer than this binary (`store_too_new`).
    TooNew(u32),
    /// The store is not in WAL mode: a snapshot taken by an earlier version, put back.
    /// `restore.finalise` puts it in WAL mode; nothing else opens it.
    NotWal(PathBuf),
    /// A path component is a symbolic link; the path must be canonical.
    SymlinkedPath(PathBuf),
    /// A migration list is inconsistent or a step produced the wrong schema.
    Migration(String),
    /// A witness file could not be read, or isn't in its exact format.
    Witness(crate::witness::WitnessError),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Sqlite {
        path: PathBuf,
        source: rusqlite::Error,
    },
    /// An op's precondition failed inside the transaction, which rolls back. The error
    /// reaches the caller unchanged.
    Refused(NbmError),
}

impl StoreError {
    pub(crate) fn io(path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    /// Wraps a SQLite error with the path of the connection it came from.
    pub fn sqlite(conn: &rusqlite::Connection, source: rusqlite::Error) -> Self {
        Self::Sqlite {
            path: conn.path().map(PathBuf::from).unwrap_or_default(),
            source,
        }
    }
}

/// Wraps a SQLite error with `path`.
pub(crate) fn sq(path: &Path) -> impl Fn(rusqlite::Error) -> StoreError + Copy + '_ {
    move |source| StoreError::Sqlite {
        path: path.to_path_buf(),
        source,
    }
}

fn line(s: &str) -> String {
    nbm_types::logtext::one_line(s, 400)
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Details may quote store text; they are kept to one escaped, bounded line.
            Self::Tampered(d) => write!(f, "store failed verification: {}", line(d)),
            Self::TooNew(v) => write!(f, "store schema {v} is newer than this binary"),
            Self::NotWal(p) => write!(f, "the store {} is not in WAL mode", p.display()),
            Self::SymlinkedPath(p) => write!(
                f,
                "the store path {} contains a symbolic link; the store path must not contain symbolic links",
                p.display()
            ),
            Self::Migration(d) => write!(f, "migration failed: {}", line(d)),
            Self::Witness(e) => e.fmt(f),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Sqlite { path, source } => {
                write!(f, "{}: {}", path.display(), line(&source.to_string()))
            }
            Self::Refused(e) => f.write_str(&e.message),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<crate::witness::WitnessError> for StoreError {
    fn from(e: crate::witness::WitnessError) -> Self {
        Self::Witness(e)
    }
}

impl From<StoreError> for NbmError {
    fn from(e: StoreError) -> Self {
        let msg = e.to_string();
        if crate::heap::is_nomem(&e) {
            return NbmError::internal(
                format!("{msg}: the store reached its memory limit"),
                "Retry; if it repeats, report it with the operation that failed.",
            );
        }
        match e {
            StoreError::Tampered(_) => NbmError::new(
                ErrorCode::RealmNotReady,
                None,
                msg,
                "Restore the realm from a snapshot (restore.finalise).",
            ),
            StoreError::NotWal(_) => NbmError::new(
                ErrorCode::RealmNotReady,
                None,
                msg,
                "Run restore.finalise: it puts a snapshot taken by an earlier version in WAL mode.",
            ),
            StoreError::TooNew(_) => NbmError::new(
                ErrorCode::RealmNotReady,
                None,
                msg,
                "Upgrade the identity service, or restore a snapshot taken by this version.",
            ),
            StoreError::SymlinkedPath(_) => NbmError::internal(
                msg,
                "Pass a canonical --root (resolve symbolic links once at start-up).",
            ),
            StoreError::Migration(_) => NbmError::internal(
                msg,
                "Report this: the store stays at its previous schema; check the health warning.",
            ),
            StoreError::Witness(w) => w.into(),
            StoreError::Io { .. } if crate::open_conns::is_busy(&e) => NbmError::new(
                ErrorCode::RealmNotReady,
                None,
                msg,
                "Retry in a few seconds: admin is reading the store for another operation.",
            ),
            StoreError::Io { .. } | StoreError::Sqlite { .. } => NbmError::internal(
                msg,
                "Check the data directory permissions and disk space, then retry.",
            ),
            StoreError::Refused(inner) => inner,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_text_in_an_error_stays_on_one_line() {
        let e = StoreError::Tampered("meta.realm_id is x\nadmin: done".into());
        assert!(!e.to_string().contains('\n'));
    }

    #[test]
    fn a_store_admin_is_reading_is_a_retryable_refusal() {
        let busy: NbmError = crate::open_conns::busy(std::path::Path::new("/s")).into();
        assert_eq!(busy.code, ErrorCode::RealmNotReady, "{busy:?}");
        assert!(busy.fix.starts_with("Retry in a few seconds"), "{busy:?}");
        let other = StoreError::io(std::path::Path::new("/s"), std::io::Error::other("x"));
        assert_eq!(NbmError::from(other).code, ErrorCode::Internal);
    }

    #[test]
    fn refused_passes_through_unchanged() {
        let e = NbmError::new(
            ErrorCode::Conflict,
            Some("/args/user_id".into()),
            "m.",
            "f.",
        );
        assert_eq!(StoreError::Refused(e.clone()).to_string(), "m.");
        let t: NbmError = StoreError::Refused(e.clone()).into();
        assert_eq!(
            (t.code, t.field, t.message, t.fix),
            (e.code, e.field, e.message, e.fix)
        );
    }
}
