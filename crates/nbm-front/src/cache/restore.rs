//! The restore checks of contract §9.1 as `front` runs them, pure over what was read: the
//! store's `meta` row and the two witness files.
use nbm_store::witness::WitnessError;
use nbm_store::{Head, Meta, StoreError, STORE_SCHEMA};
use nbm_types::RealmId;

/// Why a realm is out of service in this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotReadyState {
    /// A restore check failed: the realm serves the maintenance page until `restore.finalise`.
    AwaitingFinalise,
    /// The store's schema is newer than this binary; served like `AwaitingFinalise`.
    StoreTooNew,
}

/// What opening a realm store established. Only a ready realm carries the `meta` values
/// requests use.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Opened {
    Ready {
        restore_epoch: Option<i64>,
        rate_salt: [u8; 32],
    },
    NotReady(NotReadyState),
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready { restore_epoch, .. } => f
                .debug_struct("Ready")
                .field("restore_epoch", restore_epoch)
                .finish_non_exhaustive(),
            Self::NotReady(s) => f.debug_tuple("NotReady").field(s).finish(),
        }
    }
}

impl Opened {
    #[must_use]
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }
}

/// Which check failed; `name` is what the log line says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    StoreMissing,
    StoreUnreadable,
    MetaUnreadable,
    RealmIdMismatch,
    StoreTooNew,
    StoreNotMigrated,
    WitnessMissing,
    WitnessUnreadable,
    GenerationMismatch,
    HeadUnreadable,
    HeadBehind,
    /// Ahead of the witness head with no journal commit open, or at its seq with another hash.
    HeadNotWitnessed,
}

impl Check {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::StoreMissing => "store_missing",
            Self::StoreUnreadable => "store_unreadable",
            Self::MetaUnreadable => "meta_unreadable",
            Self::RealmIdMismatch => "realm_id_mismatch",
            Self::StoreTooNew => "store_too_new",
            Self::StoreNotMigrated => "store_not_migrated",
            Self::WitnessMissing => "witness_missing",
            Self::WitnessUnreadable => "witness_unreadable",
            Self::GenerationMismatch => "generation_mismatch",
            Self::HeadUnreadable => "head_unreadable",
            Self::HeadBehind => "head_behind",
            Self::HeadNotWitnessed => "head_not_witnessed",
        }
    }

    /// `StoreTooNew` for a too-new store, `AwaitingFinalise` for every other failure.
    #[must_use]
    pub fn state(self) -> NotReadyState {
        match self {
            Self::StoreTooNew => NotReadyState::StoreTooNew,
            _ => NotReadyState::AwaitingFinalise,
        }
    }
}

/// A failed check and what was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub check: Check,
    pub detail: String,
    /// Reading failed for a reason that says nothing about what is on disk (out of file
    /// descriptors, an I/O error, a busy or unopenable database). Such a verdict is never
    /// reused: the next call checks again.
    pub transient: bool,
}

/// Whether `e` is a reading fault rather than a finding about the file. Every error the OS
/// returns is one; `InvalidData` is the kind front itself gives a file it refuses to read
/// (a symbolic link).
#[must_use]
pub fn io_is_transient(e: &std::io::Error) -> bool {
    e.kind() != std::io::ErrorKind::InvalidData
}

/// As [`io_is_transient`], for a witness read.
#[must_use]
pub fn witness_is_transient(e: &WitnessError) -> bool {
    match e {
        WitnessError::Io { source, .. } => io_is_transient(source),
        WitnessError::Bad { .. } => false,
    }
}

/// As [`io_is_transient`], for opening the store and reading its `meta` row. SQLite faults
/// count only when they are about access (cannot open, I/O, memory, locks, permissions);
/// a corrupt file, a missing row or a value of the wrong type is a finding.
#[must_use]
pub fn store_is_transient(e: &StoreError) -> bool {
    use rusqlite::ErrorCode as C;
    match e {
        StoreError::Io { source, .. } => io_is_transient(source),
        StoreError::Witness(w) => witness_is_transient(w),
        StoreError::Sqlite {
            source: rusqlite::Error::SqliteFailure(f, _),
            ..
        } => matches!(
            f.code,
            C::CannotOpen
                | C::SystemIoFailure
                | C::OutOfMemory
                | C::DatabaseBusy
                | C::DatabaseLocked
                | C::PermissionDenied
                | C::FileLockingProtocolFailed
        ),
        _ => false,
    }
}

/// What the checks run over.
pub struct Inputs<'a> {
    pub realm_id: &'a RealmId,
    /// `None` when the store file does not exist; `Err(StoreError::TooNew)` when its
    /// `meta.store_schema` is newer than this binary.
    pub store: Option<Result<Meta, StoreError>>,
    pub gen: Result<Option<[u8; 32]>, WitnessError>,
    pub head: Result<Option<Head>, WitnessError>,
    /// `witness/<realm_id>.intent` exists: a journal commit may have moved the store's head
    /// past the witness head and not yet written the witness.
    pub intent_open: bool,
}

fn fail(check: Check, detail: impl Into<String>) -> Failure {
    Failure {
        check,
        detail: detail.into(),
        transient: false,
    }
}

/// Runs the checks in order: the store and its `meta` row, the schema version, then the
/// witness generation and head. A missing `.head` counts as `seq` 0.
///
/// # Errors
/// The first check that failed.
pub fn check(inputs: Inputs<'_>) -> Result<Opened, Failure> {
    let id = inputs.realm_id;
    let meta = match inputs.store {
        None => return Err(fail(Check::StoreMissing, "the realm store does not exist")),
        Some(Err(StoreError::TooNew(v))) => {
            return Err(fail(
                Check::StoreTooNew,
                format!("store schema {v} is newer than this binary ({STORE_SCHEMA})"),
            ))
        }
        Some(Err(e)) => {
            return Err(Failure {
                transient: store_is_transient(&e),
                ..fail(Check::MetaUnreadable, e.to_string())
            })
        }
        Some(Ok(m)) => m,
    };
    if meta.realm_id != id.to_string() {
        return Err(fail(
            Check::RealmIdMismatch,
            format!("meta.realm_id is {}", meta.realm_id),
        ));
    }
    if meta.store_schema > STORE_SCHEMA {
        return Err(fail(
            Check::StoreTooNew,
            format!(
                "store schema {} is newer than this binary ({STORE_SCHEMA})",
                meta.store_schema
            ),
        ));
    }
    // Only admin migrates; a store below this binary's schema lacks columns front queries.
    if meta.store_schema < STORE_SCHEMA {
        return Err(fail(
            Check::StoreNotMigrated,
            format!(
                "store schema {} is older than this binary ({STORE_SCHEMA}); admin must migrate it",
                meta.store_schema
            ),
        ));
    }
    match inputs.gen {
        Err(e) => {
            return Err(Failure {
                transient: witness_is_transient(&e),
                ..fail(Check::WitnessUnreadable, e.to_string())
            })
        }
        Ok(None) => {
            return Err(fail(
                Check::WitnessMissing,
                "the witness generation file is missing",
            ))
        }
        Ok(Some(g)) if g != meta.data_generation => {
            return Err(fail(
                Check::GenerationMismatch,
                "the store's data_generation differs from the witness",
            ))
        }
        Ok(Some(_)) => {}
    }
    let witness = match inputs.head {
        Err(e) => {
            return Err(Failure {
                transient: witness_is_transient(&e),
                ..fail(Check::HeadUnreadable, e.to_string())
            })
        }
        Ok(h) => h,
    };
    let head_seq = witness.map_or(0, |h| h.seq);
    if meta.journal_head.seq < head_seq {
        return Err(fail(
            Check::HeadBehind,
            format!(
                "the store's journal head seq {} is behind the witness head seq {head_seq}",
                meta.journal_head.seq
            ),
        ));
    }
    // A head the witness never recorded: only an open commit moves the store past it.
    let same = witness.map_or(meta.journal_head.seq == 0, |w| meta.journal_head == w);
    if !same && !(inputs.intent_open && meta.journal_head.seq > head_seq) {
        return Err(fail(
            Check::HeadNotWitnessed,
            format!(
                "the store's journal head seq {} is not the witness head (seq {head_seq}) and no journal commit is open",
                meta.journal_head.seq
            ),
        ));
    }
    Ok(Opened::Ready {
        restore_epoch: meta.restore_epoch,
        rate_salt: meta.rate_salt,
    })
}

#[cfg(test)]
#[path = "restore_tests.rs"]
mod tests;
