//! A realm store's own operations: its markers and the read and write transactions every
//! request runs on the realm's connection (see the parent module for the queue and checks).
use super::{not_ready, NotReadyState, Opened, RealmStore};
use crate::log::{Level, Line};
use nbm_store::{Store, StoreError};
use nbm_types::{ErrorCode, NbmError, RealmId};
use rusqlite::Transaction;
use std::fs::{OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

impl RealmStore {
    #[must_use]
    pub fn realm_id(&self) -> &RealmId {
        &self.id
    }

    /// The marker `front` touches after staging events: `data/outbox-pending/<realm_id>`.
    pub(crate) fn outbox_marker(&self) -> std::path::PathBuf {
        self.inner
            .paths
            .outbox_pending_dir()
            .join(self.id.to_string())
    }

    /// The realm's configuration file.
    pub(crate) fn config_path(&self) -> std::path::PathBuf {
        self.inner.paths.config(&self.id)
    }

    /// The witness directory `admin` writes and `front` reads.
    pub(crate) fn witness_dir(&self) -> std::path::PathBuf {
        self.inner.paths.witness_dir()
    }

    /// Runs `op` on the open connection after the restore checks pass. The outer error is a
    /// realm that is not ready; the inner one is the store's own.
    async fn with_store<T: Send + 'static>(
        &self,
        op: impl FnOnce(&mut Store) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<Result<T, StoreError>, NbmError> {
        let Some(slot) = self.slot.clone() else {
            return Err(not_ready(&self.id, NotReadyState::AwaitingFinalise));
        };
        slot.touch();
        // Inside a request the wait for the connection ends by its deadline.
        let mut conn = match crate::deadline::current() {
            None => slot.conn(&self.id).await?,
            Some(d) => tokio::time::timeout_at(d.into(), slot.conn(&self.id))
                .await
                .map_err(|_| {
                    NbmError::new(
                        ErrorCode::RealmNotReady,
                        None,
                        format!(
                            "realm {}: the request ran out of time waiting for its store",
                            self.id
                        ),
                        "Retry the request.",
                    )
                })??,
        };
        let (inner, id) = (Arc::clone(&self.inner), self.id);
        self.inner
            .pool
            .run(move || {
                let opened = inner.refresh(&id, &slot, &mut conn)?;
                match (opened, conn.as_mut()) {
                    (Opened::Ready { .. }, Some(s)) => Ok(op(s)),
                    (Opened::Ready { .. }, None) => Err(NbmError::new(
                        ErrorCode::Internal,
                        None,
                        format!("realm {id} is ready but its store connection is missing"),
                        "Report this as a bug.",
                    )),
                    (Opened::NotReady(state), _) => Err(not_ready(&id, state)),
                }
            })
            .await
    }

    fn finish<T>(&self, r: Result<Result<T, StoreError>, NbmError>) -> Result<T, NbmError> {
        r?.map_err(|e| {
            self.inner.logger.emit_coalesced(
                &format!("store_error {}", self.id),
                Line::new(
                    Level::Error,
                    "store_error",
                    format!("realm {}: {e}", self.id),
                ),
            );
            NbmError::from(e)
        })
    }

    /// Runs `f` in a read transaction on the pool.
    ///
    /// # Errors
    /// `realm_not_ready` when the restore checks fail; a store error, logged.
    pub async fn read<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Transaction) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, NbmError> {
        let r = self.with_store(move |s| s.read_tx(f)).await;
        self.finish(r)
    }

    /// Runs `f` in a `BEGIN IMMEDIATE` transaction on the pool and commits if it returns `Ok`.
    ///
    /// # Errors
    /// `realm_not_ready` when the restore checks fail; a store error, logged.
    pub async fn write<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Transaction) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, NbmError> {
        let r = self.write_raw(f).await;
        self.finish(r)
    }

    /// Runs `check` in a read transaction and, only when it answers `None`, `f` in a
    /// `BEGIN IMMEDIATE` one, in one turn of the realm's queue: a request `check` answers
    /// never takes the write lock. `Err` carries `check`'s answer.
    ///
    /// # Errors
    /// As `write`.
    pub async fn write_unless<C: Send + 'static, T: Send + 'static>(
        &self,
        check: impl FnOnce(&Transaction) -> Result<Option<C>, StoreError> + Send + 'static,
        f: impl FnOnce(&Transaction) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<Result<T, C>, NbmError> {
        let deadline = crate::deadline::current();
        let r = self
            .with_store(move |s| match s.read_tx(check)? {
                Some(c) => Ok(Err(c)),
                None => write_by(s, deadline, f).map(Ok),
            })
            .await;
        self.finish(r)
    }

    /// As `write`, for a change that stages journal events: `f` also answers whether it staged
    /// any. When it did, the outbox marker is touched on the same pool thread straight after
    /// the commit, so every such commit leaves its marker even when the caller stops waiting
    /// (a handler timeout, a client gone). A marker that cannot be touched is handed to
    /// `touch_failed`, on that thread, for the caller to log.
    ///
    /// # Errors
    /// As `write`.
    pub(crate) async fn write_staged<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Transaction) -> Result<(T, bool), StoreError> + Send + 'static,
        touch_failed: impl FnOnce(&Path, io::Error) + Send + 'static,
    ) -> Result<T, NbmError> {
        let marker = self.outbox_marker();
        let deadline = crate::deadline::current();
        let r = self
            .with_store(move |s| {
                let (out, staged) = write_by(s, deadline, f)?;
                if staged {
                    if let Err(e) = create_marker(&marker) {
                        touch_failed(&marker, e);
                    }
                }
                Ok(out)
            })
            .await;
        self.finish(r)
    }

    /// As `write`, but hands the store's own error back unlogged.
    pub(crate) async fn write_raw<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Transaction) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<Result<T, StoreError>, NbmError> {
        let deadline = crate::deadline::current();
        self.with_store(move |s| write_by(s, deadline, f)).await
    }
}

/// A write transaction, bounded by the request's deadline when there is one.
fn write_by<T>(
    s: &mut Store,
    deadline: Option<std::time::Instant>,
    f: impl FnOnce(&Transaction) -> Result<T, StoreError>,
) -> Result<T, StoreError> {
    match deadline {
        Some(d) => s.write_tx_by(d, f),
        None => s.write_tx(f),
    }
}

/// Creates the empty marker at `path` if it is absent (mode 0660). An existing marker is left
/// as it is: `admin` deletes it before flushing, so one that exists still announces the rows
/// staged since.
fn create_marker(path: &Path) -> io::Result<()> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o660)
        .open(path)
    {
        // The umask may have narrowed the mode.
        Ok(f) => f.set_permissions(Permissions::from_mode(0o660)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}
