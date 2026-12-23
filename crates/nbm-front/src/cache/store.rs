//! Realm stores: opened lazily on the blocking pool, closed after an idle spell. Opening a
//! store, and any change to a witness file's stamp, runs the restore checks of contract §9.1
//! again; a failure holds the realm out of service for this process.
//!
//! The async side only stats files and takes short locks. A realm's connection lock is an
//! async lock, taken before a pool permit is: requests queued on one busy realm hold no pool
//! thread, so they cannot stall other realms. Every SQLite call, and every connection open or
//! close, runs on the pool with that lock held. The queue on that lock is bounded
//! ([`MAX_WAITERS`]): a realm with a full queue answers busy at once, so requests piling up on
//! one realm cannot take the memory every realm shares.
//!
//! A check that failed because reading failed (out of descriptors, an I/O error) says nothing
//! about the files, so it is never reused: the request answers `503` and the next one checks
//! again.
use super::restore::{self, Check, Inputs, NotReadyState, Opened};
use crate::log::{Level, Line, Logger};
use crate::stamp::{stamp, FileStamp};
use nbm_store::witness::{read_gen, read_head, witness_gen_path, witness_head_path, WitnessError};
use nbm_store::{meta, open_store, Meta, OpenMode, Pool, Store, StoreError, STORE_SCHEMA};
use nbm_types::paths::Paths;
use nbm_types::{ErrorCode, NbmError, RealmId};
use rusqlite::Transaction;
use std::collections::HashMap;
use std::fs::{OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
#[cfg(any(test, feature = "test-hooks"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

/// The most requests that may hold or wait for one realm's connection at once. Half of
/// front's in-flight cap, so one realm can never hold every request slot.
pub const MAX_WAITERS: usize = crate::http::serve::MAX_IN_FLIGHT / 2;

type Conn = Option<Store>;

/// The connection lock, with the queue place that was taken to wait for it.
struct ConnGuard {
    conn: OwnedMutexGuard<Conn>,
    _place: OwnedSemaphorePermit,
}

impl std::ops::Deref for ConnGuard {
    type Target = Conn;
    fn deref(&self) -> &Conn {
        &self.conn
    }
}

impl std::ops::DerefMut for ConnGuard {
    fn deref_mut(&mut self) -> &mut Conn {
        &mut self.conn
    }
}

/// A witness file's stamp, or the kind of error stamping it gave.
type Mark = Result<Option<FileStamp>, io::ErrorKind>;
/// The `.gen` and `.head` marks a check ran against.
type Marks = (Mark, Mark);

#[derive(Default)]
struct Checked {
    /// The marks the last check ran against and its verdict. Cleared when the connection
    /// closes, so a reopen always checks again.
    current: Option<(Marks, Opened)>,
    /// The marks of the last failure logged: one line per stamp pair, not per request.
    logged: Option<Marks>,
    open: bool,
    /// The verdict is `store_not_migrated`. Admin's migration changes the store but no
    /// witness file, so this verdict is never reused: each call re-reads the schema version.
    unmigrated: bool,
}

struct Slot {
    conn: Arc<tokio::sync::Mutex<Conn>>,
    /// Places in the queue for `conn`: [`MAX_WAITERS`].
    places: Arc<Semaphore>,
    last_used: Mutex<Instant>,
    checked: Mutex<Checked>,
}

impl Slot {
    fn new() -> Self {
        Self {
            conn: Arc::new(tokio::sync::Mutex::new(None)),
            places: Arc::new(Semaphore::new(MAX_WAITERS)),
            last_used: Mutex::new(Instant::now()),
            checked: Mutex::new(Checked::default()),
        }
    }

    fn touch(&self) {
        *lock(&self.last_used) = Instant::now();
    }

    fn idle_for(&self) -> Duration {
        lock(&self.last_used).elapsed()
    }

    /// Waits for the connection lock without holding a pool thread.
    ///
    /// # Errors
    /// `internal` (answered `503`) when [`MAX_WAITERS`] requests already hold or wait for it.
    async fn conn(&self, id: &RealmId) -> Result<ConnGuard, NbmError> {
        let place = Arc::clone(&self.places).try_acquire_owned().map_err(|_| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                format!("realm {id} is busy: {MAX_WAITERS} requests already wait for its store"),
                "Retry shortly. If this persists, check what sends this realm so many requests.",
            )
        })?;
        Ok(ConnGuard {
            conn: Arc::clone(&self.conn).lock_owned().await,
            _place: place,
        })
    }

    /// Blocking: drops the connection and forgets the verdict, so a reopen checks again.
    fn close(&self, conn: &mut Conn) {
        drop(conn.take());
        let mut c = lock(&self.checked);
        c.current = None;
        c.open = false;
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Inner {
    paths: Paths,
    pool: Pool,
    logger: Logger,
    idle: Duration,
    /// One slot per realm whose store file exists. Callers pass only realm ids the registry
    /// lists, so the map is bounded by the registry.
    slots: Mutex<HashMap<RealmId, Arc<Slot>>>,
    #[cfg(any(test, feature = "test-hooks"))]
    opens: AtomicUsize,
}

/// Every realm's store handle. Cheap to clone.
#[derive(Clone)]
pub struct RealmStores(Arc<Inner>);

/// One realm's store. `read` and `write` refuse with `realm_not_ready` unless the restore
/// checks pass at the moment they run.
#[derive(Clone)]
pub struct RealmStore {
    inner: Arc<Inner>,
    id: RealmId,
    /// `None` when the store file did not exist.
    slot: Option<Arc<Slot>>,
}

fn sqlite(path: &Path, source: rusqlite::Error) -> StoreError {
    StoreError::Sqlite {
        path: path.to_path_buf(),
        source,
    }
}

/// Reads `meta.store_schema` alone first, so a newer schema is recognised even when the rest
/// of the row has changed shape.
fn read_meta(store: &Store, path: &Path) -> Result<Meta, StoreError> {
    store.read_tx(|tx| {
        let schema: i64 = tx
            .query_row("SELECT store_schema FROM meta", [], |r| r.get(0))
            .map_err(|e| sqlite(path, e))?;
        match u32::try_from(schema) {
            Ok(v) if v > STORE_SCHEMA => Err(StoreError::TooNew(v)),
            Ok(_) => meta::get(tx),
            Err(_) => Err(StoreError::Tampered("meta.store_schema is negative".into())),
        }
    })
}

fn not_ready(id: &RealmId, state: NotReadyState) -> NbmError {
    let (what, fix) = match state {
        NotReadyState::StoreTooNew => (
            "has a store newer than this binary",
            "Upgrade the identity service, or restore a snapshot taken by this version.",
        ),
        NotReadyState::AwaitingFinalise => (
            "is awaiting restore finalisation",
            "Run restore.finalise for this realm.",
        ),
    };
    NbmError::new(
        ErrorCode::RealmNotReady,
        None,
        format!("realm {id} {what}"),
        fix,
    )
}

impl Inner {
    fn marks(&self, id: &RealmId) -> Marks {
        let dir = self.paths.witness_dir();
        let mark = |p: &Path| stamp(p).map_err(|e| e.kind());
        (
            mark(&witness_gen_path(&dir, id)),
            mark(&witness_head_path(&dir, id)),
        )
    }

    fn log_failure(&self, id: &RealmId, f: &restore::Failure) -> Line {
        Line::new(
            Level::Error,
            "restore_check_failed",
            format!(
                "realm {id}: restore check {} failed: {}",
                f.check.name(),
                f.detail
            ),
        )
    }

    /// Blocking, with the slot's connection lock held: reuses the last verdict while the
    /// witness marks are unchanged (and a ready realm's connection is open); otherwise opens
    /// the store if needed and runs the checks again.
    ///
    /// # Errors
    /// `internal` when the check failed because reading failed; nothing is cached, so the
    /// next call checks again.
    fn refresh(&self, id: &RealmId, slot: &Slot, conn: &mut Conn) -> Result<Opened, NbmError> {
        // Stamp before reading, so a change after the stamp is seen by the next call.
        let marks = self.marks(id);
        let reusable = {
            let held = lock(&slot.checked);
            match (&held.current, held.unmigrated) {
                (Some((m, o)), false) if *m == marks && (conn.is_some() || !o.is_ready()) => {
                    Some(*o)
                }
                _ => None,
            }
        };
        if let Some(o) = reusable {
            return Ok(o);
        }
        let path = self.paths.store(id);
        let store = match stamp(&path) {
            Ok(None) => {
                drop(conn.take());
                None
            }
            Err(e) => {
                drop(conn.take());
                Some(Err(StoreError::Io { path, source: e }))
            }
            Ok(Some(_)) => Some(self.open_and_read(id, &path, conn)),
        };
        let dir = self.paths.witness_dir();
        // A witness that cannot be stamped (a symbolic link, say) is never read: reading
        // would follow the link.
        let unstampable = |path: std::path::PathBuf, kind: io::ErrorKind| WitnessError::Io {
            path,
            source: io::Error::new(kind, "the witness file cannot be stamped"),
        };
        let gen = match marks.0 {
            Err(k) => Err(unstampable(witness_gen_path(&dir, id), k)),
            Ok(_) => read_gen(&dir, id),
        };
        let head = match marks.1 {
            Err(k) => Err(unstampable(witness_head_path(&dir, id), k)),
            Ok(_) => read_head(&dir, id),
        };
        let verdict = restore::check(Inputs {
            realm_id: id,
            store,
            gen,
            head,
        });
        if let Err(f) = &verdict {
            if f.transient {
                slot.close(conn);
                return Err(self.unreadable(id, f));
            }
        }
        let (opened, line) = {
            let mut c = lock(&slot.checked);
            c.open = conn.is_some();
            c.unmigrated = matches!(&verdict, Err(f) if f.check == Check::StoreNotMigrated);
            let (opened, line) = match verdict {
                Ok(o) => (o, None),
                Err(f) => {
                    let line = (c.logged != Some(marks)).then(|| self.log_failure(id, &f));
                    c.logged = Some(marks);
                    (Opened::NotReady(f.check.state()), line)
                }
            };
            c.current = Some((marks, opened));
            (opened, line)
        };
        if let Some(line) = line {
            self.logger.emit(line);
        }
        Ok(opened)
    }

    /// A check that failed because reading failed: logged once a minute, and the call is
    /// refused. The caller has forgotten any verdict.
    fn unreadable(&self, id: &RealmId, f: &restore::Failure) -> NbmError {
        let msg = format!(
            "realm {id}: could not read its store or witness files ({}): {}; checked again on \
             the next request",
            f.check.name(),
            f.detail
        );
        self.logger.emit_coalesced(
            &format!("store_read_failed {id}"),
            Line::new(Level::Error, "store_read_failed", msg.clone()),
        );
        NbmError::new(
            ErrorCode::Internal,
            None,
            msg,
            "Check the data volume and front's file-descriptor limit if this persists.",
        )
    }

    fn open_and_read(
        &self,
        id: &RealmId,
        path: &Path,
        conn: &mut Conn,
    ) -> Result<Meta, StoreError> {
        let store = match conn {
            Some(s) => s,
            None => {
                let s = open_store(path, id, OpenMode::Front)?;
                #[cfg(any(test, feature = "test-hooks"))]
                self.opens.fetch_add(1, Ordering::Relaxed);
                conn.insert(s)
            }
        };
        read_meta(store, path)
    }

    async fn close_idle(self: Arc<Self>) {
        let slots: Vec<Arc<Slot>> = lock(&self.slots).values().cloned().collect();
        for slot in slots {
            let due = slot.idle_for() >= self.idle && {
                let c = lock(&slot.checked);
                c.open || c.current.is_some()
            };
            if !due {
                continue;
            }
            // A held lock means the realm is in use, so it is not idle.
            let Ok(mut conn) = Arc::clone(&slot.conn).try_lock_owned() else {
                continue;
            };
            let idle = self.idle;
            self.pool
                .run(move || {
                    if slot.idle_for() >= idle {
                        slot.close(&mut conn);
                    }
                })
                .await;
        }
    }
}

impl RealmStores {
    /// `idle` is how long a connection may go unused before it is closed (production: 300 s).
    ///
    /// # Errors
    /// `invalid_value` when `idle` is zero.
    pub fn new(paths: Paths, pool: Pool, logger: Logger, idle: Duration) -> Result<Self, NbmError> {
        if idle.is_zero() {
            return Err(NbmError::invalid(
                "the store idle-close time is zero",
                "Pass an idle-close time of at least one second.",
            ));
        }
        Ok(Self(Arc::new(Inner {
            paths,
            pool,
            logger,
            idle,
            slots: Mutex::new(HashMap::new()),
            #[cfg(any(test, feature = "test-hooks"))]
            opens: AtomicUsize::new(0),
        })))
    }

    /// The realm's store and its state. Opens the store on first use and checks again
    /// whenever the witness files' stamps change. Callers pass only realm ids the registry
    /// lists. A realm whose store file is missing gets no slot: it is `AwaitingFinalise`, and
    /// the log line is coalesced.
    ///
    /// # Errors
    /// None today: every failure is a realm state. The `Result` leaves room for faults that
    /// are not about the realm.
    pub async fn get(&self, id: &RealmId) -> Result<(RealmStore, Opened), NbmError> {
        let inner = &self.0;
        match stamp(&inner.paths.store(id)) {
            Ok(Some(_)) => {}
            Ok(None) => return Ok(self.missing(id, None).await),
            Err(e) if restore::io_is_transient(&e) => {
                let f = restore::Failure {
                    check: restore::Check::StoreUnreadable,
                    detail: format!("{}: {e}", inner.paths.store(id).display()),
                    transient: true,
                };
                return Err(inner.unreadable(id, &f));
            }
            Err(e) => return Ok(self.missing(id, Some(e)).await),
        }
        let slot = Arc::clone(
            lock(&inner.slots)
                .entry(*id)
                .or_insert_with(|| Arc::new(Slot::new())),
        );
        slot.touch();
        let marks = inner.marks(id);
        let fast = {
            let c = lock(&slot.checked);
            c.current
                .filter(|(m, _)| *m == marks && !c.unmigrated)
                .map(|(_, o)| o)
        };
        let opened = match fast {
            Some(o) => o,
            None => {
                let mut conn = slot.conn(id).await?;
                let (i, s, rid) = (Arc::clone(inner), Arc::clone(&slot), *id);
                inner
                    .pool
                    .run(move || i.refresh(&rid, &s, &mut conn))
                    .await?
            }
        };
        let store = RealmStore {
            inner: Arc::clone(inner),
            id: *id,
            slot: Some(slot),
        };
        Ok((store, opened))
    }

    async fn missing(&self, id: &RealmId, err: Option<io::Error>) -> (RealmStore, Opened) {
        let inner = &self.0;
        let removed = lock(&inner.slots).remove(id);
        if let Some(old) = removed {
            // Not bounded by the queue: the slot is gone, so no request queues behind this.
            let mut conn = Arc::clone(&old.conn).lock_owned().await;
            inner.pool.run(move || old.close(&mut conn)).await;
        }
        let f = match err {
            None => restore::Failure {
                check: restore::Check::StoreMissing,
                detail: "the realm store does not exist".into(),
                transient: false,
            },
            Some(e) => restore::Failure {
                check: restore::Check::StoreUnreadable,
                detail: format!("{}: {e}", inner.paths.store(id).display()),
                transient: false,
            },
        };
        inner.logger.emit_coalesced(
            &format!("restore_check_failed {id} {}", f.check.name()),
            inner.log_failure(id, &f),
        );
        let store = RealmStore {
            inner: Arc::clone(inner),
            id: *id,
            slot: None,
        };
        (store, Opened::NotReady(f.check.state()))
    }

    /// Every `min(idle, 60 s)`, closes connections unused for `idle`. Stops once every
    /// `RealmStores` handle is gone.
    #[must_use]
    pub fn spawn_idle_closer(&self) -> JoinHandle<()> {
        let weak = Arc::downgrade(&self.0);
        // `new` refuses a zero `idle`, so the period is never zero.
        let period = self.0.idle.min(Duration::from_secs(60));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let Some(inner) = weak.upgrade() else { return };
                inner.close_idle().await;
            }
        })
    }

    /// Test hook: how many connections have been opened.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn opens(&self) -> usize {
        self.0.opens.load(Ordering::Relaxed)
    }

    /// Test hook: whether the realm's connection is open.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn is_open(&self, id: &RealmId) -> bool {
        lock(&self.0.slots)
            .get(id)
            .is_some_and(|s| lock(&s.checked).open)
    }

    /// Test hook: how many realms hold a slot.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn slot_count(&self) -> usize {
        lock(&self.0.slots).len()
    }
}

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

    /// The witness directory `admin` writes and `front` reads.
    pub(crate) fn witness_dir(&self) -> std::path::PathBuf {
        self.inner.paths.witness_dir()
    }

    /// Creates the empty marker if it is absent (mode 0660), on the store pool. An existing
    /// marker is left as it is: `admin` deletes it before flushing, so one that exists still
    /// announces the rows staged since.
    pub(crate) async fn touch_outbox_marker(&self) -> io::Result<()> {
        let path = self.outbox_marker();
        self.inner
            .pool
            .run(move || {
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o660)
                    .open(&path)
                {
                    // The umask may have narrowed the mode.
                    Ok(f) => f.set_permissions(Permissions::from_mode(0o660)),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                    Err(e) => Err(e),
                }
            })
            .await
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
        let mut conn = slot.conn(&self.id).await?;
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
        let r = self
            .with_store(move |s| match s.read_tx(check)? {
                Some(c) => Ok(Err(c)),
                None => s.write_tx(f).map(Ok),
            })
            .await;
        self.finish(r)
    }

    /// As `write`, but hands the store's own error back unlogged.
    pub(crate) async fn write_raw<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Transaction) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<Result<T, StoreError>, NbmError> {
        self.with_store(move |s| s.write_tx(f)).await
    }
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
