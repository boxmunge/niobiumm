//! Creating and opening a store. Admin mode treats the file as hostile (spec §2.2).
use crate::admin_conn::{configure_admin_conn, explain_interrupt};
use crate::error::{sq, StoreError};
use crate::hot_journal::{ensure_placeholder, first_read, refuse_journal, require_placeholder};
use crate::migrate::compiled_migrations;
use crate::place::{check_private_parent, check_store_place};
use crate::schema::{expected_hash, schema_hash, SCHEMA_V1, STORE_SCHEMA};
use nbm_types::RealmId;
use rusqlite::config::DbConfig;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    /// Full tamper policy: path checks, schema hash, realm id, schema re-check per write.
    Admin,
    /// Same connection settings, no tamper policy (front's own checks live elsewhere).
    Front,
}

pub struct Store {
    conn: Connection,
    mode: OpenMode,
    realm_id: String,
    /// Extra `(version, hash)` pairs known to this store (migration targets).
    pub(crate) extra_hashes: Vec<(u32, [u8; 32])>,
    /// Dropped after `conn`, so it is held until the connection has closed.
    _held: crate::open_conns::Held,
}

const STORE_MODE: u32 = 0o660;

/// How long a statement waits for another connection's lock before it fails.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(5000);

fn flags() -> OpenFlags {
    OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
}

fn apply_pragmas(conn: &Connection) -> Result<(), StoreError> {
    let err = |e| StoreError::sqlite(conn, e);
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(err)?;
    conn.busy_timeout(BUSY_TIMEOUT).map_err(err)?;
    conn.pragma_update(None, "trusted_schema", false)
        .map_err(err)?;
    conn.pragma_update(None, "cell_size_check", true)
        .map_err(err)?;
    conn.pragma_update(None, "foreign_keys", true)
        .map_err(err)?;
    conn.pragma_update(None, "synchronous", "FULL")
        .map_err(err)?;
    conn.pragma_update(None, "cache_size", 64).map_err(err)?;
    // The containers' root filesystems are read-only, so SQLite has nowhere to put a temp
    // file. A sub-journal spilling there fails with an I/O error that rolls the whole
    // transaction back; keep sub-journals, statement journals and sorts in memory.
    conn.pragma_update(None, "temp_store", "MEMORY")
        .map_err(err)?;
    wal_mode(conn)
}

/// Puts `conn`'s database in WAL mode; `Tampered` when it stays in another mode.
pub(crate) fn wal_mode(conn: &Connection) -> Result<(), StoreError> {
    let mode: String = conn
        .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
        .map_err(|e| StoreError::sqlite(conn, e))?;
    if mode.eq_ignore_ascii_case("wal") {
        Ok(())
    } else {
        Err(StoreError::Tampered(format!(
            "journal_mode is {mode}, not wal"
        )))
    }
}

pub(crate) fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// Refuses a store that still has a `-wal`, `-shm` or `-journal` file beside it after its
/// connection closed; `what` names the closed file in the message.
pub(crate) fn refuse_leftover_sidecars(path: &Path, what: &str) -> Result<(), StoreError> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let p = sidecar(path, suffix);
        if p.symlink_metadata().is_ok() {
            return Err(StoreError::Tampered(format!(
                "{} remains after the {what} closed",
                p.display()
            )));
        }
    }
    Ok(())
}

/// Spec §2.2 step 1: the store, and its `-wal` and `-shm` if present (`sides`: required),
/// are regular files, and the `-wal` and `-shm` are the store directory's owner's.
///
/// SQLite opens a `-wal` and `-shm` with `O_CREAT`, which the kernel refuses
/// (`fs.protected_regular=2`) in the sticky store directory for a file owned by neither the
/// caller nor the directory's owner, and SQLite then quietly falls back to read-only. So only
/// `admin` (the directory's owner) makes them, on its first read of a WAL-mode store; no
/// connection ever removes them ([`keep_side_files`]); and `front` opens a store only once
/// both are there (`sides`). A missing one is `Io` `NotFound` (checked again on the next
/// open); one owned by anyone else is `Tampered`, naming the fix.
pub(crate) fn check_regular(path: &Path, sides: bool) -> Result<(), StoreError> {
    let owner = crate::hot_journal::owner_of_dir(path)?;
    for (p, side) in [
        (path.to_path_buf(), false),
        (sidecar(path, "-wal"), true),
        (sidecar(path, "-shm"), true),
    ] {
        let not = |what: String| Err(StoreError::Tampered(format!("{} {what}", p.display())));
        match fs::symlink_metadata(&p) {
            Ok(m) if !m.file_type().is_file() => return not("is not a regular file".into()),
            Ok(m) if side && m.uid() != owner => {
                return not(format!(
                    "is owned by uid {}, not by the store directory's owner (uid {owner}), so SQLite can only read it; with the containers stopped, chown it to uid {owner}",
                    m.uid()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && side && !sides => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && side => {
                let why = "admin has not opened the store since it was put in place; checked again on the next open";
                return Err(StoreError::io(&p, std::io::Error::new(e.kind(), why)));
            }
            Err(e) => return Err(StoreError::io(&p, e)),
        }
    }
    Ok(())
}

/// Closing `conn` never checkpoints, so it never removes the store's `-wal` and `-shm`
/// ([`check_regular`]). Set on every connection to a store in place right after it opens,
/// before anything can fail; a copy that must end as one file keeps SQLite's default.
pub(crate) fn keep_side_files(conn: &Connection) -> rusqlite::Result<bool> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
}

/// Maps "this is not a usable database" to `Tampered`; other SQLite errors pass through.
pub(crate) fn classify(path: &Path, e: StoreError) -> StoreError {
    use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
    match e {
        StoreError::Sqlite {
            source: rusqlite::Error::SqliteFailure(f, _),
            ..
        } if matches!(f.code, NotADatabase | DatabaseCorrupt) => {
            StoreError::Tampered(format!("{} is not a valid database", path.display()))
        }
        e => e,
    }
}

/// Spec §2.2 step 3: version, schema hash, then `meta`. Nothing is read from a table
/// before the hash matches.
///
/// Called at the start of a transaction: the schema SQLite compiles statements against is
/// parsed again from that transaction's own snapshot first, so the rows hashed are the schema
/// every later statement in the transaction uses.
pub(crate) fn verify(
    conn: &Connection,
    realm_id: &str,
    extra: &[(u32, [u8; 32])],
) -> Result<(), StoreError> {
    let err = |e| StoreError::sqlite(conn, e);
    conn.execute_batch("PRAGMA writable_schema = RESET")
        .map_err(err)?;
    let uv: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(err)?;
    let uv = u32::try_from(uv).map_err(|_| StoreError::Tampered("negative user_version".into()))?;
    if uv > STORE_SCHEMA && !extra.iter().any(|(v, _)| *v == uv) {
        return Err(StoreError::TooNew(uv));
    }
    let expected = extra
        .iter()
        .find(|(v, _)| *v == uv)
        .map(|(_, h)| *h)
        .or_else(|| expected_hash(uv))
        .ok_or_else(|| StoreError::Tampered(format!("unknown store schema version {uv}")))?;
    if schema_hash(conn)? != expected {
        return Err(StoreError::Tampered(
            "the store's schema differs from the expected schema".into(),
        ));
    }
    crate::meta_page::on_page_two(conn)?;
    verify_meta(conn, realm_id, uv)
}

/// `meta` holds exactly one row, for `realm_id` at schema `uv`. At most two rows are read,
/// and the realm id is compared where SQLite holds it.
fn verify_meta(conn: &Connection, realm_id: &str, uv: u32) -> Result<(), StoreError> {
    let err = |e| StoreError::sqlite(conn, e);
    let one_row = || StoreError::Tampered("meta must hold exactly one row".into());
    let mut stmt = conn
        .prepare("SELECT realm_id, store_schema FROM meta LIMIT 2")
        .map_err(err)?;
    let mut rows = stmt.query([]).map_err(err)?;
    let row = rows.next().map_err(err)?.ok_or_else(one_row)?;
    let id = match row.get_ref(0).map_err(err)? {
        ValueRef::Text(t) => (t != realm_id.as_bytes()).then(|| {
            let shown = String::from_utf8_lossy(t.get(..160).unwrap_or(t)).into_owned();
            nbm_types::logtext::one_line(&shown, 40)
        }),
        _ => Some("not text".to_owned()),
    };
    let schema = row.get_ref(1).map_err(err)?.as_i64().ok();
    if rows.next().map_err(err)?.is_some() {
        return Err(one_row());
    }
    if let Some(id) = id {
        return Err(StoreError::Tampered(format!(
            "meta.realm_id is {id}, expected {realm_id}"
        )));
    }
    if schema != Some(i64::from(uv)) {
        return Err(StoreError::Tampered(
            "meta.store_schema disagrees with user_version".into(),
        ));
    }
    Ok(())
}

/// Creates a new store file (mode 0660) holding `meta`, `config_copy` and an empty outbox.
/// The file is built in WAL mode and closed, which leaves it one file. Its directory must be
/// one nobody else can add files to (see `place`); `admin` builds a store in a private
/// directory and moves it into the store directory once it is complete.
///
/// # Errors
/// `Io` when the directory is shared, or the file exists or can't be created, `Sqlite` on
/// schema failures. A partly built file is removed.
pub fn create_store(
    path: &Path,
    realm_id: &RealmId,
    data_generation: [u8; 32],
) -> Result<(), StoreError> {
    check_private_parent(path)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(STORE_MODE)
        .open(path)
        .map_err(|e| StoreError::io(path, e))?;
    let built = build(path, realm_id, data_generation, STORE_SCHEMA);
    if built.is_err() {
        for p in [
            path.to_path_buf(),
            sidecar(path, "-wal"),
            sidecar(path, "-shm"),
            sidecar(path, "-journal"),
        ] {
            let _ = fs::remove_file(p);
        }
    }
    built
}

/// Creates a store at an older schema version, for migration tests.
///
/// # Errors
/// As [`create_store`].
#[cfg(feature = "test-hooks")]
pub fn create_store_at(
    path: &Path,
    realm_id: &RealmId,
    data_generation: [u8; 32],
    version: u32,
) -> Result<(), StoreError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(STORE_MODE)
        .open(path)
        .map_err(|e| StoreError::io(path, e))?;
    build(path, realm_id, data_generation, version)
}

/// A fresh store runs the v1 schema and then every migration up to `version` in its one
/// creation transaction, so a fresh and a migrated store have equal hashes by construction.
fn build(
    path: &Path,
    realm_id: &RealmId,
    data_generation: [u8; 32],
    version: u32,
) -> Result<(), StoreError> {
    // The umask may have trimmed the creation mode; SQLite copies it to -wal/-shm.
    fs::set_permissions(path, fs::Permissions::from_mode(STORE_MODE))
        .map_err(|e| StoreError::io(path, e))?;
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt)
        .map_err(|e| StoreError::io(path, std::io::Error::other(e.to_string())))?;
    let mut conn = Connection::open_with_flags(path, flags()).map_err(sq(path))?;
    apply_pragmas(&conn)?;
    let err = sq(path);
    let tx = conn.transaction().map_err(err)?;
    tx.execute_batch(SCHEMA_V1).map_err(err)?;
    for m in compiled_migrations().iter().filter(|m| m.to <= version) {
        (m.apply)(&tx)?;
    }
    tx.execute(
        "INSERT INTO meta (singleton, realm_id, data_generation, journal_head_seq, \
         journal_head_hash, store_schema, rate_salt) VALUES (1, ?1, ?2, 0, ?3, ?4, ?5)",
        rusqlite::params![
            realm_id.to_string(),
            data_generation.as_slice(),
            [0u8; 32].as_slice(),
            version,
            salt.as_slice()
        ],
    )
    .map_err(err)?;
    // Placeholder until admin first writes the configuration copy.
    tx.execute(
        "INSERT INTO config_copy (singleton, revision, json, written_at) VALUES (1, 0, '{}', 0)",
        [],
    )
    .map_err(err)?;
    tx.pragma_update(None, "user_version", version)
        .map_err(err)?;
    tx.commit().map_err(err)
}

/// SQLITE_CANTOPEN_SYMLINK: a path component is a symbolic link (NOFOLLOW).
const CANTOPEN_SYMLINK: i32 = 1550;

/// How long `admin` waits for a realm store's write lock before it reports the store busy.
pub const ADMIN_BUSY_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// `admin` retries a locked store every millisecond, for up to [`ADMIN_BUSY_WAIT`]. SQLite's
/// own handler backs off to 100 ms between tries, so a writer that releases the lock only
/// briefly between back-to-back transactions could make it miss every chance; polling
/// this often takes the first gap.
fn admin_busy_wait(conn: &mut Connection) -> Result<(), StoreError> {
    let mut since = std::time::Instant::now();
    conn.busy_handler(Some(move |count: i32| {
        if count == 0 {
            since = std::time::Instant::now();
        }
        if since.elapsed() >= ADMIN_BUSY_WAIT || crate::admin_conn::call_over() {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
        true
    }))
    .map_err(|e| StoreError::sqlite(conn, e))
}

/// In Admin mode, turns a failure to open into something actionable: a symlinked path
/// component is named as such, and any other open failure re-runs the regular-file checks
/// (a `-wal`/`-shm` may have been swapped for a symlink after the first check).
fn explain_open_failure(path: &Path, mode: OpenMode, e: StoreError) -> StoreError {
    use rusqlite::ErrorCode::CannotOpen;
    if mode != OpenMode::Admin {
        return e;
    }
    let StoreError::Sqlite {
        source: rusqlite::Error::SqliteFailure(f, _),
        ..
    } = &e
    else {
        return e;
    };
    if f.extended_code == CANTOPEN_SYMLINK {
        // A symlinked -wal/-shm gives the same code; prefer the specific finding.
        return check_regular(path, false)
            .err()
            .unwrap_or(StoreError::SymlinkedPath(path.to_path_buf()));
    }
    if f.code == CannotOpen {
        if let Err(t) = check_regular(path, false) {
            return t;
        }
    }
    e
}

#[cfg(test)]
type BeforeConnect = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
thread_local! {
    /// Test hook: runs once, on this thread, right before an open's connection is opened.
    pub(crate) static BEFORE_CONNECT: std::cell::RefCell<Option<BeforeConnect>> =
        std::cell::RefCell::new(None);
}

/// Opens an existing store.
///
/// `path` must be canonical: SQLite's NOFOLLOW rejects any symbolic link in any component
/// (reported as `SymlinkedPath`). Callers canonicalise `--root` once at start-up;
/// `open_store` deliberately does not canonicalise.
///
/// No connection checkpoints on close ([`keep_side_files`]): an open that fails, however it
/// ends, leaves the `-wal` as it is, so an admin caller can read what its frames hold before
/// it decides to checkpoint them. A [`Store`] that opened folds its frames when dropped, best
/// effort (see its `Drop`).
///
/// # Errors
/// `Tampered` / `TooNew` per spec §2.2 (Admin mode), `Io` / `Sqlite` otherwise.
pub fn open_store(path: &Path, realm_id: &RealmId, mode: OpenMode) -> Result<Store, StoreError> {
    let admin = mode == OpenMode::Admin;
    if admin {
        check_store_place(path)?;
        ensure_placeholder(path)?;
        check_regular(path, false)?;
    } else {
        refuse_journal(path)?;
        check_regular(path, true)?;
    }
    let sqlite = sq(path);
    #[cfg(test)]
    BEFORE_CONNECT.with(|h| h.borrow_mut().take().map(|f| f(path)));
    // Taken before the connection opens and dropped after it closes, on every outcome.
    let held = crate::open_conns::Held::new(path)?;
    let mut conn = Connection::open_with_flags(path, flags())
        .map_err(sqlite)
        .map_err(|e| explain_open_failure(path, mode, e))?;
    keep_side_files(&conn).map_err(sqlite)?;
    if admin {
        // Opening reads nothing. Whatever file the connection landed on, the name still holds
        // admin's store and the placeholder before anything is read (see `hot_journal`). The
        // first read opens the `-wal` and `-shm`, so they are looked at again right before it:
        // SQLite's read-only retry of a FIFO nobody writes would wait for a writer.
        check_store_place(path)?;
        require_placeholder(path)?;
        check_regular(path, false)?;
        first_read(&conn, path)
            .map_err(|e| classify(path, e))
            .map_err(|e| explain_open_failure(path, mode, e))?;
        require_placeholder(path)?;
    }
    let realm_id = realm_id.to_string();
    let checked = apply_pragmas(&conn).and_then(|()| {
        if mode == OpenMode::Admin {
            configure_admin_conn(&mut conn)?;
            admin_busy_wait(&mut conn)?;
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| StoreError::sqlite(&conn, e))?;
            verify(&tx, &realm_id, &[])?;
        }
        Ok(())
    });
    checked
        .map_err(|e| explain_interrupt(path, e))
        .map_err(|e| classify(path, e))
        .map_err(|e| explain_open_failure(path, mode, e))?;
    Ok(Store {
        conn,
        mode,
        realm_id,
        extra_hashes: Vec::new(),
        _held: held,
    })
}

impl Store {
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub(crate) fn realm_id(&self) -> &str {
        &self.realm_id
    }

    pub(crate) fn extra_hashes(&self) -> &[(u32, [u8; 32])] {
        &self.extra_hashes
    }

    #[must_use]
    pub fn mode(&self) -> OpenMode {
        self.mode
    }

    /// The hash of this store's `sqlite_master` right now.
    ///
    /// # Errors
    /// As [`schema_hash`].
    pub fn schema_hash(&self) -> Result<[u8; 32], StoreError> {
        schema_hash(&self.conn)
    }

    /// Test hook: an integer pragma value.
    ///
    /// # Errors
    /// `Sqlite` on failure.
    #[cfg(feature = "test-hooks")]
    pub fn pragma_i64(&self, name: &str) -> Result<i64, StoreError> {
        self.conn
            .pragma_query_value(None, name, |r| r.get(0))
            .map_err(|e| StoreError::sqlite(&self.conn, e))
    }

    /// Test hook: a text pragma value.
    ///
    /// # Errors
    /// `Sqlite` on failure.
    #[cfg(feature = "test-hooks")]
    pub fn pragma_text(&self, name: &str) -> Result<String, StoreError> {
        self.conn
            .pragma_query_value(None, name, |r| r.get(0))
            .map_err(|e| StoreError::sqlite(&self.conn, e))
    }

    /// Test hook: whether `SQLITE_DBCONFIG_DEFENSIVE` is on.
    ///
    /// # Errors
    /// `Sqlite` on failure.
    #[cfg(feature = "test-hooks")]
    pub fn defensive(&self) -> Result<bool, StoreError> {
        self.conn
            .db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE)
            .map_err(|e| StoreError::sqlite(&self.conn, e))
    }

    /// Runs `f` in a deferred read transaction, which never blocks (or is blocked by) a
    /// writer in WAL mode, and rolls it back. In Admin mode the schema is re-hashed first,
    /// as `write_tx` does.
    ///
    /// # Errors
    /// `Tampered` if the schema changed under us; whatever `f` returns; `Sqlite`.
    pub fn read_tx<T>(
        &self,
        f: impl FnOnce(&Transaction) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| StoreError::sqlite(&self.conn, e))?;
        let run = || {
            if self.mode == OpenMode::Admin {
                verify(&tx, &self.realm_id, &self.extra_hashes)?;
            }
            f(&tx)
        };
        run().map_err(|e| self.explain(e))
    }

    fn explain(&self, e: StoreError) -> StoreError {
        if self.mode != OpenMode::Admin {
            return e;
        }
        let path = self.conn.path().map(PathBuf::from).unwrap_or_default();
        explain_interrupt(&path, e)
    }

    /// Runs `f` in a `BEGIN IMMEDIATE` transaction and commits if it returns `Ok`. In
    /// Admin mode the schema is re-hashed on every call, right after `BEGIN IMMEDIATE`
    /// (the header cookie can be restored after editing the schema, so it isn't trusted).
    ///
    /// # Errors
    /// `Tampered` if the schema changed under us; whatever `f` returns; `Sqlite`.
    pub fn write_tx<T>(
        &mut self,
        f: impl FnOnce(&Transaction) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let Self {
            conn,
            mode,
            realm_id,
            extra_hashes,
            ..
        } = self;
        let path = conn.path().map(PathBuf::from).unwrap_or_default();
        let sq = sq(&path);
        let admin = *mode == OpenMode::Admin;
        let run = || {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sq)?;
            if admin {
                verify(&tx, realm_id, extra_hashes)?;
            }
            let out = f(&tx)?;
            tx.commit().map_err(sq)?;
            Ok(out)
        };
        let out = run();
        if admin {
            out.map_err(|e| explain_interrupt(&path, e))
        } else {
            out
        }
    }
}

impl Store {
    /// As [`Store::write_tx`], for a request that must finish by `deadline`: the wait for the
    /// write lock ends at `deadline`, and once the lock is held, a `deadline` already passed
    /// refuses before `f` runs. Either way nothing is written and the caller may retry.
    ///
    /// # Errors
    /// `Refused` (`realm_not_ready`) past the deadline; as [`Store::write_tx`].
    pub fn write_tx_by<T>(
        &mut self,
        deadline: std::time::Instant,
        f: impl FnOnce(&Transaction) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(late());
        }
        self.conn
            .busy_timeout(left)
            .map_err(|e| StoreError::sqlite(&self.conn, e))?;
        let out = self.write_tx(|tx| {
            if std::time::Instant::now() >= deadline {
                return Err(late());
            }
            f(tx)
        });
        let out = match out {
            Err(StoreError::Sqlite { source, .. })
                if source.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) =>
            {
                Err(late())
            }
            other => other,
        };
        self.conn
            .busy_timeout(BUSY_TIMEOUT)
            .map_err(|e| StoreError::sqlite(&self.conn, e))?;
        out
    }
}

/// The refusal of a write whose request ran out of time before it could start.
fn late() -> StoreError {
    StoreError::Refused(nbm_types::NbmError::new(
        nbm_types::ErrorCode::RealmNotReady,
        None,
        "the request ran out of time waiting for the realm's store; nothing was written",
        "Retry the request.",
    ))
}

impl Drop for Store {
    /// What SQLite's own close did, short of removing the side files: fold every frame into
    /// the main file and empty the `-wal`, so a stopped store's main file stands alone as it
    /// used to. Best effort and never waits (a reader keeps it from finishing, as it kept
    /// SQLite's); nothing relies on it, and wherever the main file must stand alone admin
    /// checkpoints explicitly and checks the result.
    fn drop(&mut self) {
        let _ = self.conn.busy_handler(None::<fn(i32) -> bool>);
        let _ = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    }
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.conn.path())
            .field("mode", &self.mode)
            .field("realm_id", &self.realm_id)
            .finish_non_exhaustive()
    }
}
