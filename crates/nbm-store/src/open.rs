//! Creating and opening a store. Admin mode treats the file as hostile (spec §2.2).
use crate::error::StoreError;
use crate::hot_journal::{first_read, refuse_journal, ReadGuard};
use crate::migrate::compiled_migrations;
use crate::schema::{expected_hash, schema_hash, SCHEMA_V1, STORE_SCHEMA};
use nbm_types::RealmId;
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    /// Full tamper policy: path checks, schema hash, realm id, schema re-check per write.
    Admin,
    /// Same connection hardening, no tamper policy (front's own checks live elsewhere).
    Front,
}

pub struct Store {
    conn: Connection,
    mode: OpenMode,
    realm_id: String,
    /// Extra `(version, hash)` pairs known to this store (migration targets).
    pub(crate) extra_hashes: Vec<(u32, [u8; 32])>,
}

const STORE_MODE: u32 = 0o660;

fn flags() -> OpenFlags {
    OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
}

fn apply_pragmas(conn: &Connection) -> Result<(), StoreError> {
    let err = |e| StoreError::sqlite(conn, e);
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(err)?;
    conn.busy_timeout(std::time::Duration::from_millis(5000))
        .map_err(err)?;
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
    let mode: String = conn
        .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
        .map_err(err)?;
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

/// Spec §2.2 step 1: the store, and its `-wal` and `-shm` if present, are regular files.
fn check_regular(path: &Path) -> Result<(), StoreError> {
    for (p, required) in [
        (path.to_path_buf(), true),
        (sidecar(path, "-wal"), false),
        (sidecar(path, "-shm"), false),
    ] {
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_file() => {}
            Ok(_) => {
                return Err(StoreError::Tampered(format!(
                    "{} is not a regular file",
                    p.display()
                )))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => {}
            Err(e) => return Err(StoreError::io(&p, e)),
        }
    }
    Ok(())
}

/// Maps "this is not a usable database" to `Tampered`; other SQLite errors pass through.
fn classify(path: &Path, e: StoreError) -> StoreError {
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
pub(crate) fn verify(
    conn: &Connection,
    realm_id: &str,
    extra: &[(u32, [u8; 32])],
) -> Result<(), StoreError> {
    let err = |e| StoreError::sqlite(conn, e);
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
    let rows: Vec<(String, i64)> = conn
        .prepare("SELECT realm_id, store_schema FROM meta")
        .and_then(|mut s| s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
        .map_err(err)?;
    match rows.as_slice() {
        [(id, schema)] if id == realm_id && *schema == i64::from(uv) => Ok(()),
        [(id, _)] if id != realm_id => Err(StoreError::Tampered(format!(
            "meta.realm_id is {}, expected {realm_id}",
            nbm_types::logtext::one_line(id, 40)
        ))),
        [_] => Err(StoreError::Tampered(
            "meta.store_schema disagrees with user_version".into(),
        )),
        _ => Err(StoreError::Tampered(
            "meta must hold exactly one row".into(),
        )),
    }
}

/// Creates a new store file (mode 0660) holding `meta`, `config_copy` and an empty outbox.
///
/// # Errors
/// `Io` when the file exists or can't be created, `Sqlite` on schema failures. A partly
/// built file is removed.
pub fn create_store(
    path: &Path,
    realm_id: &RealmId,
    data_generation: [u8; 32],
) -> Result<(), StoreError> {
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
    let mut conn = Connection::open_with_flags(path, flags()).map_err(|e| StoreError::Sqlite {
        path: path.to_path_buf(),
        source: e,
    })?;
    apply_pragmas(&conn)?;
    let err = |e| StoreError::Sqlite {
        path: path.to_path_buf(),
        source: e,
    };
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
/// Admin refuses to read any value over this size, so `front` can't make it allocate
/// unbounded blobs.
const ADMIN_LENGTH_LIMIT: i32 = 1 << 20;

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
        if since.elapsed() >= ADMIN_BUSY_WAIT {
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
        return check_regular(path)
            .err()
            .unwrap_or(StoreError::SymlinkedPath(path.to_path_buf()));
    }
    if f.code == CannotOpen {
        if let Err(t) = check_regular(path) {
            return t;
        }
    }
    e
}

/// Opens an existing store.
///
/// `path` must be canonical: SQLite's NOFOLLOW rejects any symbolic link in any component
/// (reported as `SymlinkedPath`). Callers canonicalise `--root` once at start-up;
/// `open_store` deliberately does not canonicalise.
///
/// # Errors
/// `Tampered` / `TooNew` per spec §2.2 (Admin mode), `Io` / `Sqlite` otherwise.
pub fn open_store(path: &Path, realm_id: &RealmId, mode: OpenMode) -> Result<Store, StoreError> {
    refuse_journal(path)?;
    let guard = if mode == OpenMode::Admin {
        check_regular(path)?;
        let g = ReadGuard::take(path)
            .map_err(|e| classify(path, e))
            .map_err(|e| explain_open_failure(path, mode, e))?;
        Some(g)
    } else {
        None
    };
    let sqlite = |e| StoreError::Sqlite {
        path: path.to_path_buf(),
        source: e,
    };
    let mut conn = Connection::open_with_flags(path, flags())
        .map_err(sqlite)
        .map_err(|e| explain_open_failure(path, mode, e))?;
    if let Some(g) = guard {
        first_read(&conn, path, g)
            .map_err(|e| classify(path, e))
            .map_err(|e| explain_open_failure(path, mode, e))?;
        // A store not yet in WAL mode (a placed snapshot) reads its header again when
        // `apply_pragmas` switches it; refuse a journal that appeared in between.
        refuse_journal(path)?;
    }
    let realm_id = realm_id.to_string();
    let checked = apply_pragmas(&conn).and_then(|()| {
        if mode == OpenMode::Admin {
            admin_busy_wait(&mut conn)?;
            conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, ADMIN_LENGTH_LIMIT)
                .map_err(|e| StoreError::sqlite(&conn, e))?;
            verify(&conn, &realm_id, &[])?;
        }
        Ok(())
    });
    checked
        .map_err(|e| classify(path, e))
        .map_err(|e| explain_open_failure(path, mode, e))?;
    Ok(Store {
        conn,
        mode,
        realm_id,
        extra_hashes: Vec::new(),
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
        if self.mode == OpenMode::Admin {
            verify(&tx, &self.realm_id, &self.extra_hashes)?;
        }
        f(&tx)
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
        } = self;
        let path = conn.path().map(PathBuf::from).unwrap_or_default();
        let sq = |e| StoreError::Sqlite {
            path: path.clone(),
            source: e,
        };
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sq)?;
        if *mode == OpenMode::Admin {
            verify(&tx, realm_id, extra_hashes)?;
        }
        let out = f(&tx)?;
        tx.commit().map_err(sq)?;
        Ok(out)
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
