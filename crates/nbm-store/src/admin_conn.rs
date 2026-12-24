//! The settings every `admin` connection to a store gets before it reads a table. The store,
//! its `-wal` and its `-shm` are written by `front`, so each setting bounds what those bytes
//! can make `admin` do:
//!
//! - defensive mode, `trusted_schema` off and `cell_size_check` on, as for every connection;
//! - triggers and views are switched off: the store schema has neither, so nothing in the
//!   file can attach SQL to `admin`'s statements;
//! - the main file is never memory-mapped (`mmap_size` 0), and sorts and sub-journals stay in
//!   memory;
//! - no value read may be over [`ADMIN_LENGTH_LIMIT`];
//! - no statement may run for longer than [`ADMIN_STATEMENT_LIMIT`]: past it, SQLite stops the
//!   statement and the caller gets an error naming the limit. A bare `COUNT(*)` of a whole
//!   table runs as one step the deadline check never sees, so admin counts rows with
//!   `count(rowid)`, which steps through the table;
//! - a whole call (an inspection, a tick step, a copy) may be given one budget with
//!   [`within`]: every statement deadline and lock wait on this thread then ends with it, so
//!   many statements can't each take the full statement limit.
use crate::error::StoreError;
use rusqlite::config::DbConfig;
use rusqlite::limits::Limit;
use rusqlite::trace::{TraceEvent, TraceEventCodes};
use rusqlite::Connection;
use std::cell::Cell;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::thread::LocalKey;
use std::time::{Duration, Instant};

/// The largest value, in bytes, `admin` reads from a store.
pub(crate) const ADMIN_LENGTH_LIMIT: i32 = 1 << 20;

/// The longest one statement on an `admin` connection may run, waits for a lock included.
/// An honest statement on a store of any supported size ends well within it.
pub const ADMIN_STATEMENT_LIMIT: Duration = Duration::from_secs(120);

/// How many virtual-machine steps pass between two checks of the statement's deadline.
const CHECK_EVERY: i32 = 10_000;

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Asked by admin's store work whether admin is stopping (see [`stoppable`]).
pub type StopAsked = Arc<dyn Fn() -> bool + Send + Sync>;

thread_local! {
    /// When the call running on this thread must end (`u64::MAX`: no budget).
    static CALL_END: Cell<u64> = const { Cell::new(u64::MAX) };
    /// Whether the call running on this thread is to stop now.
    static STOP: Cell<Option<StopAsked>> = const { Cell::new(None) };
    /// The statement limit this thread's statements get instead of their connection's.
    static SPAN: Cell<Option<u64>> = const { Cell::new(None) };
}

/// Runs `f` with `key` set to `value`, and puts the earlier value back however `f` ends.
fn scoped<V: 'static, T>(key: &'static LocalKey<Cell<V>>, value: V, f: impl FnOnce() -> T) -> T {
    struct Back<V: 'static>(&'static LocalKey<Cell<V>>, Option<V>);
    impl<V> Drop for Back<V> {
        fn drop(&mut self) {
            if let Some(v) = self.1.take() {
                self.0.with(|c| c.set(v));
            }
        }
    }
    let _back = Back(key, Some(key.with(|c| c.replace(value))));
    f()
}

/// Runs `f` with a budget of `limit` for all of admin's store work on this thread: a
/// statement, lock wait or stepped copy still running past it is stopped, and the store
/// call fails as if its statement had run too long. Nested budgets keep the earlier end.
pub fn within<T>(limit: Duration, f: impl FnOnce() -> T) -> T {
    let end = now_ms().saturating_add(limit_ms(limit));
    scoped(&CALL_END, CALL_END.with(Cell::get).min(end), f)
}

/// Runs `f` so that its statements, lock waits and stepped copies also stop once `stop`
/// answers `true`, as when its budget runs out.
pub fn stoppable<T>(stop: StopAsked, f: impl FnOnce() -> T) -> T {
    scoped(&STOP, Some(stop), f)
}

/// Runs `f` with every statement it starts allowed `limit` instead of its connection's
/// statement limit (a call budget and a stop still end it).
pub fn long_statements<T>(limit: Duration, f: impl FnOnce() -> T) -> T {
    scoped(&SPAN, Some(limit_ms(limit)), f)
}

/// The call running on this thread is to stop ([`stoppable`]).
#[must_use]
pub fn stop_asked() -> bool {
    STOP.with(|c| {
        let stop = c.take();
        let asked = stop.as_ref().is_some_and(|f| f());
        c.set(stop);
        asked
    })
}

/// The budget of the call running on this thread (see [`within`]) has run out, or the call
/// is to stop.
pub(crate) fn call_over() -> bool {
    now_ms() > CALL_END.with(Cell::get) || stop_asked()
}

fn now_ms() -> u64 {
    u64::try_from(EPOCH.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn limit_ms(limit: Duration) -> u64 {
    u64::try_from(limit.as_millis()).unwrap_or(u64::MAX)
}

/// Applies every setting in the module doc to `conn`. None of them reads the file.
///
/// # Errors
/// `Sqlite` when a setting can't be applied.
pub(crate) fn configure_admin_conn(conn: &mut Connection) -> Result<(), StoreError> {
    configure_admin_conn_with(conn, ADMIN_STATEMENT_LIMIT)
}

pub(crate) fn configure_admin_conn_with(
    conn: &mut Connection,
    limit: Duration,
) -> Result<(), StoreError> {
    settings(conn).map_err(|e| StoreError::sqlite(conn, e))?;
    bound_statements(conn, limit).map_err(|e| StoreError::sqlite(conn, e))
}

fn settings(conn: &Connection) -> rusqlite::Result<()> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
    conn.pragma_update(None, "trusted_schema", false)?;
    conn.pragma_update(None, "cell_size_check", true)?;
    conn.pragma_update(None, "mmap_size", 0)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, ADMIN_LENGTH_LIMIT)?;
    Ok(())
}

/// Each statement start sets a deadline `limit` away; the progress handler stops the
/// statement once it has passed.
fn bound_statements(conn: &mut Connection, limit: Duration) -> rusqlite::Result<()> {
    let deadline = Arc::new(AtomicU64::new(u64::MAX));
    let (set, check) = (Arc::clone(&deadline), deadline);
    let span = limit_ms(limit);
    conn.trace_v2(
        TraceEventCodes::SQLITE_TRACE_STMT,
        Some(move |e: TraceEvent<'_>| {
            if let TraceEvent::Stmt(..) = e {
                let span = SPAN.with(Cell::get).unwrap_or(span);
                set.store(now_ms().saturating_add(span), Ordering::Relaxed);
            }
        }),
    )?;
    conn.progress_handler(
        CHECK_EVERY,
        Some(move || now_ms() > check.load(Ordering::Relaxed) || call_over()),
    )
}

/// Turns SQLite's "interrupted" (the statement ran past its limit) into an error that says
/// so; every other error passes through.
pub(crate) fn explain_interrupt(path: &Path, e: StoreError) -> StoreError {
    match e {
        StoreError::Sqlite {
            source: rusqlite::Error::SqliteFailure(f, _),
            ..
        } if f.code == rusqlite::ErrorCode::OperationInterrupted => StoreError::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "work on the store ran past its time limit (a statement may run {} s) and was stopped",
                    ADMIN_STATEMENT_LIMIT.as_secs()
                ),
            ),
        ),
        e => e,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
    use super::*;

    fn configured(limit: Duration) -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        configure_admin_conn_with(&mut c, limit).unwrap();
        c
    }

    #[test]
    fn a_statement_that_runs_past_its_limit_is_stopped() {
        let c = configured(Duration::from_millis(200));
        let started = Instant::now();
        let r: rusqlite::Result<i64> = c.query_row(
            "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) \
             SELECT count(*) FROM n",
            [],
            |r| r.get(0),
        );
        let e = r.unwrap_err();
        assert_eq!(
            e.sqlite_error_code(),
            Some(rusqlite::ErrorCode::OperationInterrupted)
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        // The next statement gets its own time.
        let one: i64 = c.query_row("SELECT 1", [], |r| r.get(0)).unwrap();
        assert_eq!(one, 1);
    }

    #[test]
    fn a_call_budget_bounds_many_statements_together() {
        let c = configured(ADMIN_STATEMENT_LIMIT);
        let slow = "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n LIMIT 400000) \
                    SELECT count(x) FROM n";
        let started = Instant::now();
        let r = within(Duration::from_millis(300), || -> rusqlite::Result<()> {
            loop {
                c.query_row(slow, [], |r| r.get::<_, i64>(0))?;
            }
        });
        assert_eq!(
            r.unwrap_err().sqlite_error_code(),
            Some(rusqlite::ErrorCode::OperationInterrupted)
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(!call_over());
        c.query_row(slow, [], |r| r.get::<_, i64>(0)).unwrap();
    }

    const ENDLESS: &str = "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n) \
                           SELECT count(*) FROM n";

    #[test]
    fn a_stop_ends_a_running_statement_and_only_inside_its_scope() {
        let c = configured(ADMIN_STATEMENT_LIMIT);
        let started = Instant::now();
        let stop: StopAsked = Arc::new(move || started.elapsed() > Duration::from_millis(200));
        let r = stoppable(stop, || c.query_row(ENDLESS, [], |r| r.get::<_, i64>(0)));
        assert_eq!(
            r.unwrap_err().sqlite_error_code(),
            Some(rusqlite::ErrorCode::OperationInterrupted)
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(!stop_asked());
    }

    #[test]
    fn long_statements_run_past_the_connections_limit() {
        let c = configured(Duration::from_millis(100));
        let slow = "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n LIMIT 3000000) \
                    SELECT count(x) FROM n";
        let started = Instant::now();
        let n: i64 = long_statements(Duration::from_secs(60), || {
            c.query_row(slow, [], |r| r.get(0))
        })
        .unwrap();
        assert_eq!(n, 3_000_000);
        assert!(
            started.elapsed() > Duration::from_millis(100),
            "too fast to tell"
        );
        let short = long_statements(Duration::from_millis(1), || {
            c.query_row(ENDLESS, [], |r| r.get::<_, i64>(0))
        });
        assert!(short.is_err());
    }

    #[test]
    fn triggers_and_views_do_not_run() {
        let c = configured(ADMIN_STATEMENT_LIMIT);
        c.execute_batch(
            "CREATE TABLE t (x INTEGER); CREATE TABLE seen (x INTEGER);
             CREATE TRIGGER tr AFTER INSERT ON t BEGIN INSERT INTO seen VALUES (1); END;
             CREATE VIEW v AS SELECT x FROM t;
             INSERT INTO t VALUES (1);",
        )
        .unwrap();
        let seen: i64 = c
            .query_row("SELECT count(*) FROM seen", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seen, 0);
        assert!(c
            .query_row("SELECT x FROM v", [], |r| r.get::<_, i64>(0))
            .is_err());
    }

    #[test]
    fn the_main_file_is_not_mapped_and_long_values_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let mut c = Connection::open(d.path().join("s.sqlite")).unwrap();
        configure_admin_conn(&mut c).unwrap();
        let mmap: i64 = c.query_row("PRAGMA mmap_size", [], |r| r.get(0)).unwrap();
        assert_eq!(mmap, 0);
        let r: rusqlite::Result<i64> = c.query_row(
            "SELECT length(zeroblob(?1))",
            [ADMIN_LENGTH_LIMIT + 1],
            |r| r.get(0),
        );
        assert!(r.is_err());
    }

    fn opcodes(c: &Connection, sql: &str) -> Vec<String> {
        let mut stmt = c.prepare(&format!("EXPLAIN {sql}")).unwrap();
        let ops = stmt.query_map([], |r| r.get::<_, String>(1)).unwrap();
        ops.collect::<Result<_, _>>().unwrap()
    }

    #[test]
    fn counting_by_rowid_steps_through_the_table() {
        let c = configured(ADMIN_STATEMENT_LIMIT);
        c.execute_batch("CREATE TABLE t (x INTEGER);").unwrap();
        assert!(opcodes(&c, "SELECT COUNT(*) FROM t").contains(&"Count".to_owned()));
        let by_rowid = opcodes(&c, "SELECT count(rowid) FROM t");
        assert!(!by_rowid.contains(&"Count".to_owned()), "{by_rowid:?}");
        assert!(by_rowid.contains(&"Next".to_owned()), "{by_rowid:?}");
    }

    /// No store read counts a whole table with a bare `COUNT(*)` (see the module doc).
    #[test]
    fn no_store_read_counts_a_whole_table_in_one_step() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if !name.ends_with(".rs") || name.ends_with("_tests.rs") || name == "admin_conn.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap().to_lowercase();
            for (at, _) in text.match_indices("count(*) from ") {
                let rest = text.get(at + "count(*) from ".len()..).unwrap();
                let table_end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
                    .unwrap_or(rest.len());
                // A `\` ends a line inside a Rust string; the SQL goes on after it.
                let next = rest
                    .get(table_end..)
                    .unwrap()
                    .trim_start_matches(|c: char| c.is_whitespace() || c == '\\')
                    .chars()
                    .next();
                assert!(
                    !matches!(next, Some('"' | ')' | ',')),
                    "{name}: a bare count of a whole table: {}",
                    rest.get(..table_end).unwrap()
                );
            }
        }
    }
}
