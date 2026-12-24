//! A self-contained copy of a store with a fresh data generation (export.snapshot).
use crate::admin_conn::{call_over, configure_admin_conn};
use crate::error::StoreError;
use crate::meta::{self, Head};
use crate::open::{refuse_leftover_sidecars, sidecar, verify, Store};
use crate::wal_guard::open_main_file;
use nbm_types::{ErrorCode, NbmError};
use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags, Transaction};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

const SNAPSHOT_MODE: u32 = 0o640;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotCopy {
    pub store_schema: u32,
    /// The store's size as copied: its page count times its page size.
    pub bytes: u64,
}

/// How far a copy got: its page size, the pages it copies and the pages copied so far.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub page_size: u64,
    pub pages: u64,
    pub copied: u64,
}

impl Progress {
    /// The store's size: pages times page size (0 before it was read).
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.pages.saturating_mul(self.page_size)
    }

    /// The bytes copied so far.
    #[must_use]
    pub fn copied_bytes(&self) -> u64 {
        self.copied.saturating_mul(self.page_size)
    }
}

/// What [`write_snapshot_with`]'s caller may do during a copy.
#[derive(Default)]
pub struct CopyHooks<'a> {
    /// Called once inside the copy's read transaction, as soon as the store it copies is
    /// fixed: nothing any connection writes after that is in the copy.
    pub on_fixed: Option<&'a mut dyn FnMut()>,
    /// Asked between steps; `true` stops the copy, which then keeps nothing.
    pub stop: Option<&'a dyn Fn() -> bool>,
    /// Filled in as the copy runs.
    pub progress: Progress,
}

/// Copies `src` with SQLite's online backup API into `dest` (created new: mode 0640,
/// fails if it exists), in steps within the caller's budget ([`crate::within`]) and from one
/// read transaction of the source, re-verifies the copy (schema hash, `meta.realm_id`), then
/// in the copy sets `data_generation = generation` and `attested_head = attested`, puts it in
/// WAL mode (the only mode admin opens a store in), closes it, which checkpoints the WAL into
/// the file and leaves one self-contained file, fsyncs it and checks it again as admin reads
/// a store's main file. The copy's connection has admin's settings.
/// On any error `dest` is removed.
///
/// # Errors
/// `Refused` (`store_settling`) when the store is larger than [`STORE_CAP_BYTES`] or the
/// budget ran out before the copy finished; `Io` when `dest` exists or can't be written,
/// `Tampered` when the copy fails verification, `Sqlite` otherwise.
pub fn write_snapshot(
    src: &Store,
    dest: &Path,
    generation: [u8; 32],
    attested: Option<Head>,
) -> Result<SnapshotCopy, StoreError> {
    write_snapshot_with(src, dest, generation, attested, &mut CopyHooks::default())
}

/// [`write_snapshot`] with the caller's [`CopyHooks`].
///
/// # Errors
/// As [`write_snapshot`]; a copy stopped by `hooks.stop` is refused as `store_settling`.
pub fn write_snapshot_with(
    src: &Store,
    dest: &Path,
    generation: [u8; 32],
    attested: Option<Head>,
    hooks: &mut CopyHooks<'_>,
) -> Result<SnapshotCopy, StoreError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SNAPSHOT_MODE)
        .open(dest)
        .map_err(|e| StoreError::io(dest, e))?;
    let built = build(src, dest, generation, attested, hooks);
    if built.is_err() {
        for p in [
            dest.to_path_buf(),
            sidecar(dest, "-wal"),
            sidecar(dest, "-shm"),
            sidecar(dest, "-journal"),
        ] {
            match fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                // A partial snapshot left behind matters more than the original failure.
                Err(e) => return Err(StoreError::io(&p, e)),
            }
        }
    }
    built
}

/// The largest store `export.snapshot` copies, in bytes (pages times page size): well past
/// what a realm reaches within its limits apart from years of audit history (contract 2.8).
pub const STORE_CAP_BYTES: u64 = 4 << 30;

/// Pages copied per step; the call's budget ([`crate::within`]) is checked between steps.
const STEP_PAGES: std::ffi::c_int = 256;

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    /// Test hook: a pause after each step of a copy on this thread.
    pub(crate) static STEP_PAUSE: std::cell::Cell<std::time::Duration> =
        const { std::cell::Cell::new(std::time::Duration::ZERO) };
}

/// Test hook: pauses for `by` after each step of every copy later run on this thread.
#[cfg(feature = "test-hooks")]
pub fn pause_steps_on_this_thread(by: std::time::Duration) {
    STEP_PAUSE.with(|p| p.set(by));
}

/// The retryable refusal of a copy: nothing was kept.
fn settling(path: &Path, why: String) -> StoreError {
    StoreError::Refused(NbmError::new(
        ErrorCode::StoreSettling,
        Some("/args/realm".into()),
        format!("{}: {why}, so nothing was kept.", path.display()),
        "Retry export.snapshot up to 3 times, 10 seconds apart. If it is still refused, tell the owner: the store's files are being written heavily, are larger than a store is copied, or the data disk is slow.",
    ))
}

/// The permanent refusal of a store past [`STORE_CAP_BYTES`]: nothing was copied, and a retry
/// is refused the same way.
fn too_large(path: &Path, bytes: u64) -> StoreError {
    StoreError::Refused(NbmError::new(
        ErrorCode::StoreTooLarge,
        Some("/args/realm".into()),
        format!(
            "{}: the store holds {bytes} bytes, more than the {STORE_CAP_BYTES} bytes a store is copied up to, so nothing was copied.",
            path.display()
        ),
        "Retrying does not help. Tell the owner: the realm's store has outgrown what export.snapshot copies; back up the data volume as a whole instead.",
    ))
}

/// Refuses a store of `bytes` past [`STORE_CAP_BYTES`] as `store_too_large`.
///
/// # Errors
/// `Refused` (`store_too_large`) past the cap.
pub fn refuse_past_cap(path: &Path, bytes: u64) -> Result<(), StoreError> {
    if bytes > STORE_CAP_BYTES {
        return Err(too_large(path, bytes));
    }
    Ok(())
}

/// The pages of the store in `tx`'s snapshot, refused past [`STORE_CAP_BYTES`].
fn pages_to_copy(tx: &Transaction, path: &Path, p: &mut Progress) -> Result<i64, StoreError> {
    let q = |sql: &str| {
        tx.query_row(sql, [], |r| r.get::<_, i64>(0))
            .map_err(|e| StoreError::sqlite(tx, e))
    };
    let (pages, size) = (q("PRAGMA page_count")?, q("PRAGMA page_size")?);
    let (Ok(n), Ok(each)) = (u64::try_from(pages), u64::try_from(size)) else {
        return Err(StoreError::Tampered(format!(
            "{}: {pages} pages of {size} bytes",
            path.display()
        )));
    };
    (p.pages, p.page_size) = (n, each);
    refuse_past_cap(path, p.bytes())?;
    Ok(pages)
}

/// Copies the store in `tx`'s snapshot into `dst`, [`STEP_PAGES`] at a time. The source's
/// read transaction is held throughout, so writes by other connections never restart the
/// copy, and the call's budget is checked between steps.
fn copy_pages(
    tx: &Transaction,
    dst: &mut Connection,
    path: &Path,
    hooks: &mut CopyHooks<'_>,
) -> Result<(), StoreError> {
    let backup = Backup::new(tx, dst).map_err(|e| StoreError::sqlite(tx, e))?;
    loop {
        let step = backup
            .step(STEP_PAGES)
            .map_err(|e| StoreError::sqlite(tx, e))?;
        let p = backup.progress();
        let copied = p.pagecount.saturating_sub(p.remaining);
        hooks.progress.copied = u64::try_from(copied).unwrap_or(0);
        match step {
            StepResult::Done => return Ok(()),
            StepResult::More => {}
            // Busy or Locked: the copy is incomplete, which is not tampering.
            other => {
                let code = match other {
                    StepResult::Locked => rusqlite::ffi::SQLITE_LOCKED,
                    _ => rusqlite::ffi::SQLITE_BUSY,
                };
                return Err(StoreError::sqlite(
                    tx,
                    rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(code),
                        Some(format!("backup did not complete: {other:?}")),
                    ),
                ));
            }
        }
        #[cfg(any(test, feature = "test-hooks"))]
        std::thread::sleep(STEP_PAUSE.with(std::cell::Cell::get));
        let stopped = hooks.stop.is_some_and(|stop| stop());
        if stopped || call_over() {
            let why = if stopped {
                "the copy was stopped"
            } else {
                "the copy did not finish in the time it has"
            };
            return Err(settling(
                path,
                format!("{why} ({copied} of {} pages copied)", p.pagecount),
            ));
        }
    }
}

fn build(
    src: &Store,
    dest: &Path,
    generation: [u8; 32],
    attested: Option<Head>,
    hooks: &mut CopyHooks<'_>,
) -> Result<SnapshotCopy, StoreError> {
    // The umask may have trimmed the creation mode.
    fs::set_permissions(dest, fs::Permissions::from_mode(SNAPSHOT_MODE))
        .map_err(|e| StoreError::io(dest, e))?;
    let mut dst = Connection::open_with_flags(
        dest,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| StoreError::Sqlite {
        path: dest.to_path_buf(),
        source: e,
    })?;
    configure_admin_conn(&mut dst)?;
    dst.busy_timeout(std::time::Duration::from_millis(5000))
        .map_err(|e| StoreError::sqlite(&dst, e))?;
    let path = src
        .conn()
        .path()
        .map(std::path::PathBuf::from)
        .unwrap_or_default();
    // One read transaction: the store checked is the store measured and copied, and the copy
    // stops at its page count. Reading the page count starts the read: from then on the
    // transaction sees this store whatever is written beside it.
    src.read_tx(|tx| {
        let pages = pages_to_copy(tx, &path, &mut hooks.progress)?;
        if let Some(fixed) = hooks.on_fixed.as_mut() {
            fixed();
        }
        dst.pragma_update(None, "max_page_count", pages)
            .map_err(|e| StoreError::sqlite(&dst, e))?;
        copy_pages(tx, &mut dst, &path, hooks)
    })?;
    verify(&dst, src.realm_id(), src.extra_hashes())?;
    let store_schema = {
        let tx = dst
            .unchecked_transaction()
            .map_err(|e| StoreError::sqlite(&dst, e))?;
        meta::set_snapshot_identity(&tx, generation, attested)?;
        let schema = meta::get(&tx)?.store_schema;
        tx.commit().map_err(|e| StoreError::sqlite(&dst, e))?;
        schema
    };
    let mode: String = dst
        .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
        .map_err(|e| StoreError::sqlite(&dst, e))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(StoreError::Tampered(format!(
            "snapshot journal_mode is {mode}, not wal"
        )));
    }
    dst.close().map_err(|(c, e)| StoreError::sqlite(&c, e))?;
    refuse_leftover_sidecars(dest, "snapshot")?;
    OpenOptions::new()
        .write(true)
        .open(dest)
        .and_then(|f| f.sync_all())
        .map_err(|e| StoreError::io(dest, e))?;
    check_copy(dest, src.realm_id(), src.extra_hashes(), generation)?;
    Ok(SnapshotCopy {
        store_schema,
        bytes: hooks.progress.bytes(),
    })
}

/// The closed copy, as admin reads a store's main file: it passes the store checks with the
/// new generation, and its `meta` page (page 2, read without SQLite) holds the same row.
fn check_copy(
    dest: &Path,
    realm_id: &str,
    extra: &[(u32, [u8; 32])],
    generation: [u8; 32],
) -> Result<(), StoreError> {
    let bad = |what: &str| StoreError::Tampered(format!("{}: the copy {what}", dest.display()));
    {
        let conn = open_main_file(dest)?;
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| StoreError::sqlite(&conn, e))?;
        verify(&tx, realm_id, extra)?;
        if meta::get(&tx)?.data_generation != generation {
            return Err(bad("does not carry its new generation"));
        }
    }
    match crate::meta_page::read(dest)? {
        Some((id, gen, _)) if id == realm_id && gen.as_slice() == generation.as_slice() => Ok(()),
        _ => Err(bad("holds another meta row on page 2")),
    }
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
