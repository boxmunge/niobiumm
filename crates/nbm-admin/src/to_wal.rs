//! A put-back store that is not in WAL mode (a snapshot taken by an earlier version) is put
//! in WAL mode by `restore.finalise`, and by `export.snapshot` of a realm awaiting it, never
//! by an ordinary open. Before any connection is opened, its header is read through admin's
//! own descriptor, and a `-wal`, `-shm` or `-journal` beside it is refused. The store is then
//! copied under the read guard into a private directory admin makes inside `data/realms/`
//! (see [`SharedDir::private_dir`]), where nobody else can add a file beside the copy. The
//! copy is switched and checked there, fsynced, and renamed over the store, within the one
//! filesystem, only if the store is still the file that was copied. After the rename the
//! store's name must hold that same file. The put-back file is left as it is until that
//! rename, so an interrupted conversion leaves the realm awaiting finalise as before;
//! start-up removes whatever work directory it left.
use crate::paths::Paths;
use crate::shared_dir::SharedDir;
use nbm_store::to_wal::{copy_unless_wal, switch_copy};
use nbm_store::StoreError;
use nbm_types::fsutil::FileId;
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::Path;

/// What the name of every private directory admin builds a store in starts with.
pub const WORK_TAG: &str = ".admin-work.";
/// Names an earlier version gave its conversion copies: `<id>.sqlite.to-wal.<16 hex>`.
const COPY_TAG: &str = ".sqlite.to-wal.";
/// The most store-directory entries the start-up clean-up looks at.
const CLEAR_SCAN_MAX: usize = 4096;

pub(crate) fn io_fail(what: &str, path: &Path, e: &std::io::Error) -> NbmError {
    NbmError::io(
        what,
        path,
        e,
        "Check the data directory's permissions and free space, then run restore.finalise again.",
    )
}

pub(crate) fn cstring(s: String) -> Result<CString, NbmError> {
    CString::new(s).map_err(|e| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            e.to_string(),
            "report this as a bug",
        )
    })
}

/// Whether `name` is a private work directory, or a conversion copy an earlier version left
/// (or one of its SQLite files).
#[must_use]
pub fn is_work_name(name: &[u8]) -> bool {
    let has = |tag: &str| name.windows(tag.len()).any(|w| w == tag.as_bytes());
    name.starts_with(WORK_TAG.as_bytes()) || has(COPY_TAG)
}

/// Removes every work directory (and old-style conversion copy) an interrupted build left in
/// the store directory, through a checked handle and without following anything
/// (start-up). An entry that can't be removed is logged and left: nothing ever opens a work
/// directory admin did not just make, so a leftover is inert.
///
/// # Errors
/// When the directory is refused (see [`SharedDir::open`]) or can't be listed.
pub fn clear(paths: &Paths) -> Result<(), NbmError> {
    let dir = paths.stores_dir();
    let fail = |e: std::io::Error| io_fail("cannot clear", &dir, &e);
    let Some(d) = SharedDir::open(&dir).map_err(fail)? else {
        return Ok(());
    };
    let listing = d.list(CLEAR_SCAN_MAX).map_err(fail)?;
    for name in listing.names.iter().filter(|n| is_work_name(n.to_bytes())) {
        if let Err(e) = d.remove(name) {
            eprintln!(
                "admin: cannot remove {}/{}; it is left as it is: {e}",
                dir.display(),
                nbm_types::logtext::bytes_one_line(name.to_bytes(), 80)
            );
        }
    }
    if listing.more {
        eprintln!(
            "admin: {} holds more than {CLEAR_SCAN_MAX} entries; a leftover work directory past them is removed at a later start",
            dir.display()
        );
    }
    Ok(())
}

/// A private work directory in the store directory, removed with what it holds when
/// dropped.
pub(crate) struct WorkDir<'a> {
    stores: &'a SharedDir,
    name: CString,
    pub(crate) dir: SharedDir,
}

impl<'a> WorkDir<'a> {
    pub(crate) fn make(stores: &'a SharedDir) -> Result<Self, NbmError> {
        let (name, dir) = stores
            .private_dir(WORK_TAG)
            .map_err(|e| io_fail("cannot make a work directory in", stores.path(), &e))?;
        Ok(Self { stores, name, dir })
    }
}

impl Drop for WorkDir<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.stores.remove(&self.name) {
            eprintln!(
                "admin: cannot remove {}; start-up removes it: {e}",
                self.dir.path().display()
            );
        }
    }
}

/// Opens the store directory through a checked handle; a missing one is reported through
/// `store_err` as a missing store.
pub(crate) fn stores_dir(
    paths: &Paths,
    store_err: &dyn Fn(StoreError) -> NbmError,
) -> Result<SharedDir, NbmError> {
    let stores_path = paths.stores_dir();
    SharedDir::open(&stores_path)
        .map_err(|e| io_fail("cannot open", &stores_path, &e))?
        .ok_or_else(|| {
            store_err(StoreError::Io {
                path: stores_path.clone(),
                source: std::io::ErrorKind::NotFound.into(),
            })
        })
}

/// Puts the store of `id` in WAL mode if it is not; `false` when it already was. The
/// caller holds the realm lock. `store_err` maps a store finding to the caller's refusal.
///
/// # Errors
/// The store fails a check (through `store_err`), changed while it was copied, has a stale
/// `-wal`, `-shm` or `-journal` beside it, the copy was replaced before or during the
/// rename, or the store directory can't be used.
pub fn ensure_wal(
    paths: &Paths,
    id: &RealmId,
    store_err: &dyn Fn(StoreError) -> NbmError,
) -> Result<bool, NbmError> {
    let stores = stores_dir(paths, store_err)?;
    let store_name = cstring(format!("{id}.sqlite"))?;
    if header_says_wal(&stores, &store_name, &paths.store(id), store_err)? {
        return Ok(false);
    }
    refuse_sidecars(&stores, paths, id)?;
    let work = WorkDir::make(&stores)?;
    convert(paths, id, &stores, &work, store_err)
}

/// Whether the store's header, read through admin's own descriptor, says WAL mode. A file
/// too short to hold the header is not in WAL mode; a missing store is reported as missing.
/// Closing that descriptor drops every lock this process holds on the file, so it is read
/// only while no connection on the store is open here (`nbm_store::read_outside_sqlite`).
fn header_says_wal(
    stores: &SharedDir,
    name: &CStr,
    store: &Path,
    store_err: &dyn Fn(StoreError) -> NbmError,
) -> Result<bool, NbmError> {
    let read = nbm_store::read_outside_sqlite(store, || {
        let Some(f) = stores.open_entry(name)? else {
            return Ok(None);
        };
        let mut header = [0u8; 20];
        match f.read_exact_at(&mut header, 0) {
            Ok(()) => Ok(Some(header.get(18..20) == Some(&[2u8, 2][..]))),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(Some(false)),
            Err(e) => Err(e),
        }
    })
    .map_err(store_err)?;
    read.map_err(|e| io_fail("cannot read", store, &e))?
        .ok_or_else(|| {
            store_err(StoreError::Io {
                path: store.to_path_buf(),
                source: std::io::ErrorKind::NotFound.into(),
            })
        })
}

/// A store not in WAL mode has no SQLite file beside it that was written for it.
fn refuse_sidecars(stores: &SharedDir, paths: &Paths, id: &RealmId) -> Result<(), NbmError> {
    let store = paths.store(id);
    for suffix in ["-wal", "-shm", "-journal"] {
        let side = cstring(format!("{id}.sqlite{suffix}"))?;
        let found = if suffix == "-journal" {
            // Admin's own placeholder is not the store's journal (`nbm_store::hot_journal`).
            nbm_store::to_wal::foreign_journal(&store).map_err(NbmError::from)?
        } else {
            stores
                .contains(&side)
                .map_err(|e| io_fail("cannot read", &paths.stores_dir(), &e))?
        };
        if found {
            return Err(NbmError::new(
                ErrorCode::Conflict,
                None,
                format!(
                    "{}{suffix} is beside the put-back store, which is not in WAL mode; it was left as it is.",
                    store.display()
                ),
                "Remove the store's -wal, -shm and -journal files (they belong to the store it replaced), then run restore.finalise again.",
            ));
        }
    }
    Ok(())
}

fn convert(
    paths: &Paths,
    id: &RealmId,
    stores: &SharedDir,
    work: &WorkDir<'_>,
    store_err: &dyn Fn(StoreError) -> NbmError,
) -> Result<bool, NbmError> {
    let store = paths.store(id);
    let store_name = cstring(format!("{id}.sqlite"))?;
    let copy = work.dir.path().join(format!("{id}.sqlite"));
    let mut f = work
        .dir
        .create_file(&store_name, 0o600)
        .map_err(|e| io_fail("cannot create", &copy, &e))?;
    let mine = check_fresh(&f, &copy)?;
    let Some(source) = copy_unless_wal(&store, id, &mut f).map_err(store_err)? else {
        return Ok(false);
    };
    crate::fault_point!("to_wal.copied");
    switch_copy(&copy, id).map_err(store_err)?;
    let gid = stores
        .gid()
        .map_err(|e| io_fail("cannot read", &paths.stores_dir(), &e))?;
    prepare_copy(&f, &copy, gid)?;
    crate::fault_point!("to_wal.before_rename");
    if entry_id(stores, &store_name, &store)? != Some(source) {
        return Err(NbmError::new(
            ErrorCode::Conflict,
            None,
            format!(
                "The store {} changed while it was put in WAL mode; it was left as it is.",
                store.display()
            ),
            "Run restore.finalise again.",
        ));
    }
    refuse_sidecars(stores, paths, id)?;
    work.dir
        .rename_to(&store_name, stores, &store_name)
        .map_err(|e| io_fail("cannot move the converted copy over", &store, &e))?;
    let landed = entry_id(stores, &store_name, &store)?.map(|m| m.dev_ino());
    if landed != Some(mine) {
        return Err(NbmError::new(
            ErrorCode::Conflict,
            None,
            format!(
                "The file renamed over {} is not the copy admin put in WAL mode; the realm stays awaiting finalise.",
                store.display()
            ),
            "Put the snapshot back again, then run restore.finalise again.",
        ));
    }
    eprintln!("admin: {id}: the put-back store was put in WAL mode");
    Ok(true)
}

/// The identity of the entry `name`, never followed and never opened; `None` when absent.
pub(crate) fn entry_id(
    dir: &SharedDir,
    name: &CStr,
    path: &Path,
) -> Result<Option<FileId>, NbmError> {
    dir.entry_id(name)
        .map_err(|e| io_fail("cannot read", path, &e))
}

/// Checks that the new copy is a regular file of admin's, mode 0600, with one name, and
/// returns its device and inode.
pub(crate) fn check_fresh(f: &File, copy: &Path) -> Result<(u64, u64), NbmError> {
    let m = f.metadata().map_err(|e| io_fail("cannot read", copy, &e))?;
    let me = rustix::process::geteuid().as_raw();
    let mode = m.mode() & 0o7777;
    if !m.file_type().is_file() || m.uid() != me || mode != 0o600 || m.nlink() != 1 {
        return Err(NbmError::new(
            ErrorCode::Internal,
            None,
            format!(
                "{} is not the new file admin created (owner {}, mode {mode:o}, links {})",
                copy.display(),
                m.uid(),
                m.nlink()
            ),
            "Run restore.finalise again; if it repeats, report it.",
        ));
    }
    Ok((m.dev(), m.ino()))
}

/// Checks, through admin's own descriptor, that the copy is the switched one (WAL header
/// bytes), then gives it the store's group and mode and fsyncs it.
pub(crate) fn prepare_copy(f: &File, copy: &Path, gid: u32) -> Result<(), NbmError> {
    let fail = |e: std::io::Error| io_fail("cannot prepare", copy, &e);
    let mut header = [0u8; 20];
    f.read_exact_at(&mut header, 0).map_err(fail)?;
    if header.get(18..20) != Some(&[2u8, 2][..]) {
        return Err(NbmError::new(
            ErrorCode::Internal,
            None,
            format!("{} is not in WAL mode after the switch", copy.display()),
            "Run restore.finalise again; if it repeats, report it.",
        ));
    }
    std::os::unix::fs::fchown(f, None, Some(gid)).map_err(fail)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o660))
        .map_err(fail)?;
    f.sync_all().map_err(fail)
}

#[cfg(test)]
mod tests {
    use super::is_work_name;

    #[test]
    fn work_names_and_old_copies_match_and_stores_do_not() {
        assert!(is_work_name(b".admin-work.0011223344556677"));
        assert!(is_work_name(b"r1.sqlite.to-wal.0011223344556677"));
        assert!(is_work_name(b"r1.sqlite.to-wal.0011223344556677-journal"));
        assert!(!is_work_name(b"r1.sqlite"));
        assert!(!is_work_name(b"r1.sqlite-wal"));
        assert!(!is_work_name(b"x.admin-work.00"));
    }
}
