//! A put-back store that is not in WAL mode (a snapshot taken by an earlier version) is put
//! in WAL mode by `restore.finalise`, and by `export.snapshot` of a realm awaiting it, never
//! by an ordinary open. The store is copied under the read guard into `data/admin-work/`, a
//! directory only admin can enter, switched and checked there, fsynced, and renamed over the
//! store only if the store is still the file that was copied. The put-back file is left as
//! it is until that rename, so an interrupted conversion leaves the realm awaiting finalise
//! as before; start-up removes whatever copy it left.
use crate::paths::Paths;
use crate::shared_dir::SharedDir;
use nbm_store::to_wal::{copy_unless_wal, switch_copy, FileId};
use nbm_store::StoreError;
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::ffi::{CStr, CString};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// The private work directory, under `data/` so a rename into `data/realms/` stays on
/// one filesystem.
#[must_use]
pub fn work_dir(paths: &Paths) -> PathBuf {
    paths.data_dir().join("admin-work")
}

fn io_fail(what: &str, path: &Path, e: &std::io::Error) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!("{what} {}: {e}", path.display()),
        "Check the data directory's permissions and free space, then run restore.finalise again.",
    )
}

fn cstring(s: String) -> Result<CString, NbmError> {
    CString::new(s).map_err(|e| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            e.to_string(),
            "report this as a bug",
        )
    })
}

/// Removes everything an interrupted conversion left in the work directory (start-up).
///
/// # Errors
/// When the directory is refused (see [`SharedDir::open`]) or an entry can't be removed.
pub fn clear(paths: &Paths) -> Result<(), NbmError> {
    let dir = work_dir(paths);
    let fail = |e: std::io::Error| io_fail("cannot clear", &dir, &e);
    let Some(d) = SharedDir::open(&dir).map_err(fail)? else {
        return Ok(());
    };
    loop {
        let listing = d.list(256).map_err(fail)?;
        for name in &listing.names {
            d.remove(name).map_err(fail)?;
        }
        if !listing.more {
            return Ok(());
        }
    }
}

/// Puts the store of `id` in WAL mode if it is not; `false` when it already was. The
/// caller holds the realm lock. `store_err` maps a store finding to the caller's refusal.
///
/// # Errors
/// The store fails a check (through `store_err`), changed while it was copied, has a stale
/// `-wal` or `-shm` beside it, or the work directory can't be used.
pub fn ensure_wal(
    paths: &Paths,
    id: &RealmId,
    store_err: &dyn Fn(StoreError) -> NbmError,
) -> Result<bool, NbmError> {
    let stores_path = paths.stores_dir();
    let stores = SharedDir::open(&stores_path)
        .map_err(|e| io_fail("cannot open", &stores_path, &e))?
        .ok_or_else(|| {
            store_err(StoreError::Io {
                path: stores_path.clone(),
                source: std::io::ErrorKind::NotFound.into(),
            })
        })?;
    let work_path = work_dir(paths);
    let work = SharedDir::create(&work_path)
        .and_then(|d| d.set_mode(0o700).map(|()| d))
        .map_err(|e| io_fail("cannot prepare", &work_path, &e))?;
    let name = cstring(format!("{id}.sqlite.to-wal"))?;
    let copy = work_path.join(format!("{id}.sqlite.to-wal"));
    work.remove(&name)
        .map_err(|e| io_fail("cannot remove", &copy, &e))?;
    let converted = convert(paths, id, &stores, &work, &name, &copy, store_err);
    if !matches!(converted, Ok(true)) {
        if let Err(e) = work.remove(&name) {
            // Start-up removes it too; the conversion's own outcome is what is reported.
            eprintln!("admin: cannot remove {}: {e}", copy.display());
        }
    }
    converted
}

fn convert(
    paths: &Paths,
    id: &RealmId,
    stores: &SharedDir,
    work: &SharedDir,
    name: &CStr,
    copy: &Path,
    store_err: &dyn Fn(StoreError) -> NbmError,
) -> Result<bool, NbmError> {
    let store = paths.store(id);
    let copied = {
        let mut f = work
            .create_file(name, 0o600)
            .map_err(|e| io_fail("cannot create", copy, &e))?;
        copy_unless_wal(&store, id, &mut f).map_err(store_err)?
    };
    let Some(source) = copied else {
        return Ok(false);
    };
    crate::fault_point!("to_wal.copied");
    switch_copy(copy, id).map_err(store_err)?;
    let gid = stores
        .gid()
        .map_err(|e| io_fail("cannot read", &paths.stores_dir(), &e))?;
    prepare_copy(work, name, copy, gid)?;
    crate::fault_point!("to_wal.before_rename");
    let store_name = cstring(format!("{id}.sqlite"))?;
    let now = stores
        .open_entry(&store_name)
        .and_then(|f| f.map(|f| f.metadata()).transpose())
        .map_err(|e| io_fail("cannot read", &store, &e))?;
    if now.as_ref().map(FileId::of) != Some(source) {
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
    for suffix in ["-wal", "-shm", "-journal"] {
        let side = cstring(format!("{id}.sqlite{suffix}"))?;
        if stores
            .contains(&side)
            .map_err(|e| io_fail("cannot read", &paths.stores_dir(), &e))?
        {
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
    work.rename_to(name, stores, &store_name)
        .map_err(|e| io_fail("cannot move the converted copy over", &store, &e))?;
    eprintln!("admin: {id}: the put-back store was put in WAL mode");
    Ok(true)
}

/// Checks that the copy in admin's own directory is the switched one (WAL header bytes) and
/// gives it the store's group and mode.
fn prepare_copy(work: &SharedDir, name: &CStr, copy: &Path, gid: u32) -> Result<(), NbmError> {
    let fail = |e: std::io::Error| io_fail("cannot prepare", copy, &e);
    let mut f = work
        .open_entry(name)
        .map_err(fail)?
        .ok_or_else(|| fail(std::io::ErrorKind::NotFound.into()))?;
    let mut header = [0u8; 20];
    f.read_exact(&mut header).map_err(fail)?;
    if header.get(18..20) != Some(&[2u8, 2][..]) {
        return Err(NbmError::new(
            ErrorCode::Internal,
            None,
            format!("{} is not in WAL mode after the switch", copy.display()),
            "Run restore.finalise again; if it repeats, report it.",
        ));
    }
    std::os::unix::fs::fchown(&f, None, Some(gid)).map_err(fail)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o660))
        .map_err(fail)
}
