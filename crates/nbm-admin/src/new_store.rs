//! A new realm's store is built in a private directory admin makes inside `data/realms/`
//! (see [`SharedDir::private_dir`]), where nobody else can add a file beside it, and moved to
//! its name once it is complete: in WAL mode, closed (one file), fsynced, admin's and in the
//! store directory's group at mode 0660.
use crate::paths::Paths;
use crate::to_wal::{stores_dir, WorkDir};
use nbm_store::{create_store, StoreError};
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::ffi::CString;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn io_fail(what: &str, path: &Path, e: &std::io::Error) -> NbmError {
    NbmError::io(
        what,
        path,
        e,
        "Check the data directory's permissions and free space, then run realm.apply again.",
    )
}

/// Creates the store of `id` with `data_generation`. The caller holds the realm lock.
///
/// # Errors
/// The store already exists, or the store directory can't be used, or the build fails.
pub fn create(paths: &Paths, id: &RealmId, data_generation: [u8; 32]) -> Result<(), NbmError> {
    let store = paths.store(id);
    let stores = stores_dir(paths, &|e: StoreError| e.into())?;
    let name = CString::new(format!("{id}.sqlite")).map_err(|e| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            e.to_string(),
            "report this as a bug",
        )
    })?;
    if stores
        .contains(&name)
        .map_err(|e| io_fail("cannot read", stores.path(), &e))?
    {
        return Err(io_fail(
            "cannot create",
            &store,
            &std::io::ErrorKind::AlreadyExists.into(),
        ));
    }
    let work = WorkDir::make(&stores)?;
    let built = work.dir.path().join(format!("{id}.sqlite"));
    create_store(&built, id, data_generation).map_err(NbmError::from)?;
    let f = work
        .dir
        .open_entry(&name)
        .map_err(|e| io_fail("cannot open", &built, &e))?
        .ok_or_else(|| io_fail("cannot open", &built, &std::io::ErrorKind::NotFound.into()))?;
    let gid = stores
        .gid()
        .map_err(|e| io_fail("cannot read", stores.path(), &e))?;
    let fail = |e: std::io::Error| io_fail("cannot prepare", &built, &e);
    std::os::unix::fs::fchown(&f, None, Some(gid)).map_err(fail)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o660))
        .map_err(fail)?;
    f.sync_all().map_err(fail)?;
    work.dir
        .rename_to(&name, &stores, &name)
        .map_err(|e| io_fail("cannot move the new store to", &store, &e))
}
