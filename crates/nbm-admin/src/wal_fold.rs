//! A `-wal` with frames beside a store whose main file doesn't carry the witness generation
//! (`nbm_store::wal_guard`) is never opened in place. An earlier release did not checkpoint
//! when it sealed a finalise, so after an unclean stop the store's own `-wal` may still hold
//! the new generation. Admin copies the store and its `-wal` into a private work directory
//! (see [`crate::to_wal`]), reads `meta` there as the `-wal` shows it, and folds the copy
//! (checkpoint `TRUNCATE`). When that state carries the witness generation and the witness
//! head (or the last line of an open journal commit), the `-wal` was the store's own: the
//! folded copy is renamed over the store, only while the store and its `-wal` are still the
//! files that were copied, and the old `-wal` and `-shm` go. Anything else is refused and
//! every file is left as it is.
use crate::paths::Paths;
use crate::state::{in_open_commit, own_wal};
use crate::to_wal::{check_fresh, cstring, entry_meta, io_fail, prepare_copy, stores_dir, WorkDir};
use nbm_journal::witness::{read_gen, read_head};
use nbm_store::wal_guard::fold_private_copy;
use nbm_store::{Meta, StoreError};
use nbm_types::fsutil::FileId;
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::os::unix::fs::MetadataExt;

fn foreign(paths: &Paths, id: &RealmId, why: &str) -> NbmError {
    NbmError::new(
        ErrorCode::Conflict,
        None,
        format!(
            "{}-wal doesn't belong to this store ({why}); it was left as it is, and the realm is awaiting finalise.",
            paths.store(id).display()
        ),
        "If this store was put back from a snapshot, run restore.finalise; otherwise restore the realm from a snapshot and run restore.finalise.",
    )
}

/// Whether the state the `-wal` shows is the one the witness recorded.
fn is_witnessed(paths: &Paths, id: &RealmId, m: &Meta) -> bool {
    let dir = paths.witness_dir();
    let gen_ok = read_gen(&dir, id).ok().flatten() == Some(m.data_generation);
    let head_ok = match read_head(&dir, id) {
        Ok(Some(w)) => m.journal_head == w || in_open_commit(paths, id, m.journal_head),
        Ok(None) => m.journal_head.seq == 0 || in_open_commit(paths, id, m.journal_head),
        Err(_) => false,
    };
    gen_ok && head_ok
}

/// Leaves the store of `id` with a `-wal` it owns, or none: folds its own `-wal` in when
/// the main file lags behind it (see the module doc). The caller holds the realm lock.
///
/// # Errors
/// `conflict` for a `-wal` that isn't the store's own (nothing is changed); a store
/// finding or an I/O failure otherwise.
pub(crate) fn settle(paths: &Paths, id: &RealmId) -> Result<(), NbmError> {
    match own_wal(paths, id) {
        Ok(()) => return Ok(()),
        Err(StoreError::Tampered(_)) => {}
        Err(e) => return Err(e.into()),
    }
    let store = paths.store(id);
    let wal_path = paths.stores_dir().join(format!("{id}.sqlite-wal"));
    let to_nbm = |e: StoreError| -> NbmError { e.into() };
    let stores = stores_dir(paths, &to_nbm)?;
    let (main_name, wal_name) = (
        cstring(format!("{id}.sqlite"))?,
        cstring(format!("{id}.sqlite-wal"))?,
    );
    let shm_name = cstring(format!("{id}.sqlite-shm"))?;
    let open = |name: &std::ffi::CStr, p: &std::path::Path| {
        stores
            .open_entry(name)
            .map_err(|e| io_fail("cannot read", p, &e))?
            .ok_or_else(|| foreign(paths, id, "a file it needs is gone"))
    };
    let (mut src, mut wal) = (open(&main_name, &store)?, open(&wal_name, &wal_path)?);
    let ids = |f: &std::fs::File, p: &std::path::Path| {
        f.metadata()
            .map(|m| FileId::of(&m))
            .map_err(|e| io_fail("cannot read", p, &e))
    };
    let (src_id, wal_id) = (ids(&src, &store)?, ids(&wal, &wal_path)?);
    let work = WorkDir::make(&stores)?;
    let copy = work.dir.path().join(format!("{id}.sqlite"));
    let mut f = work
        .dir
        .create_file(&main_name, 0o600)
        .map_err(|e| io_fail("cannot create", &copy, &e))?;
    let mine = check_fresh(&f, &copy)?;
    std::io::copy(&mut src, &mut f).map_err(|e| io_fail("cannot copy", &store, &e))?;
    let copy_wal = work.dir.path().join(format!("{id}.sqlite-wal"));
    let mut w = work
        .dir
        .create_file(&wal_name, 0o600)
        .map_err(|e| io_fail("cannot create", &copy_wal, &e))?;
    std::io::copy(&mut wal, &mut w).map_err(|e| io_fail("cannot copy", &wal_path, &e))?;
    drop(w);
    let m = match fold_private_copy(&copy, id) {
        Ok(m) => m,
        Err(StoreError::Tampered(why)) => return Err(foreign(paths, id, &why)),
        Err(e) => return Err(e.into()),
    };
    if !is_witnessed(paths, id, &m) {
        return Err(foreign(
            paths,
            id,
            "the state it holds is not the one the witness recorded",
        ));
    }
    let gid = stores
        .gid()
        .map_err(|e| io_fail("cannot read", &paths.stores_dir(), &e))?;
    prepare_copy(&f, &copy, gid)?;
    let still = |name: &std::ffi::CStr, p: &std::path::Path| {
        entry_meta(&stores, name, p).map(|m| m.map(|m| FileId::of(&m)))
    };
    if still(&main_name, &store)? != Some(src_id) || still(&wal_name, &wal_path)? != Some(wal_id) {
        return Err(NbmError::new(
            ErrorCode::Conflict,
            None,
            format!("The store {} or its -wal changed while admin read them; both were left as they are.", store.display()),
            "Restart the identity service.",
        ));
    }
    work.dir
        .rename_to(&main_name, &stores, &main_name)
        .map_err(|e| io_fail("cannot move the folded copy over", &store, &e))?;
    let landed = entry_meta(&stores, &main_name, &store)?.map(|m| (m.dev(), m.ino()));
    if landed != Some(mine) {
        return Err(NbmError::new(
            ErrorCode::Conflict,
            None,
            format!(
                "The file renamed over {} is not the copy admin folded.",
                store.display()
            ),
            "Restart the identity service; if it repeats, restore the realm from a snapshot.",
        ));
    }
    // The old -wal's frames are all in the store now; left behind they would only be
    // replayed onto pages that already hold them.
    for name in [&wal_name, &shm_name] {
        stores
            .remove(name)
            .map_err(|e| io_fail("cannot remove", &wal_path, &e))?;
    }
    eprintln!("admin: {id}: the store's own -wal was folded into it");
    Ok(())
}
