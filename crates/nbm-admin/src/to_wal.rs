//! A put-back store that is not in WAL mode (a snapshot taken by an earlier version) is put
//! in WAL mode by `restore.finalise`, and by `export.snapshot` of a realm awaiting it, never
//! by an ordinary open. The store is copied under the read guard into a new file beside it
//! in `data/realms/`, with a name nobody can know in advance, created through a handle on
//! that directory with `O_EXCL` and mode 0600. The copy is switched and checked there,
//! fsynced, and renamed over the store, within the one directory, only if the store is
//! still the file that was copied. Every check on the copy goes through admin's own file
//! descriptor, and after the rename the store's name must hold that same file. The put-back
//! file is left as it is until that rename, so an interrupted conversion leaves the realm
//! awaiting finalise as before; start-up removes whatever copy it left.
use crate::paths::Paths;
use crate::shared_dir::SharedDir;
use nbm_store::to_wal::{copy_unless_wal, switch_copy, FileId};
use nbm_store::StoreError;
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::Path;

/// What every copy's name holds, after the realm id: `<id>.sqlite.to-wal.<16 hex>`.
const COPY_TAG: &str = ".sqlite.to-wal.";
/// The SQLite files a copy may leave beside it.
const SIDECARS: [&str; 4] = ["", "-wal", "-shm", "-journal"];
/// The most store-directory entries the start-up clean-up looks at.
const CLEAR_SCAN_MAX: usize = 4096;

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

/// Whether `name` is a conversion copy or one of its SQLite files.
#[must_use]
pub fn is_copy_name(name: &[u8]) -> bool {
    name.windows(COPY_TAG.len())
        .any(|w| w == COPY_TAG.as_bytes())
}

/// Removes every copy an interrupted conversion left in the store directory, and the SQLite
/// files beside it, through a checked handle and without following anything (start-up).
///
/// # Errors
/// When the directory is refused (see [`SharedDir::open`]) or an entry can't be removed.
pub fn clear(paths: &Paths) -> Result<(), NbmError> {
    let dir = paths.stores_dir();
    let fail = |e: std::io::Error| io_fail("cannot clear", &dir, &e);
    let Some(d) = SharedDir::open(&dir).map_err(fail)? else {
        return Ok(());
    };
    let listing = d.list(CLEAR_SCAN_MAX).map_err(fail)?;
    for name in listing.names.iter().filter(|n| is_copy_name(n.to_bytes())) {
        d.remove(name).map_err(fail)?;
    }
    if listing.more {
        eprintln!(
            "admin: {} holds more than {CLEAR_SCAN_MAX} entries; a leftover conversion copy past them is removed at a later start",
            dir.display()
        );
    }
    Ok(())
}

fn copy_name(id: &RealmId) -> Result<String, NbmError> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            format!("no random bytes for a file name: {e}"),
            "Run restore.finalise again; if it repeats, report it.",
        )
    })?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!("{id}{COPY_TAG}{hex}"))
}

/// Puts the store of `id` in WAL mode if it is not; `false` when it already was. The
/// caller holds the realm lock. `store_err` maps a store finding to the caller's refusal.
///
/// # Errors
/// The store fails a check (through `store_err`), changed while it was copied, has a stale
/// `-wal` or `-shm` beside it, the copy was replaced before or during the rename, or the
/// store directory can't be used.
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
    let copy_base = copy_name(id)?;
    let copy = stores_path.join(&copy_base);
    let name = cstring(copy_base.clone())?;
    let converted = convert(paths, id, &stores, &name, &copy, store_err);
    if !matches!(converted, Ok(true)) {
        // The copy and whatever SQLite files it left; start-up removes them too, so the
        // conversion's own outcome is what is reported.
        for suffix in SIDECARS {
            let removed = CString::new(format!("{copy_base}{suffix}"))
                .map_err(std::io::Error::other)
                .and_then(|n| stores.remove(&n));
            if let Err(e) = removed {
                eprintln!("admin: cannot remove {}{suffix}: {e}", copy.display());
            }
        }
    }
    converted
}

fn convert(
    paths: &Paths,
    id: &RealmId,
    stores: &SharedDir,
    name: &CStr,
    copy: &Path,
    store_err: &dyn Fn(StoreError) -> NbmError,
) -> Result<bool, NbmError> {
    let store = paths.store(id);
    let mut f = stores
        .create_file(name, 0o600)
        .map_err(|e| io_fail("cannot create", copy, &e))?;
    let mine = check_fresh(&f, copy)?;
    let Some(source) = copy_unless_wal(&store, id, &mut f).map_err(store_err)? else {
        return Ok(false);
    };
    crate::fault_point!("to_wal.copied");
    switch_copy(copy, id).map_err(store_err)?;
    let gid = stores
        .gid()
        .map_err(|e| io_fail("cannot read", &paths.stores_dir(), &e))?;
    prepare_copy(&f, copy, gid)?;
    crate::fault_point!("to_wal.before_rename");
    let store_name = cstring(format!("{id}.sqlite"))?;
    if entry_meta(stores, &store_name, &store)?.map(|m| FileId::of(&m)) != Some(source) {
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
    stores
        .rename_to(name, stores, &store_name)
        .map_err(|e| io_fail("cannot move the converted copy over", &store, &e))?;
    let landed = entry_meta(stores, &store_name, &store)?.map(|m| (m.dev(), m.ino()));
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

/// The metadata of the entry `name`, opened without following it; `None` when absent.
fn entry_meta(
    dir: &SharedDir,
    name: &CStr,
    path: &Path,
) -> Result<Option<std::fs::Metadata>, NbmError> {
    dir.open_entry(name)
        .and_then(|f| f.map(|f| f.metadata()).transpose())
        .map_err(|e| io_fail("cannot read", path, &e))
}

/// Checks that the new copy is a regular file of admin's, mode 0600, with one name, and
/// returns its device and inode.
fn check_fresh(f: &File, copy: &Path) -> Result<(u64, u64), NbmError> {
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
fn prepare_copy(f: &File, copy: &Path, gid: u32) -> Result<(), NbmError> {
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
    use super::is_copy_name;

    #[test]
    fn copy_names_and_their_sqlite_files_match_and_stores_do_not() {
        assert!(is_copy_name(b"r1.sqlite.to-wal.0011223344556677"));
        assert!(is_copy_name(b"r1.sqlite.to-wal.0011223344556677-journal"));
        assert!(!is_copy_name(b"r1.sqlite"));
        assert!(!is_copy_name(b"r1.sqlite-wal"));
    }
}
