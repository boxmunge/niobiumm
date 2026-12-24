#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::super::export_copy::awaiting_copy;
use super::*;

fn job(paths: Paths, tmp: std::path::PathBuf, started: Instant, exports: Exports) -> Job {
    Job {
        tmp,
        paths,
        slug: "shop".into(),
        id: RealmId::parse("rlm_01jf0000000000000000000000").unwrap(),
        generation: [1; 32],
        clock: Arc::new(nbm_types::SystemClock),
        actor: "test".into(),
        args: json!({}),
        started,
        deadline: EXPORT_DEADLINE,
        exports,
        #[cfg(feature = "test-hooks")]
        step_pause: Duration::ZERO,
    }
}

fn guard() -> OwnedMutexGuard<()> {
    Arc::new(tokio::sync::Mutex::new(()))
        .try_lock_owned()
        .unwrap()
}

/// A store not in WAL mode that carries the witness generation is refused before it is
/// put in WAL mode: the file stays as it was.
#[test]
fn a_witnessed_store_not_in_wal_mode_is_refused_unchanged() {
    let d = tempfile::tempdir().unwrap();
    let paths = Paths::new(std::fs::canonicalize(d.path()).unwrap());
    let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
    let private = tempfile::tempdir_in(d.path()).unwrap();
    let built = std::fs::canonicalize(private.path())
        .unwrap()
        .join("s.sqlite");
    nbm_store::create_store(&built, &id, [7; 32]).unwrap();
    std::fs::create_dir_all(paths.stores_dir()).unwrap();
    std::fs::rename(&built, paths.store(&id)).unwrap();
    nbm_testkit::seed::to_delete_mode(&paths.store(&id));
    std::fs::create_dir_all(paths.witness_dir()).unwrap();
    nbm_store::witness::write_gen(&paths.witness_dir(), &id, [7; 32]).unwrap();
    let before = std::fs::read(paths.store(&id)).unwrap();
    let tmp = d.path().join("tmp.sqlite");
    let staged = crate::export_file::stage(d.path(), "x.sqlite");
    let j = job(paths.clone(), tmp, Instant::now(), Exports::default());
    let e = awaiting_copy(&j, guard(), &staged).err().unwrap();
    assert_eq!(e.code, ErrorCode::RealmNotReady, "{}", e.message);
    assert_eq!(std::fs::read(paths.store(&id)).unwrap(), before);
}

/// A put-back store not in WAL mode that is past the cap is refused as too large before
/// anything converts or copies it.
#[test]
fn a_put_back_store_past_the_cap_is_refused_before_it_is_converted() {
    let d = tempfile::tempdir().unwrap();
    let paths = Paths::new(std::fs::canonicalize(d.path()).unwrap());
    let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
    let private = tempfile::tempdir_in(d.path()).unwrap();
    let built = std::fs::canonicalize(private.path())
        .unwrap()
        .join("s.sqlite");
    nbm_store::create_store(&built, &id, [7; 32]).unwrap();
    std::fs::create_dir_all(paths.stores_dir()).unwrap();
    let store = paths.store(&id);
    std::fs::rename(&built, &store).unwrap();
    nbm_testkit::seed::to_delete_mode(&store);
    // A header whose page count does not hold (version-valid-for differs from the change
    // counter) makes SQLite count pages from the file's length: a sparse 5 GiB.
    {
        use std::os::unix::fs::FileExt;
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&store)
            .unwrap();
        f.write_all_at(&[0xff; 4], 92).unwrap();
        f.set_len(5 << 30).unwrap();
    }
    let staged = crate::export_file::stage(d.path(), "x.sqlite");
    let j = job(
        paths.clone(),
        staged.tmp.clone(),
        Instant::now(),
        Exports::default(),
    );
    let started = Instant::now();
    let e = awaiting_copy(&j, guard(), &staged).err().unwrap();
    assert_eq!(e.code, ErrorCode::StoreTooLarge, "{}", e.message);
    assert!(started.elapsed() < Duration::from_secs(10));
    let work: Vec<_> = std::fs::read_dir(paths.stores_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| crate::to_wal::is_work_name(n.as_encoded_bytes()))
        .collect();
    assert!(work.is_empty(), "{work:?}");
    assert!(!staged.tmp.exists());
}

/// Past the deadline, a failure of work that waits on others answers `store_settling`, one of
/// the copy or what follows answers `export_too_slow` (and is kept for `health`), a stop
/// answers `store_settling`, and other refusals pass through.
#[test]
fn failures_at_the_deadline_are_told_apart() {
    let d = tempfile::tempdir().unwrap();
    let late = Instant::now()
        .checked_sub(EXPORT_DEADLINE + Duration::from_secs(1))
        .unwrap();
    let exports = Exports::default();
    let paths = Paths::new(d.path().to_path_buf());
    let j = job(paths.clone(), d.path().join("t"), late, exports.clone());
    let internal = || NbmError::new(ErrorCode::Internal, None, "x", "");
    assert!(j.within(|| Ok(())).is_err());
    let e = j.late(internal(), "the flush did not end");
    assert_eq!(e.code, ErrorCode::StoreSettling);
    assert_eq!(e.field.as_deref(), Some("/args/realm"));
    assert!(exports.warning(&j.id).is_none());
    let e = j.bound(internal(), 4_000_000, 2_000_000, late);
    assert_eq!(e.code, ErrorCode::ExportTooSlow);
    assert!(
        e.message.contains("4000000") && e.message.contains("MB/s"),
        "{}",
        e.message
    );
    assert_eq!(exports.warning(&j.id).unwrap()["code"], "store_export_slow");
    let e = j.bound(conflict("c".into(), "f"), 1, 1, late);
    assert_eq!(e.code, ErrorCode::Conflict);
    let fresh = job(paths, d.path().join("t"), Instant::now(), exports.clone());
    assert_eq!(
        fresh.bound(internal(), 1, 1, late).code,
        ErrorCode::Internal
    );
    exports.stop();
    assert!(!fresh.may_go_on());
    let e = fresh.bound(internal(), 1, 1, late);
    assert_eq!(e.code, ErrorCode::StoreSettling);
    assert!(e.message.contains("stopping"), "{}", e.message);
}

/// The copy into WAL mode cut by the export's deadline or a stop answers as an export
/// (export wording and `store_export_slow`, or the stop), not with the integrity check's
/// restore wording.
#[test]
fn an_integrity_check_cut_by_the_export_answers_as_the_export() {
    let d = tempfile::tempdir().unwrap();
    let late = Instant::now()
        .checked_sub(EXPORT_DEADLINE + Duration::from_secs(1))
        .unwrap();
    let exports = Exports::default();
    let j = job(
        Paths::new(d.path().to_path_buf()),
        d.path().join("t"),
        late,
        exports.clone(),
    );
    let check = || NbmError::new(ErrorCode::ExportTooSlow, None, "run restore.finalise", "");
    let e = j.bound(check(), 9, 0, late);
    assert!(e.message.contains("export.snapshot has"), "{}", e.message);
    assert_eq!(exports.warning(&j.id).unwrap()["code"], "store_export_slow");
    exports.stop();
    assert_eq!(j.bound(check(), 9, 0, late).code, ErrorCode::StoreSettling);
}
