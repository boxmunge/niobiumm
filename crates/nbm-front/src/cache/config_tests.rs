#![allow(clippy::unwrap_used)]
use super::*;
use nbm_store::write_config;
use std::fs::{self, File};

use crate::cache::fixtures::*;

fn setup() -> (tempfile::TempDir, Paths, ConfigCache, crate::log::Captured) {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::new(root.path().to_path_buf());
    fs::create_dir_all(paths.config_dir()).unwrap();
    let (log, cap) = Logger::capture();
    let cache = ConfigCache::new(paths.clone(), log);
    (root, paths, cache, cap)
}

fn revision(c: &Option<Arc<RealmConfig>>) -> u64 {
    c.as_ref().unwrap().realm.revision
}

fn count(cap: &crate::log::Captured, event: &str) -> usize {
    cap.lines().iter().filter(|l| l["event"] == event).count()
}

#[test]
fn config_reload_on_inode_change() {
    let (_r, paths, cache, _) = setup();
    let id = realm(REALM_A);
    let mut cfg = sample_config(REALM_A, "shop", "auth.example.com", &[]);
    write_config(&paths.config_dir(), &cfg).unwrap();
    assert_eq!(revision(&cache.get(&id).unwrap()), 1);
    let p = paths.config(&id);
    let old = fs::metadata(&p).unwrap().modified().unwrap();
    cfg.realm.revision = 2;
    let tmp = tempfile::tempdir().unwrap();
    write_config(tmp.path(), &cfg).unwrap();
    let staged = tmp.path().join(RealmConfig::file_name(&id));
    File::options()
        .write(true)
        .open(&staged)
        .unwrap()
        .set_modified(old)
        .unwrap();
    fs::copy(&staged, paths.config_dir().join("x.tmp")).unwrap();
    File::options()
        .write(true)
        .open(paths.config_dir().join("x.tmp"))
        .unwrap()
        .set_modified(old)
        .unwrap();
    fs::rename(paths.config_dir().join("x.tmp"), &p).unwrap();
    assert_eq!(revision(&cache.get(&id).unwrap()), 2);
}

#[test]
fn missing_config_is_none() {
    let (_r, _p, cache, _) = setup();
    assert!(cache.get(&realm(REALM_A)).unwrap().is_none());
}

#[test]
fn bad_config_no_last_good() {
    let (_r, paths, cache, _) = setup();
    let id = realm(REALM_A);
    let cfg = sample_config(REALM_A, "shop", "auth.example.com", &[]);
    write_config(&paths.config_dir(), &cfg).unwrap();
    assert!(cache.get(&id).unwrap().is_some());
    let p = paths.config(&id);
    fs::write(&p, "garbage").unwrap();
    assert_eq!(cache.get(&id).unwrap_err(), Unavailable::ConfigInvalid);
    assert_eq!(cache.get(&id).unwrap_err(), Unavailable::ConfigInvalid);
    let other = sample_config(REALM_B, "other", "auth2.example.com", &[]);
    write_config(&paths.config_dir(), &other).unwrap();
    fs::rename(paths.config(&realm(REALM_B)), &p).unwrap();
    assert_eq!(cache.get(&id).unwrap_err(), Unavailable::ConfigInvalid);
    write_config(&paths.config_dir(), &cfg).unwrap();
    assert!(cache.get(&id).unwrap().is_some());
}

#[test]
fn broken_config_logged_once_per_change() {
    let (_r, paths, cache, cap) = setup();
    let id = realm(REALM_A);
    let p = paths.config(&id);
    fs::write(&p, "garbage").unwrap();
    for _ in 0..50 {
        assert!(cache.get(&id).is_err());
    }
    assert_eq!(count(&cap, "config_invalid"), 1);
    fs::write(&p, "different garbage, longer").unwrap();
    assert!(cache.get(&id).is_err());
    assert_eq!(count(&cap, "config_invalid"), 2);
}

#[test]
fn concurrent_gets_share_one_reload() {
    let (_r, paths, cache, _) = setup();
    let id = realm(REALM_A);
    let mut cfg = sample_config(REALM_A, "shop", "auth.example.com", &[]);
    write_config(&paths.config_dir(), &cfg).unwrap();
    assert_eq!(revision(&cache.get(&id).unwrap()), 1);
    cfg.realm.revision = 2;
    write_config(&paths.config_dir(), &cfg).unwrap();
    let got: Vec<_> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8)
            .map(|_| s.spawn(|| cache.get(&id).unwrap().unwrap()))
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(got.iter().all(|c| c.realm.revision == 2));
    assert!(got.iter().all(|c| Arc::ptr_eq(c, &got[0])));
}

#[test]
fn symlinked_config_logged_once() {
    let (_r, paths, cache, cap) = setup();
    let id = realm(REALM_A);
    std::os::unix::fs::symlink("/nonexistent", paths.config(&id)).unwrap();
    for _ in 0..10 {
        assert_eq!(cache.get(&id).unwrap_err(), Unavailable::ConfigInvalid);
    }
    assert_eq!(count(&cap, "config_invalid"), 1);
}

#[test]
fn nonexistent_ids_leave_no_slots() {
    let (_r, _p, cache, _) = setup();
    for i in 0..10_000u32 {
        let id = realm(&format!("rlm_01jf{i:022}"));
        assert!(cache.get(&id).unwrap().is_none());
    }
    assert!(cache.slots.lock().unwrap().is_empty());
}

#[test]
fn slow_reload_does_not_block_other_realm() {
    let (_r, paths, cache, _) = setup();
    let (a, b) = (realm(REALM_A), realm(REALM_B));
    write_config(
        &paths.config_dir(),
        &sample_config(REALM_A, "shop", "a.example.com", &[]),
    )
    .unwrap();
    write_config(
        &paths.config_dir(),
        &sample_config(REALM_B, "blog", "b.example.com", &[]),
    )
    .unwrap();
    let (entered, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    cache.pause_load_of(a, Arc::clone(&entered), Arc::clone(&release));
    std::thread::scope(|s| {
        let slow = s.spawn(|| cache.get(&a).unwrap().unwrap());
        entered.wait();
        let (tx, rx) = std::sync::mpsc::channel();
        let c = &cache;
        s.spawn(move || tx.send(c.get(&b).unwrap().unwrap()).unwrap());
        let got = rx.recv_timeout(std::time::Duration::from_secs(5));
        release.wait();
        assert_eq!(got.unwrap().realm.slug.as_str(), "blog");
        assert_eq!(slow.join().unwrap().realm.slug.as_str(), "shop");
    });
}

#[test]
fn config_read_fault_is_not_recorded_as_bad() {
    let (_r, paths, cache, cap) = setup();
    let id = realm(REALM_A);
    write_config(
        &paths.config_dir(),
        &sample_config(REALM_A, "shop", "auth.example.com", &[]),
    )
    .unwrap();
    let p = paths.config(&id);
    let aside = paths.config_dir().join("aside");
    let (entered, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
    cache.pause_load_of(id, Arc::clone(&entered), Arc::clone(&release));
    std::thread::scope(|s| {
        let load = s.spawn(|| cache.get(&id));
        entered.wait();
        // Stamped, but gone when read: a reading fault, not a finding about the file.
        fs::rename(&p, &aside).unwrap();
        release.wait();
        assert!(matches!(
            load.join().unwrap(),
            Err(Unavailable::ConfigInvalid)
        ));
    });
    fs::rename(&aside, &p).unwrap();
    let slot = Arc::clone(lock(&cache.slots).get(&id).unwrap());
    assert!(!matches!(*lock(&slot), State::Bad(_)));
    assert_eq!(count(&cap, "config_read_failed"), 1);
    assert_eq!(count(&cap, "config_invalid"), 0);
    assert_eq!(cache.get(&id).unwrap().unwrap().realm.slug.as_str(), "shop");
}
