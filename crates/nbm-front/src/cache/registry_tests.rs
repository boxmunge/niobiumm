#![allow(clippy::unwrap_used)]
use super::*;
use crate::cache::fixtures::*;
use nbm_store::{write_config, write_registry};
use nbm_types::RealmSlug;
use std::fs;

fn setup() -> (tempfile::TempDir, Paths, RegistryCache) {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::new(root.path().to_path_buf());
    fs::create_dir_all(paths.config_dir()).unwrap();
    let (log, _) = Logger::capture();
    let cache = RegistryCache::new(paths.clone(), log);
    (root, paths, cache)
}

fn slug(s: &str) -> RealmSlug {
    RealmSlug::parse(s).unwrap()
}

#[test]
fn missing_registry_built_in_memory_not_written() {
    let (_r, paths, cache) = setup();
    let dir = paths.config_dir();
    write_config(
        &dir,
        &sample_config(REALM_A, "shop", "a.example.com", &["g.example.com"]),
    )
    .unwrap();
    write_config(&dir, &sample_config(REALM_B, "blog", "b.example.com", &[])).unwrap();
    let reg = cache.get().unwrap();
    assert!(reg.slugs.contains_key(&slug("shop")) && reg.slugs.contains_key(&slug("blog")));
    assert_eq!(reg.gate_hosts.len(), 1);
    assert!(!dir.join("registry.json").exists());
    write_config(&dir, &sample_config(REALM_C, "wiki", "c.example.com", &[])).unwrap();
    assert!(cache.get().unwrap().slugs.contains_key(&slug("wiki")));
    assert!(!dir.join("registry.json").exists());
}

#[test]
fn registry_file_reloaded_on_change() {
    let (_r, paths, cache) = setup();
    let dir = paths.config_dir();
    let a = Registry::build(&[sample_config(REALM_A, "shop", "a.example.com", &[])], &[]).unwrap();
    write_registry(&dir, &a).unwrap();
    assert_eq!(cache.get().unwrap().slugs.len(), 1);
    let b = Registry::build(
        &[
            sample_config(REALM_A, "shop", "a.example.com", &[]),
            sample_config(REALM_B, "blog", "b.example.com", &[]),
        ],
        &[],
    )
    .unwrap();
    write_registry(&dir, &b).unwrap();
    assert_eq!(cache.get().unwrap().slugs.len(), 2);
}

#[test]
fn corrupt_registry_unavailable() {
    let (_r, paths, cache) = setup();
    write_config(
        &paths.config_dir(),
        &sample_config(REALM_A, "shop", "a.example.com", &[]),
    )
    .unwrap();
    fs::write(paths.config_dir().join("registry.json"), "garbage").unwrap();
    assert_eq!(cache.get().unwrap_err(), Unavailable::RegistryInvalid);
    assert_eq!(cache.get().unwrap_err(), Unavailable::RegistryInvalid);
}

#[test]
fn concurrent_gets_agree() {
    let (_r, paths, cache) = setup();
    let dir = paths.config_dir();
    write_config(&dir, &sample_config(REALM_A, "shop", "a.example.com", &[])).unwrap();
    assert_eq!(cache.get().unwrap().slugs.len(), 1);
    write_config(&dir, &sample_config(REALM_B, "blog", "b.example.com", &[])).unwrap();
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..8).map(|_| s.spawn(|| cache.get().unwrap())).collect();
        for h in hs {
            assert_eq!(h.join().unwrap().slugs.len(), 2);
        }
    });
}

#[test]
fn symlinked_config_fails_noisily_once() {
    let root = tempfile::tempdir().unwrap();
    let paths = Paths::new(root.path().to_path_buf());
    fs::create_dir_all(paths.config_dir()).unwrap();
    let (log, cap) = Logger::capture();
    let cache = RegistryCache::new(paths.clone(), log);
    std::os::unix::fs::symlink("/nonexistent", paths.config(&realm(REALM_A))).unwrap();
    for _ in 0..10 {
        assert_eq!(cache.get().unwrap_err(), Unavailable::RegistryInvalid);
    }
    let n = cap
        .lines()
        .iter()
        .filter(|l| l["event"] == "registry_invalid")
        .count();
    assert_eq!(n, 1);
}

#[test]
fn registry_reload_on_inode_change_with_older_mtime() {
    let (_r, paths, cache) = setup();
    let dir = paths.config_dir();
    let a = Registry::build(&[sample_config(REALM_A, "shop", "a.example.com", &[])], &[]).unwrap();
    write_registry(&dir, &a).unwrap();
    assert_eq!(cache.get().unwrap().slugs.len(), 1);
    let old = fs::metadata(dir.join("registry.json"))
        .unwrap()
        .modified()
        .unwrap();
    let b = Registry::build(
        &[
            sample_config(REALM_A, "shop", "a.example.com", &[]),
            sample_config(REALM_B, "blog", "b.example.com", &[]),
        ],
        &[],
    )
    .unwrap();
    let stage = tempfile::tempdir().unwrap();
    write_registry(stage.path(), &b).unwrap();
    let staged = dir.join("staged.tmp");
    fs::copy(stage.path().join("registry.json"), &staged).unwrap();
    fs::File::options()
        .write(true)
        .open(&staged)
        .unwrap()
        .set_modified(old)
        .unwrap();
    fs::rename(&staged, dir.join("registry.json")).unwrap();
    assert_eq!(cache.get().unwrap().slugs.len(), 2);
}

#[test]
fn registry_read_fault_is_not_kept() {
    use std::os::unix::fs::PermissionsExt;
    let (_r, paths, cache) = setup();
    let dir = paths.config_dir();
    let a = Registry::build(&[sample_config(REALM_A, "shop", "a.example.com", &[])], &[]).unwrap();
    write_registry(&dir, &a).unwrap();
    let file = dir.join("registry.json");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&file).is_ok() {
        // Running with the power to read any file: the fault cannot be made here.
        return;
    }
    assert_eq!(cache.get().unwrap_err(), Unavailable::RegistryInvalid);
    assert!(cache.entry.lock().unwrap().entry.is_none());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(cache.get().unwrap().slugs.len(), 1);
}

#[test]
fn a_read_fault_serves_the_last_registry_loaded() {
    use std::os::unix::fs::PermissionsExt;
    let (_r, paths, cache) = setup();
    let dir = paths.config_dir();
    let one = [sample_config(REALM_A, "shop", "a.example.com", &[])];
    write_registry(&dir, &Registry::build(&one, &[]).unwrap()).unwrap();
    assert_eq!(cache.get().unwrap().slugs.len(), 1);
    let two = [
        one[0].clone(),
        sample_config(REALM_B, "blog", "b.example.com", &[]),
    ];
    write_registry(&dir, &Registry::build(&two, &[]).unwrap()).unwrap();
    let file = dir.join("registry.json");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&file).is_ok() {
        // Running with the power to read any file: the fault cannot be made here.
        return;
    }
    assert_eq!(cache.get().unwrap().slugs.len(), 1);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(cache.get().unwrap().slugs.len(), 2);
}
