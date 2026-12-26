#![allow(clippy::unwrap_used, clippy::expect_used)]
//! `instance.jsonl` is created only on a pristine root: once any realm state exists, a
//! missing instance journal is lost data, and recreating it would forget every realm and
//! every tombstone.
use nbm_admin::ctx::RealmTable;
use nbm_admin::paths::Paths;

const REALM: &str = "01jf0000000000000000000001";

fn root() -> (tempfile::TempDir, Paths) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(std::fs::canonicalize(dir.path()).unwrap());
    (dir, paths)
}

fn put(path: &std::path::Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"x").unwrap();
}

#[test]
fn a_pristine_root_gets_an_empty_instance_journal() {
    let (_d, paths) = root();
    for dir in [
        paths.journal_dir(),
        paths.witness_dir(),
        paths.config_dir(),
        paths.stores_dir(),
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let table = RealmTable::load(&paths).unwrap();
    assert!(table.all().0.is_empty());
    assert!(paths.instance_journal().exists());
}

#[test]
fn a_missing_instance_journal_beside_realm_state_refuses_to_start() {
    let leftovers = |p: &Paths| {
        vec![
            p.journal_dir().join(format!("{REALM}.jsonl")),
            p.witness_dir().join(format!("{REALM}.gen")),
            p.config_dir().join(format!("{REALM}.json")),
            p.config_dir().join("registry.json"),
            p.stores_dir().join(format!("{REALM}.sqlite")),
        ]
    };
    let count = leftovers(&root().1).len();
    for i in 0..count {
        let (_d, paths) = root();
        let file = leftovers(&paths).remove(i);
        put(&file);
        let Err(e) = RealmTable::load(&paths) else {
            panic!("{} alone must refuse start-up", file.display());
        };
        let path = paths.instance_journal().display().to_string();
        assert!(e.message.contains(&path), "{}: {e:?}", file.display());
        assert!(e.fix.contains("off-box copy"), "{e:?}");
        assert!(
            !paths.instance_journal().exists(),
            "{} must not be recreated",
            path
        );
    }
}

/// A root whose instance journal records one realm; returns its bytes.
fn one_realm(paths: &Paths) -> Vec<u8> {
    use nbm_journal::{Actor, InstanceJournal};
    use nbm_types::{Host, RealmId, RealmSlug};
    std::fs::create_dir_all(paths.journal_dir()).unwrap();
    let mut j = InstanceJournal::create(&paths.instance_journal()).unwrap();
    let (id, slug) = (
        RealmId::parse(&format!("rlm_{REALM}")).unwrap(),
        RealmSlug::parse("shop").unwrap(),
    );
    let host = Host::parse("auth.example.com").unwrap();
    j.append_created(1, &Actor::System, &id, &slug, &host)
        .unwrap();
    std::fs::read(paths.instance_journal()).unwrap()
}

fn append(paths: &Paths, bytes: &[u8]) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(paths.instance_journal())
        .unwrap();
    f.write_all(bytes).unwrap();
}

#[test]
fn a_partial_last_line_is_cut_off_at_start_up() {
    let (_d, paths) = root();
    let whole = one_realm(&paths);
    append(&paths, br#"{"seq":2,"jv":1,"at":2,"origin":"admin","realm"#);
    let table = RealmTable::load(&paths).unwrap();
    assert_eq!(table.all().0.len(), 1);
    assert_eq!(std::fs::read(paths.instance_journal()).unwrap(), whole);
}

#[test]
fn a_whole_instance_journal_is_read_unchanged() {
    let (_d, paths) = root();
    let whole = one_realm(&paths);
    assert_eq!(RealmTable::load(&paths).unwrap().all().0.len(), 1);
    assert_eq!(std::fs::read(paths.instance_journal()).unwrap(), whole);
}

#[test]
fn a_damaged_complete_last_line_still_refuses_to_start() {
    let (_d, paths) = root();
    one_realm(&paths);
    append(&paths, b"{\"seq\":2,\"not\":\"a line\"}\n");
    let damaged = std::fs::read(paths.instance_journal()).unwrap();
    assert!(RealmTable::load(&paths).is_err());
    assert_eq!(std::fs::read(paths.instance_journal()).unwrap(), damaged);
}
