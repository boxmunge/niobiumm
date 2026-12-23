#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Registry writes happen before memory changes, so a failed write leaves
//! memory and disk agreeing and a retry repairs the file.
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use nbm_types::RealmId;

use super::KeyStore;

const REALM: &str = "rlm_01jf0000000000000000000000";
const OTHER: &str = "rlm_01jf0000000000000000000001";
const ISSUER: &str = "https://auth.example.com/r/shop";

fn read_only(dir: &Path, on: bool) {
    let mode = if on { 0o500 } else { 0o700 };
    fs::set_permissions(dir, Permissions::from_mode(mode)).unwrap();
}

fn ready(dir: &Path) -> (KeyStore, RealmId, String) {
    let mut ks = KeyStore::open(dir).unwrap();
    let id = RealmId::parse(REALM).unwrap();
    ks.register(id, ISSUER).unwrap();
    let kid = ks.generate(&id, &mut rand::rng()).unwrap().kid;
    ks.activate(&id, &kid).unwrap();
    (ks, id, kid)
}

#[test]
fn realm_drop_retried_after_failed_registry_write_leaves_a_startable_store() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("keys");
    let (mut ks, id, _) = ready(&dir);
    read_only(&dir, true);
    assert!(ks.drop_realm(&id).is_err());
    read_only(&dir, false);
    // the failed call changed nothing: the realm is still served
    assert!(ks.signing(&id).is_ok());
    ks.drop_realm(&id).unwrap();
    let reopened = KeyStore::open(&dir).unwrap();
    assert!(reopened.list(&id).is_err());
    assert!(!dir.join(REALM).exists());
}

#[test]
fn realm_drop_rewrites_a_registry_that_still_names_an_absent_realm() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("keys");
    let (_, id, _) = ready(&dir);
    // a store whose memory lacks the realm (as after a lost update) still
    // rewrites the registry when asked to drop it
    let mut ks = KeyStore {
        dir: dir.clone(),
        realms: std::collections::BTreeMap::new(),
    };
    ks.drop_realm(&id).unwrap();
    let reopened = KeyStore::open(&dir).unwrap();
    assert!(reopened.list(&id).is_err());
}

#[test]
fn failed_registry_write_leaves_register_and_activate_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("keys");
    let (mut ks, id, kid) = ready(&dir);
    let next = ks.generate(&id, &mut rand::rng()).unwrap().kid;
    let other = RealmId::parse(OTHER).unwrap();
    read_only(&dir, true);
    assert!(ks.register(other, ISSUER).is_err());
    assert!(ks.register(id, "https://elsewhere.example/r/x").is_err());
    assert!(ks.activate(&id, &next).is_err());
    read_only(&dir, false);
    assert!(ks.list(&other).is_err());
    let (issuer, key) = ks.signing(&id).unwrap();
    assert_eq!(issuer, ISSUER);
    assert_eq!(key.public_jwk().kid, kid);
}
