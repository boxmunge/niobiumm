#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! A put-back store that is not in WAL mode (a snapshot taken by an earlier version): it is
//! awaiting finalise at start, finalise puts it in WAL mode through admin's own copy, and an
//! interrupted conversion leaves the put-back file as it was. A store not in WAL mode in a
//! realm that is not awaiting finalise is refused. The copy is made beside the store and
//! renamed over it only while it is still admin's own file.
mod common;
use common::apply::*;
use common::crash::{arm, copy_root, disarm, restart};
use common::restore::*;
use common::Env;
use nbm_testkit::seed::{downgrade_to_v2, member_sql, to_delete_mode};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Fault-point observers are process-wide: the tests that convert a store run one at a time.
static CONVERSIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Conversion copies (and their SQLite files) in `dir`.
fn copies(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().contains(".sqlite.to-wal."))
        .collect()
}

fn header_mode(path: &std::path::Path) -> [u8; 2] {
    let b = std::fs::read(path).unwrap();
    [b[18], b[19]]
}

fn state(h: &Value, slug: &str) -> Value {
    h["realms"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["realm"] == slug)
        .unwrap()
        .clone()
}

/// `shop` and `blog` live; returns shop's id and a DELETE-mode v2 snapshot of shop.
async fn two_realms_and_old_snapshot() -> (Live, String, std::path::PathBuf) {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut spec = shop_spec();
    spec["display_name"] = json!("Blog");
    spec["clients"] = json!([client(
        "blog",
        &["https://blog.example.com/cb"],
        &["member"],
        json!([])
    )]);
    ok(
        "realm.apply",
        &l.apply(args("blog", 0, spec, Some("blog"))).await,
    );
    let r = ok(
        "export.snapshot",
        &l.admin
            .call("export.snapshot", json!({"realm": "shop"}))
            .await,
    );
    let snap = l
        .env
        .lib(&format!("export/{}", r["file"].as_str().unwrap()));
    downgrade_to_v2(&snap);
    to_delete_mode(&snap);
    assert_eq!(header_mode(&snap), [1, 1]);
    (l, id, snap)
}

#[tokio::test]
async fn export_leaves_only_the_named_file() {
    let l = live().await;
    l.create_shop().await;
    let r = ok(
        "export.snapshot",
        &l.admin
            .call("export.snapshot", json!({"realm": "shop"}))
            .await,
    );
    let names: Vec<String> = std::fs::read_dir(l.env.lib("export"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec![r["file"].as_str().unwrap().to_owned()]);
    assert_eq!(
        header_mode(&l.env.lib(&format!("export/{}", names[0]))),
        [2, 2]
    );
}

#[tokio::test]
async fn an_old_snapshot_put_back_is_awaiting_finalise_and_finalises() {
    let _one = CONVERSIONS.lock().await;
    let (l, id, snap) = two_realms_and_old_snapshot().await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let h = ok("health", &r.admin.call("health", json!({})).await);
    assert_eq!(state(&h, "shop")["state"], "awaiting_finalise", "{h}");
    assert_eq!(state(&h, "blog")["state"], "ready", "{h}");
    // Not refused: the witness generation is where it was, and the file is untouched.
    assert!(r.env.lib(&format!("witness/{id}.gen")).exists());
    assert_eq!(
        std::fs::read(r.env.store_path(&id)).unwrap(),
        std::fs::read(&snap).unwrap()
    );
    ok(
        "restore.finalise",
        &finalise(&r.admin, json!({"realm": "shop"})).await,
    );
    assert_eq!(header_mode(&r.env.store_path(&id)), [2, 2]);
    let s = ok(
        "realm.status",
        &r.admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(s["state"], "ready", "{s}");
    assert!(copies(&r.env.lib("data/realms")).is_empty());
    assert!(!r.env.lib("data/admin-work").exists());
    common::crash::assert_consistent(&r.env, &id);
}

#[tokio::test]
async fn a_store_not_in_wal_mode_in_a_ready_realm_is_refused() {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let env = Env::new();
    copy_root(&l.env, &env);
    to_delete_mode(&env.store_path(&id));
    let before = std::fs::read(env.store_path(&id)).unwrap();
    let r = restart(env).await;
    let s = ok(
        "realm.status",
        &r.admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(s["state"], "awaiting_finalise", "{s}");
    // Refused as a store that fails its checks: the generation is set aside.
    assert!(!r.env.lib(&format!("witness/{id}.gen")).exists());
    assert_eq!(std::fs::read(r.env.store_path(&id)).unwrap(), before);
}

#[tokio::test]
async fn an_interrupted_conversion_leaves_the_put_back_file_as_it_was() {
    let _one = CONVERSIONS.lock().await;
    let (l, id, snap) = two_realms_and_old_snapshot().await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let crashed = Env::new();
    let fired = arm("to_wal.before_rename", &r.env, &crashed);
    ok(
        "restore.finalise",
        &finalise(&r.admin, json!({"realm": "shop"})).await,
    );
    disarm();
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
    // The crash image holds the switched copy and the untouched put-back file.
    let left = copies(&crashed.lib("data/realms"));
    assert_eq!(left.len(), 1, "{left:?}");
    let copy = left[0].clone();
    assert_eq!(
        std::fs::read(crashed.store_path(&id)).unwrap(),
        std::fs::read(&snap).unwrap()
    );
    let back = restart(crashed).await;
    assert!(!copy.exists(), "start-up removes the copy");
    let s = ok(
        "realm.status",
        &back
            .admin
            .call("realm.status", json!({"realm": "shop"}))
            .await,
    );
    assert_eq!(s["state"], "awaiting_finalise", "{s}");
    assert_eq!(
        std::fs::read(back.env.store_path(&id)).unwrap(),
        std::fs::read(&snap).unwrap()
    );
    ok(
        "restore.finalise",
        &finalise(&back.admin, json!({"realm": "shop"})).await,
    );
    common::crash::assert_consistent(&back.env, &id);
}

#[tokio::test]
async fn a_stale_wal_beside_an_old_snapshot_is_refused_untouched() {
    let _one = CONVERSIONS.lock().await;
    let (l, id, snap) = two_realms_and_old_snapshot().await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |env| {
        std::fs::write(env.lib(&format!("data/realms/{id}.sqlite-shm")), b"").unwrap();
    })
    .await;
    let v = finalise(&r.admin, json!({"realm": "shop"})).await;
    assert_eq!(refused(&v).0, "conflict", "{v}");
    assert_eq!(
        std::fs::read(r.env.store_path(&id)).unwrap(),
        std::fs::read(&snap).unwrap()
    );
}

#[tokio::test]
async fn a_copy_replaced_before_the_rename_is_refused_and_the_realm_stays_awaiting_finalise() {
    let _one = CONVERSIONS.lock().await;
    let (l, id, snap) = two_realms_and_old_snapshot().await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let realms = r.env.lib("data/realms");
    let decoy = r.env.lib("data/decoy");
    std::fs::copy(&snap, &decoy).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (dir, d, s) = (realms.clone(), decoy.clone(), seen.clone());
    nbm_journal::fault::set_observer(Some(Box::new(move |name| {
        if name != "to_wal.before_rename" {
            return;
        }
        // The copy is made in the store's own directory, so the rename stays on one
        // filesystem; it is replaced there by another file.
        let found = copies(&dir);
        if let [copy] = found.as_slice() {
            std::fs::rename(&d, copy).unwrap();
        }
        s.lock().unwrap().extend(found);
    })));
    let v = finalise(&r.admin, json!({"realm": "shop"})).await;
    nbm_journal::fault::set_observer(None);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].parent(), r.env.store_path(&id).parent());
    assert_eq!(refused(&v).0, "conflict", "{v}");
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("is not the copy admin put in WAL mode"),
        "{msg}"
    );
    let s = ok(
        "realm.status",
        &r.admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(s["state"], "awaiting_finalise", "{s}");
    assert!(copies(&realms).is_empty());
    // A retry converts what is there now.
    ok(
        "restore.finalise",
        &finalise(&r.admin, json!({"realm": "shop"})).await,
    );
    assert_eq!(header_mode(&r.env.store_path(&id)), [2, 2]);
}

#[tokio::test]
async fn leftover_copies_are_removed_at_start_without_being_followed() {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let env = Env::new();
    copy_root(&l.env, &env);
    let outside = env.lib("data/outside");
    std::fs::write(&outside, b"kept").unwrap();
    let realms = env.lib("data/realms");
    let link = realms.join(format!("{id}.sqlite.to-wal.00112233aabbccdd"));
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    std::fs::write(
        realms.join(format!("{id}.sqlite.to-wal.00112233aabbccdd-wal")),
        b"",
    )
    .unwrap();
    // A name the conversion no longer uses is not in admin's way.
    std::fs::write(env.lib("data/admin-work"), b"").unwrap();
    let r = restart(env).await;
    assert!(copies(&r.env.lib("data/realms")).is_empty());
    assert_eq!(std::fs::read(&outside).unwrap(), b"kept");
    let s = ok(
        "realm.status",
        &r.admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(s["state"], "ready", "{s}");
}

/// Conversion plus migration of a large old snapshot, timed through `restore.finalise`.
/// Run by hand: `cargo test -p nbm-admin --test finalise_to_wal -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "timing; run by hand"]
async fn timed_finalise_of_large_old_snapshots() {
    let _one = CONVERSIONS.lock().await;
    for members in [10_000_usize, 100_000] {
        let l = live().await;
        let id = l.create_shop().await["realm_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut sql = String::from("BEGIN;\n");
        for i in 0..members {
            sql.push_str(&member_sql(
                &format!("01jf{i:022}"),
                "Member",
                false,
                1,
                1_766_000_000,
            ));
        }
        sql.push_str("COMMIT;");
        rusqlite::Connection::open(l.env.store_path(&id))
            .unwrap()
            .execute_batch(&sql)
            .unwrap();
        let r = ok(
            "export.snapshot",
            &l.admin
                .call("export.snapshot", json!({"realm": "shop"}))
                .await,
        );
        let snap = l
            .env
            .lib(&format!("export/{}", r["file"].as_str().unwrap()));
        downgrade_to_v2(&snap);
        to_delete_mode(&snap);
        let bytes = std::fs::metadata(&snap).unwrap().len();
        let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
        let start = Instant::now();
        let v = finalise(&r.admin, json!({"realm": "shop"})).await;
        let took = start.elapsed();
        ok("restore.finalise", &v);
        println!(
            "finalise of a DELETE-mode v2 snapshot, {members} members, {bytes} bytes: {took:?}"
        );
        assert!(took < Duration::from_secs(600));
    }
}
