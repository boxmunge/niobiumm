#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! A put-back store that is not in WAL mode (a snapshot taken by an earlier version): it is
//! awaiting finalise at start, finalise puts it in WAL mode through admin's own copy, and an
//! interrupted conversion leaves the put-back file as it was. A store not in WAL mode in a
//! realm that is not awaiting finalise is refused.
mod common;
use common::apply::*;
use common::crash::{arm, copy_root, disarm, restart};
use common::restore::*;
use common::Env;
use nbm_testkit::seed::{downgrade_to_v2, member_sql, to_delete_mode};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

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
    let work: Vec<_> = std::fs::read_dir(r.env.lib("data/admin-work"))
        .unwrap()
        .collect();
    assert!(work.is_empty());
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
    let copy = crashed.lib(&format!("data/admin-work/{id}.sqlite.to-wal"));
    assert!(copy.exists());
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

/// Conversion plus migration of a large old snapshot, timed through `restore.finalise`.
/// Run by hand: `cargo test -p nbm-admin --test finalise_to_wal -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "timing; run by hand"]
async fn timed_finalise_of_large_old_snapshots() {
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
