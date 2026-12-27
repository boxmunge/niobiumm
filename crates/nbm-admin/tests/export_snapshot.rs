#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! `export.snapshot` (contract §6.17): a fresh generation, and a head that
//! comes from admin's own journal, never from the store.
mod common;
use common::apply::*;
use common::crash::copy_root;
use common::tick::{call, ctx_for, pending, stage_user_created, Moving};
use common::{hex, rid, Env, RealmOpts, NOW, SHOP};
use nbm_testkit::seed::member_sql;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const ZEROS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

impl Live {
    async fn shop_id(&self) -> String {
        self.create_shop().await["realm_id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn snapshot(&self, realm: &str) -> Value {
        self.admin
            .call("export.snapshot", json!({"realm": realm}))
            .await
    }

    fn sql(&self, realm_id: &str, sql: &str) {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        c.execute_batch(sql).unwrap();
    }

    fn export(&self, file: &str) -> PathBuf {
        self.env.lib(&format!("export/{file}"))
    }

    fn export_names(&self) -> Vec<String> {
        std::fs::read_dir(self.env.lib("export"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    fn gen_path(&self, realm_id: &str) -> PathBuf {
        self.env.lib(&format!("witness/{realm_id}.gen"))
    }
}

/// `(data_generation, attested_head as {seq, hash} or null)` of a store file.
fn identity(path: &std::path::Path) -> (Vec<u8>, Value) {
    let c = rusqlite::Connection::open(path).unwrap();
    c.query_row(
        "SELECT data_generation, attested_head_seq, attested_head_hash FROM meta",
        [],
        |r| {
            let g: Vec<u8> = r.get(0)?;
            let s: Option<i64> = r.get(1)?;
            let h: Option<Vec<u8>> = r.get(2)?;
            Ok((g, s, h))
        },
    )
    .map(|(g, s, h)| {
        let head = match (s, h) {
            (Some(s), Some(h)) => json!({"seq": s, "hash": hex(&h)}),
            _ => Value::Null,
        };
        (g, head)
    })
    .unwrap()
}

fn count(path: &std::path::Path, sql: &str) -> i64 {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
}

/// The refusal's `(code, field, message)`.
fn refusal(v: &Value) -> (String, Option<String>, String) {
    let (code, field) = refused(v);
    (
        code,
        field,
        v["error"]["message"].as_str().unwrap().to_owned(),
    )
}

fn conflict(message: &str) -> (String, Option<String>, String) {
    (
        "conflict".into(),
        Some("/args/realm".into()),
        message.into(),
    )
}

const MISSING: &str = "Realm shop has no store to back up.";
const BROKEN: &str = "The store of realm shop failed its integrity check, so it can't be exported.";

fn head_of(line: &Value) -> Value {
    json!({"seq": line["seq"], "hash": line["hash"]})
}

#[tokio::test]
async fn snapshot_shape_and_file() {
    let l = live().await;
    let id = l.shop_id().await;
    let r = ok("export.snapshot", &l.snapshot("shop").await);
    let file = r["file"].as_str().unwrap();
    assert!(file.starts_with(&format!("{id}-")), "{file}");
    assert_eq!(r["realm_id"], id.as_str());
    assert_eq!(r["realm"], "shop");
    let path = l.export(file);
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o7777, 0o640);
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(r["bytes"], bytes.len());
    assert_eq!(r["sha256"], hex(&Sha256::digest(&bytes)));
    assert!(l.export_names().iter().all(|n| !n.contains(".partial-")));
    let lines = l.journal_lines(&id);
    let n = lines.len();
    assert_eq!(lines[n - 1]["event"], "snapshot.taken");
    assert_eq!(r["journal_head"], head_of(&lines[n - 2]));
    assert_eq!(r["taken_seq"], lines[n - 1]["seq"]);
}

#[tokio::test]
async fn snapshot_has_fresh_generation_never_in_witness() {
    let l = live().await;
    let id = l.shop_id().await;
    let live_before = identity(&l.env.store_path(&id)).0;
    let gen_before = std::fs::read(l.gen_path(&id)).unwrap();
    let r = ok("export.snapshot", &l.snapshot("shop").await);
    let copy = identity(&l.export(r["file"].as_str().unwrap())).0;
    assert_eq!(copy.len(), 32);
    assert_ne!(copy, live_before);
    let witness_gen = nbm_journal::read_gen(&l.env.lib("witness"), &rid(&id))
        .unwrap()
        .unwrap();
    assert_ne!(copy.as_slice(), witness_gen.as_slice());
    let copy_hex = hex(&copy);
    for e in std::fs::read_dir(l.env.lib("witness")).unwrap() {
        let p = e.unwrap().path();
        if p.is_file() {
            let text = std::fs::read(&p).unwrap();
            assert!(
                !String::from_utf8_lossy(&text).contains(&copy_hex),
                "{} holds the copy's generation",
                p.display()
            );
            assert!(
                !text.windows(32).any(|w| w == copy.as_slice()),
                "{}",
                p.display()
            );
        }
    }
    assert_eq!(identity(&l.env.store_path(&id)).0, live_before);
    assert_eq!(std::fs::read(l.gen_path(&id)).unwrap(), gen_before);
}

#[tokio::test]
async fn snapshot_journals_snapshot_taken() {
    let l = live().await;
    let id = l.shop_id().await;
    let r = ok("export.snapshot", &l.snapshot("shop").await);
    let (copy_gen, attested) = identity(&l.export(r["file"].as_str().unwrap()));
    let lines = l.journal_lines(&id);
    let last = lines.last().unwrap();
    assert_eq!(last["event"], "snapshot.taken");
    assert_eq!(last["origin"], "admin");
    assert_eq!(
        last["actor"],
        json!({"kind": "admin_socket", "id": "operator:test"})
    );
    assert_eq!(
        last["subject"],
        json!({"generation_sha256": hex(&Sha256::digest(&copy_gen)), "head": r["journal_head"]})
    );
    assert_eq!(attested, r["journal_head"]);
    let w = nbm_journal::read_head(&l.env.lib("witness"), &rid(&id))
        .unwrap()
        .unwrap();
    assert_eq!(json!({"seq": w.seq, "hash": hex(&w.hash)}), head_of(last));
    assert!(!l.env.lib(&format!("witness/{id}.intent")).exists());
}

#[tokio::test]
async fn snapshot_attests_journal_head_not_store_claims() {
    let l = live().await;
    let id = l.shop_id().await;
    let ff = "ff".repeat(32);
    l.sql(
        &id,
        &format!("UPDATE meta SET attested_head_seq = 999, attested_head_hash = x'{ff}';"),
    );
    let before = l.journal_lines(&id);
    let r = ok("export.snapshot", &l.snapshot("shop").await);
    let lines = l.journal_lines(&id);
    assert_eq!(lines.len(), before.len() + 1);
    let journal_head = head_of(before.last().unwrap());
    assert_eq!(r["journal_head"], journal_head);
    let (_, attested) = identity(&l.export(r["file"].as_str().unwrap()));
    assert_eq!(attested, journal_head);
    assert_eq!(lines.last().unwrap()["subject"]["head"], journal_head);
}

/// A store that keeps the witness generation but whose journal head the witness never
/// recorded reads as awaiting finalise; a backup of it is refused, not left unattested.
#[tokio::test]
async fn snapshot_of_an_unwitnessed_head_is_refused() {
    let l = live().await;
    let id = l.shop_id().await;
    let ee = "ee".repeat(32);
    let forged = format!("UPDATE meta SET journal_head_seq = 500, journal_head_hash = x'{ee}';");
    l.sql(&id, &forged);
    let before = l.export_names();
    let journal_before = std::fs::read(l.env.journal_path(&id)).unwrap();
    let (code, field, _) = refusal(&l.snapshot("shop").await);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("realm_not_ready", Some("/args/realm"))
    );
    assert_eq!(l.export_names(), before);
    assert_eq!(
        std::fs::read(l.env.journal_path(&id)).unwrap(),
        journal_before
    );
}

#[tokio::test]
async fn snapshot_flushes_staged_events_before_copy() {
    let l = live().await;
    let id = l.shop_id().await;
    stage_user_created(&l.env, &id);
    assert_eq!(pending(&l.env, &id), 1);
    let r = ok("export.snapshot", &l.snapshot("shop").await);
    let lines = l.journal_lines(&id);
    let created = lines
        .iter()
        .find(|x| x["event"] == "user.created")
        .expect("the staged event was journaled");
    assert!(created["seq"].as_u64().unwrap() <= r["journal_head"]["seq"].as_u64().unwrap());
    let copy = l.export(r["file"].as_str().unwrap());
    assert_eq!(count(&copy, "SELECT COUNT(*) FROM journal_outbox"), 0);
}

#[tokio::test]
async fn snapshot_while_awaiting_finalise_attests_nothing() {
    let l = live().await;
    let id = l.shop_id().await;
    let gen = l.gen_path(&id);
    std::fs::rename(&gen, gen.with_extension("aside")).unwrap();
    let journal_before = std::fs::read(l.env.journal_path(&id)).unwrap();
    let live_gen = identity(&l.env.store_path(&id)).0;
    let r = ok("export.snapshot", &l.snapshot("shop").await);
    assert_eq!(r["journal_head"], json!({"seq": 0, "hash": ZEROS}));
    assert!(r.get("taken_seq").is_none(), "{r}");
    assert_eq!(
        std::fs::read(l.env.journal_path(&id)).unwrap(),
        journal_before
    );
    let (copy_gen, attested) = identity(&l.export(r["file"].as_str().unwrap()));
    assert_eq!(attested, Value::Null);
    assert_ne!(copy_gen, live_gen);
    assert!(!gen.exists());
    assert_eq!(l.status("shop").await["state"], "awaiting_finalise");
}

#[tokio::test]
async fn snapshot_store_missing_refused() {
    let l = live().await;
    let id = l.shop_id().await;
    let gen = l.gen_path(&id);
    std::fs::rename(&gen, gen.with_extension("aside")).unwrap();
    let store = l.env.store_path(&id);
    for p in [
        store.clone(),
        store.with_extension("sqlite-wal"),
        store.with_extension("sqlite-shm"),
    ] {
        let _ = std::fs::remove_file(p);
    }
    let v = l.snapshot("shop").await;
    assert_eq!(refusal(&v), conflict(MISSING));
    assert!(l.export_names().is_empty(), "{:?}", l.export_names());
}

#[tokio::test]
async fn snapshot_store_missing_from_ready_realm_refused() {
    let l = live().await;
    let id = l.shop_id().await;
    let store = l.env.store_path(&id);
    for p in [
        store.clone(),
        store.with_extension("sqlite-wal"),
        store.with_extension("sqlite-shm"),
    ] {
        let _ = std::fs::remove_file(p);
    }
    let lines = l.journal_lines(&id).len();
    assert_eq!(refusal(&l.snapshot("shop").await), conflict(MISSING));
    assert!(l.export_names().is_empty(), "{:?}", l.export_names());
    assert_eq!(l.journal_lines(&id).len(), lines);
}

#[tokio::test]
async fn snapshot_tampered_store_refused() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(
        &id,
        "CREATE TRIGGER evil AFTER INSERT ON users BEGIN SELECT 1; END;",
    );
    let lines = l.journal_lines(&id).len();
    // First the flush check refuses the store (the realm goes to awaiting_finalise)...
    assert_eq!(refusal(&l.snapshot("shop").await), conflict(BROKEN));
    assert!(!l.gen_path(&id).exists());
    // ...then the awaiting path's own defensive open refuses it.
    assert_eq!(refusal(&l.snapshot("shop").await), conflict(BROKEN));
    assert!(l.export_names().is_empty(), "{:?}", l.export_names());
    assert_eq!(l.journal_lines(&id).len(), lines);
}

#[tokio::test]
async fn snapshot_twice_in_one_second_conflicts_before_journaling() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    let first = ok(
        "export.snapshot",
        &call(&ctx, "export.snapshot", json!({"realm": "shop"})).await,
    );
    let v = call(&ctx, "export.snapshot", json!({"realm": "shop"})).await;
    let name = first["file"].as_str().unwrap();
    assert_eq!(refused(&v), ("conflict".into(), None), "{v}");
    assert_eq!(
        v["error"]["message"],
        format!("An export named {name} already exists.")
    );
    let taken = common::tick::events(&env, SHOP)
        .iter()
        .filter(|e| *e == "snapshot.taken")
        .count();
    assert_eq!(taken, 1);
    let names: Vec<String> = std::fs::read_dir(env.lib("export"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec![name.to_owned()]);
}

#[tokio::test]
async fn snapshot_refused_while_intent_open() {
    let l = live().await;
    let id = l.shop_id().await;
    std::fs::write(l.env.lib(&format!("witness/{id}.intent")), b"{}").unwrap();
    let v = l.snapshot("shop").await;
    assert_eq!(refused(&v), ("conflict".into(), Some("/args/realm".into())));
    assert!(l.export_names().is_empty());
}

#[tokio::test]
async fn snapshot_unknown_realm() {
    let l = live().await;
    let v = l.snapshot("nope").await;
    assert_eq!(
        refused(&v),
        ("realm_not_found".into(), Some("/args/realm".into()))
    );
}

#[tokio::test]
async fn placed_back_snapshot_is_awaiting_finalise() {
    let l = live().await;
    let id = l.shop_id().await;
    let r = ok("export.snapshot", &l.snapshot("shop").await);
    let copy = l.export(r["file"].as_str().unwrap());
    // A restart on the same data: a second root with this one's files, as a stopped admin
    // leaves them, and the snapshot put back in place of the store.
    let env = Env::new();
    copy_root(&l.env, &env);
    let store = env.store_path(&id);
    for p in [
        store.with_extension("sqlite-wal"),
        store.with_extension("sqlite-shm"),
    ] {
        let _ = std::fs::remove_file(p);
    }
    std::fs::copy(&copy, &store).unwrap();
    let _signer = env.start_signer().await;
    let admin = env.start_admin(Duration::from_secs(30)).await;
    let status = ok(
        "realm.status",
        &admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(status["state"], "awaiting_finalise");
    let h = ok("health", &admin.call("health", json!({})).await);
    let shop = h["realms"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["realm"] == "shop")
        .unwrap();
    assert_eq!(shop["state"], "awaiting_finalise");
}

#[tokio::test]
async fn snapshot_1000_members_timed() {
    let l = live().await;
    let id = l.shop_id().await;
    let mut sql = String::from("BEGIN;\n");
    for i in 0..1000 {
        sql.push_str(&member_sql(
            &format!("01jf{i:022}"),
            "Member",
            false,
            1,
            1_766_000_000,
        ));
    }
    sql.push_str("COMMIT;");
    l.sql(&id, &sql);
    let start = Instant::now();
    let r = ok("export.snapshot", &l.snapshot("shop").await);
    println!("export.snapshot over 1000 members: {:?}", start.elapsed());
    let copy = l.export(r["file"].as_str().unwrap());
    assert_eq!(count(&copy, "SELECT COUNT(*) FROM users"), 1000);
}
