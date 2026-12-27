#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! `journal.export` (contract §6.18): every journal as a consistent prefix.
mod common;
use common::apply::*;
use common::hex;
use common::tick::{pending, stage_user_created};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;

const ZEROS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

impl Live {
    async fn export_journals(&self) -> Value {
        self.admin.call("journal.export", json!({})).await
    }

    async fn create_blog(&self) -> String {
        self.create_site("blog").await
    }

    async fn create_site(&self, name: &str) -> String {
        let mut spec = shop_spec();
        spec["display_name"] = json!(name);
        spec["auth_host"] = json!(format!("auth.{name}.example.com"));
        spec["clients"][0]["label"] = json!(name);
        spec["clients"][0]["redirect_uris"] = json!([format!("https://{name}.example.com/cb")]);
        spec["clients"][0]["gate_routes"][0]["host"] = json!(format!("{name}.example.com"));
        let r = ok(
            "realm.apply",
            &self.apply(args(name, 0, spec, Some(name))).await,
        );
        r["realm_id"].as_str().unwrap().to_owned()
    }

    fn file(&self, f: &Value) -> std::path::PathBuf {
        self.env
            .lib(&format!("export/{}", f["file"].as_str().unwrap()))
    }

    fn export_count(&self) -> usize {
        std::fs::read_dir(self.env.lib("export")).unwrap().count()
    }
}

fn entry<'a>(r: &'a Value, journal: &str) -> &'a Value {
    r["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["journal"] == journal)
        .unwrap()
}

fn last_line(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes.split(|b| *b == b'\n').rev().nth(1).unwrap()).unwrap()
}

#[tokio::test]
async fn journal_export_contains_last_hash() {
    let l = live().await;
    let shop = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let blog = l.create_blog().await;
    let r = ok("journal.export", &l.export_journals().await);
    let files = r["files"].as_array().unwrap();
    assert_eq!(files.len(), 3);
    assert_eq!(files[0]["journal"], "instance");
    for (journal, live_path) in [
        ("instance", l.env.lib("journal/instance.jsonl")),
        (shop.as_str(), l.env.journal_path(&shop)),
        (blog.as_str(), l.env.journal_path(&blog)),
    ] {
        let f = entry(&r, journal);
        let path = l.file(f);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(f["bytes"], bytes.len());
        assert_eq!(f["sha256"], hex(&Sha256::digest(&bytes)));
        let last = last_line(&bytes);
        assert_eq!(f["last_hash"], last["hash"]);
        assert_eq!(f["last_seq"], last["seq"]);
        assert_eq!(bytes, std::fs::read(live_path).unwrap());
    }
    assert_eq!(l.export_count(), 3);
}

#[tokio::test]
async fn journal_export_on_empty_box() {
    let l = live().await;
    let r = ok("journal.export", &l.export_journals().await);
    let files = r["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["journal"], "instance");
    assert_eq!(files[0]["last_seq"], 0);
    assert_eq!(files[0]["last_hash"], ZEROS);
}

#[tokio::test]
async fn journal_export_flushes_first() {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    stage_user_created(&l.env, &id);
    assert_eq!(pending(&l.env, &id), 1);
    let r = ok("journal.export", &l.export_journals().await);
    let bytes = std::fs::read(l.file(entry(&r, &id))).unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("user.created"));
    assert_eq!(pending(&l.env, &id), 0);
}

#[tokio::test]
async fn journal_export_skips_flush_of_unready_realm() {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let gen = l.env.lib(&format!("witness/{id}.gen"));
    std::fs::rename(&gen, gen.with_extension("aside")).unwrap();
    stage_user_created(&l.env, &id);
    let before = std::fs::read(l.env.journal_path(&id)).unwrap();
    let r = ok("journal.export", &l.export_journals().await);
    assert_eq!(std::fs::read(l.env.journal_path(&id)).unwrap(), before);
    assert_eq!(std::fs::read(l.file(entry(&r, &id))).unwrap(), before);
}

#[tokio::test]
async fn journal_export_of_journal_too_new_realm() {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let lines = l.journal_lines(&id);
    let last = lines.last().unwrap();
    let mut v = last.clone();
    v["jv"] = json!(99);
    v["seq"] = json!(last["seq"].as_u64().unwrap() + 1);
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(l.env.journal_path(&id))
        .unwrap();
    std::io::Write::write_all(
        &mut f,
        format!("{}\n", serde_json::to_string(&v).unwrap()).as_bytes(),
    )
    .unwrap();
    let r = ok("journal.export", &l.export_journals().await);
    assert_eq!(
        entry(&r, &id)["last_seq"],
        last["seq"].as_u64().unwrap() + 1
    );
}

#[tokio::test]
async fn journal_export_includes_tombstoned_realm() {
    let l = live().await;
    l.create_shop().await;
    let blog = l.create_blog().await;
    ok(
        "realm.tombstone",
        &l.admin
            .call(
                "realm.tombstone",
                json!({"realm": "blog", "confirm": "blog"}),
            )
            .await,
    );
    let r = ok("journal.export", &l.export_journals().await);
    assert_eq!(r["files"].as_array().unwrap().len(), 3);
    entry(&r, &blog);
}

#[tokio::test]
async fn journal_export_lists_realms_in_id_order() {
    let l = live().await;
    let mut ids = vec![l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned()];
    for n in ["blog", "docs", "wiki"] {
        ids.push(l.create_site(n).await);
    }
    ids.sort();
    let r = ok("journal.export", &l.export_journals().await);
    let got: Vec<&str> = r["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["journal"].as_str().unwrap())
        .collect();
    assert_eq!(got[0], "instance");
    assert_eq!(
        &got[1..],
        ids.iter().map(String::as_str).collect::<Vec<_>>()
    );
}

fn not_copied<'a>(r: &'a Value, journal: &str) -> &'a Value {
    r["not_copied"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["journal"] == journal)
        .unwrap()
}

#[tokio::test]
async fn journal_export_reports_unreadable_last_line_and_copies_the_rest() {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let blog = l.create_blog().await;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(l.env.journal_path(&id))
        .unwrap();
    std::io::Write::write_all(&mut f, b"{}\n").unwrap();
    let r = ok("journal.export", &l.export_journals().await);
    let bad = not_copied(&r, &id);
    assert!(bad["message"].as_str().unwrap().contains(&id), "{r}");
    assert_eq!(bad["flush"], "failed", "{r}");
    assert!(bad["flush_message"].is_string(), "{r}");
    assert_eq!(entry(&r, &blog)["flush"], "done");
    assert_eq!(r["files"].as_array().unwrap().len(), 2);
    assert_eq!(l.export_count(), 2);
}

#[tokio::test]
async fn journal_export_reports_flush_io_failure_and_copies_the_rest() {
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let blog = l.create_blog().await;
    stage_user_created(&l.env, &id);
    // The journal can't be opened for I/O reasons: not the damaged-journal case.
    let path = l.env.journal_path(&id);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let r = ok("journal.export", &l.export_journals().await);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let bad = not_copied(&r, &id);
    assert_eq!(bad["flush"], "failed", "{r}");
    assert!(bad["fix"].is_string(), "{r}");
    entry(&r, &blog);
    assert_eq!(l.export_count(), 2);
}

#[tokio::test]
async fn journal_export_flushes_a_ready_realm_beside_a_store_too_new_one() {
    let l = live().await;
    let shop = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let blog = l.create_blog().await;
    stage_user_created(&l.env, &blog);
    let raw = rusqlite::Connection::open(l.env.store_path(&shop)).unwrap();
    raw.pragma_update(None, "user_version", 99).unwrap();
    drop(raw);
    let r = ok("journal.export", &l.export_journals().await);
    let s = entry(&r, &shop);
    assert_eq!(s["flush"], "not_ready", "{r}");
    assert!(s["flush_message"]
        .as_str()
        .unwrap()
        .contains("store_too_new"));
    let b = entry(&r, &blog);
    assert_eq!(b["flush"], "done");
    assert!(b.get("flush_message").is_none());
    let bytes = std::fs::read(l.file(b)).unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains("user.created"));
    assert_eq!(pending(&l.env, &blog), 0);
    assert_eq!(r["not_copied"], json!([]));
}

#[tokio::test]
async fn journal_export_reports_a_damaged_store_and_exports_the_others() {
    let l = live().await;
    let shop = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let blog = l.create_blog().await;
    stage_user_created(&l.env, &shop);
    stage_user_created(&l.env, &blog);
    // The shop store can no longer give up its staged rows.
    let raw = rusqlite::Connection::open(l.env.store_path(&shop)).unwrap();
    raw.execute_batch(
        "CREATE TRIGGER keep BEFORE DELETE ON journal_outbox BEGIN SELECT RAISE(ABORT, 'damaged'); END;",
    )
    .unwrap();
    drop(raw);
    let r = ok("journal.export", &l.export_journals().await);
    let s = entry(&r, &shop);
    assert_eq!(s["flush"], "not_ready", "{r}");
    assert!(s["flush_message"].as_str().unwrap().contains("integrity"));
    assert_eq!(entry(&r, &blog)["flush"], "done");
    assert_eq!(pending(&l.env, &blog), 0);
    assert_eq!(r["files"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn journal_export_reports_a_store_it_cannot_write_and_exports_the_others() {
    let l = live().await;
    let shop = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let blog = l.create_blog().await;
    stage_user_created(&l.env, &shop);
    stage_user_created(&l.env, &blog);
    let store = l.env.store_path(&shop);
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o400)).unwrap();
    let r = ok("journal.export", &l.export_journals().await);
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o600)).unwrap();
    let s = entry(&r, &shop);
    assert_eq!(s["flush"], "failed", "{r}");
    assert!(s["flush_message"].is_string(), "{r}");
    assert_eq!(entry(&r, &blog)["flush"], "done");
    assert_eq!(pending(&l.env, &blog), 0);
    assert_eq!(pending(&l.env, &shop), 1);
    assert_eq!(r["files"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn journal_export_instance_entry_has_no_flush() {
    let l = live().await;
    l.create_shop().await;
    let r = ok("journal.export", &l.export_journals().await);
    assert!(entry(&r, "instance").get("flush").is_none());
}
