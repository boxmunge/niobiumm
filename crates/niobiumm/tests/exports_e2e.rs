#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! The export ops end to end on the real binary: a snapshot or raw copy placed back is
//! detected by `admin` and `front`, the exports hold no secrets, and every
//! published file is named per the contract.
mod support;
use nbm_testkit::http::{Req, Resp};
use nbm_testkit::Harness;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use support::restore::{
    assert_awaiting, place_snapshot, put_store, raw_copy, start_all, stop_all, ALL,
};
use support::*;

const AUTH: &str = "auth.example.com";

fn up() -> (Harness, String) {
    let h = Harness::start(BIN, &ALL);
    let r = h.admin(
        "realm.apply",
        apply_args("shop", 0, spec("shop", "shop.example.com"), Some("shop")),
    );
    h.note_secret(r["secret"]["client_secret"].as_str().unwrap());
    let id = r["realm_id"].as_str().unwrap().to_owned();
    (h, id)
}

fn get(h: &Harness, path: &str) -> Resp {
    h.send(&Req::get(path).proxied(AUTH, &"ab".repeat(32)))
}

#[test]
fn snapshot_placed_back_detected_by_admin_and_front() {
    let (mut h, id) = up();
    assert_eq!(get(&h, "/r/shop/x").status, 404);
    let r = h.admin("export.snapshot", json!({"realm": "shop"}));
    let copy = h.lib(&format!("export/{}", r["file"].as_str().unwrap()));
    stop_all(&mut h);
    place_snapshot(&h, &id, &copy);
    start_all(&mut h);
    assert_awaiting(&h, "shop");
}

#[test]
fn raw_copy_before_disable_detected_by_admin_and_front() {
    let (mut h, id) = up();
    seed_members(&h, &id);
    wait_flushed(&h);
    let saved = raw_copy(&mut h, &id, "raw-copy");
    h.admin(
        "member.disable",
        json!({"realm": "shop", "user_id": MEMBER}),
    );
    stop_all(&mut h);
    put_store(&h, &id, &saved);
    start_all(&mut h);
    assert_awaiting(&h, "shop");
}

fn exported_files(h: &Harness) -> Vec<PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(h.lib("export"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    v.sort();
    v
}

#[test]
fn exports_hold_no_secrets() {
    let (h, id) = up();
    seed_members(&h, &id);
    wait_flushed(&h);
    let inv = h.admin(
        "invite.create",
        json!({"realm": "shop", "name_hint": "Pat", "roles": ["member"]}),
    );
    let re = h.admin(
        "member.reinvite",
        json!({"realm": "shop", "user_id": MEMBER, "ttl_seconds": 600}),
    );
    for v in [&inv["url"], &re["url"]] {
        h.note_secret(v.as_str().unwrap());
    }
    h.admin(
        "realm.apply",
        apply_args("shop", 1, spec("shop", "shop.example.com"), Some("shop")),
    );
    h.admin("export.snapshot", json!({"realm": "shop"}));
    h.admin("journal.export", json!({}));
    let a = h.admin("audit.export", json!({"realm": "shop"}));
    assert!(a["records"].as_u64().unwrap() > 0);
    let mut seen = 0;
    for p in exported_files(&h) {
        if p.extension().is_some_and(|e| e == "jsonl") {
            seen += 1;
            let text = std::fs::read_to_string(&p).unwrap();
            for marker in ["nbmcs_", "nbmiv_", "nbmrt_"] {
                assert!(!text.contains(marker), "{} holds {marker}", p.display());
            }
        }
    }
    assert!(seen >= 2, "expected journal and audit exports, saw {seen}");
    assert_eq!(h.scan_all().len(), 0, "{:?}", h.scan_all());
}

fn names(r: &Value) -> Vec<String> {
    match r["files"].as_array() {
        Some(fs) => fs
            .iter()
            .map(|f| f["file"].as_str().unwrap().to_owned())
            .collect(),
        None => vec![r["file"].as_str().unwrap().to_owned()],
    }
}

#[test]
fn export_files_named_per_contract() {
    let (h, _) = up();
    let mut published = names(&h.admin("export.snapshot", json!({"realm": "shop"})));
    published.extend(names(&h.admin("journal.export", json!({}))));
    published.extend(names(&h.admin("audit.export", json!({"realm": "shop"}))));
    for n in &published {
        let mode = std::fs::metadata(h.lib(&format!("export/{n}")))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640, "{n}");
    }
    let on_disk = exported_files(&h);
    assert_eq!(on_disk.len(), published.len());
    for p in on_disk {
        assert!(
            !p.to_string_lossy().contains(".partial-"),
            "{}",
            p.display()
        );
    }
}
