//! Restores on the real binary, step by step as contract §9.2 runs them: stop the box, put a
//! copy of the store in place, start it, check it awaits finalise, then `restore.finalise`.
//! The stop is the production order: `front` first, then `admin` by SIGTERM (its final flush
//! of the staged events), then the signer.
use super::browser::{AUTH, PROXY_TOKEN};
use nbm_testkit::http::{Req, Resp};
use nbm_testkit::journal::{assert_file_valid, JournalKind};
use nbm_testkit::{assert_schema, Harness, Role, SchemaKind};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const ALL: [Role; 3] = [Role::Signer, Role::Admin, Role::Front];
/// Contract §5.1 row 4: the gate while the realm awaits finalise.
pub const PAUSED: &str = "Sign-in is paused while this site's accounts are being restored.";

/// Stops the box as `docker stop` does in the order boxmunge uses: `front`, then `admin` by
/// SIGTERM (it must exit 0 after flushing), then the signer.
pub fn stop_all(h: &mut Harness) {
    h.kill(Role::Front);
    let status = h.terminate(Role::Admin);
    assert!(status.success(), "admin exited {status:?}");
    h.kill(Role::Signer);
}

pub fn start_all(h: &mut Harness) {
    for r in ALL {
        h.spawn(r, &[]);
    }
}

pub fn store_path(h: &Harness, id: &str) -> PathBuf {
    h.lib(&format!("data/realms/{id}.sqlite"))
}

/// Removes the store and its `-wal`/`-shm`, as contract §9.2 puts a copy back.
fn clear_store(store: &Path) {
    for ext in ["sqlite", "sqlite-wal", "sqlite-shm"] {
        if let Err(e) = std::fs::remove_file(store.with_extension(ext)) {
            assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "remove {ext}: {e}");
        }
    }
}

/// Saved store files: `(saved copy, live path)`.
pub struct StoreFiles {
    files: Vec<(PathBuf, PathBuf)>,
}

/// Copies the store and an existing `-wal` to `h.path(tag)`. The writers must be stopped.
pub fn save_store(h: &Harness, id: &str, tag: &str) -> StoreFiles {
    let store = store_path(h, id);
    let dir = h.path(tag);
    std::fs::create_dir_all(&dir).unwrap();
    let mut files = Vec::new();
    for ext in ["sqlite", "sqlite-wal"] {
        let live = store.with_extension(ext);
        if live.exists() {
            let saved = dir.join(live.file_name().unwrap());
            std::fs::copy(&live, &saved).unwrap();
            files.push((saved, live));
        }
    }
    StoreFiles { files }
}

/// A raw copy of the live store (contract §9.2's wrong way): `front` and `admin` stop, the
/// files are copied, and both start again.
pub fn raw_copy(h: &mut Harness, id: &str, tag: &str) -> StoreFiles {
    h.kill(Role::Front);
    h.kill(Role::Admin);
    let saved = save_store(h, id, tag);
    h.spawn(Role::Admin, &[]);
    h.spawn(Role::Front, &[]);
    saved
}

/// Replaces the store with the saved files.
pub fn put_store(h: &Harness, id: &str, f: &StoreFiles) {
    let store = store_path(h, id);
    clear_store(&store);
    for (saved, live) in &f.files {
        std::fs::copy(saved, live).unwrap();
    }
}

/// Replaces the store with the snapshot file `snap`.
pub fn place_snapshot(h: &Harness, id: &str, snap: &Path) {
    let store = store_path(h, id);
    clear_store(&store);
    std::fs::copy(snap, &store).unwrap();
}

/// `export.snapshot` of `realm`: the exported file.
pub fn snapshot(h: &Harness, realm: &str) -> PathBuf {
    let r = h.admin("export.snapshot", json!({"realm": realm}));
    h.lib(&format!("export/{}", r["file"].as_str().unwrap()))
}

/// The `{seq, hash}` of realm `id`'s last line in a new `journal.export`.
pub fn export_head(h: &Harness, id: &str) -> Value {
    let r = h.admin("journal.export", json!({}));
    let f = (r["files"].as_array().unwrap().iter())
        .find(|f| f["journal"] == id)
        .expect("the realm journal is exported");
    json!({"seq": f["last_seq"], "hash": f["last_hash"]})
}

fn front_get(h: &Harness, path: &str) -> Resp {
    h.send(&Req::get(path).proxied(AUTH, PROXY_TOKEN))
}

pub fn assert_maintenance(r: &Resp) {
    assert_eq!(r.status, 503, "{}", r.text());
    assert!(
        r.text().contains("data-page=\"maintenance\""),
        "{}",
        r.text()
    );
    assert!(r.header("content-security-policy").is_some());
}

/// The gate's row 4 page: `503` with the contract's sentence.
pub fn assert_paused(r: &Resp) {
    assert_eq!(r.status, 503, "{}", r.text());
    let text = r.text().replace("&#39;", "'").replace("&#x27;", "'");
    assert!(text.contains(PAUSED), "{text}");
}

/// `admin` (status and health) and `front` both report `realm` awaiting finalise.
pub fn assert_awaiting(h: &Harness, realm: &str) {
    let s = h.admin("realm.status", json!({"realm": realm}));
    assert_eq!(s["state"], "awaiting_finalise", "{s}");
    let health = h.admin("health", json!({}));
    assert_eq!(
        health["realms"][0]["state"], "awaiting_finalise",
        "{health}"
    );
    // A real page, and an unknown path (the realm layer answers before routing).
    for page in ["sign-in", "x"] {
        assert_maintenance(&front_get(h, &format!("/r/{realm}/{page}")));
    }
}

/// Contract §9.2 on one box, up to finalise: flush, export the journal, stop, put `snap` in
/// place, start, and check the realm awaits finalise. Returns `expected_journal_head`.
pub fn restore_same_box(h: &mut Harness, realm: &str, id: &str, snap: &Path) -> Value {
    super::wait_flushed(h);
    let head = export_head(h, id);
    stop_all(h);
    place_snapshot(h, id, snap);
    start_all(h);
    assert_awaiting(h, realm);
    head
}

/// `restore.finalise` with `args`, which must bring the realm to `ready` with a consistent
/// view and a valid journal. Returns the result.
pub fn finalise_ok(h: &Harness, args: Value) -> Value {
    let r = h.admin("restore.finalise", args.clone());
    assert_schema("restore.finalise", SchemaKind::Result, &r);
    let s = h.admin("realm.status", json!({"realm": args["realm"]}));
    assert_eq!(s["state"], "ready", "{s}");
    let id = r["realm_id"].as_str().unwrap();
    nbm_testkit::view::assert_consistent(&h.root, id);
    assert_file_valid(&h.lib(&format!("journal/{id}.jsonl")), JournalKind::Realm);
    r
}

/// The store's `meta.restore_epoch` (read-only).
pub fn epoch_of(h: &Harness, id: &str) -> i64 {
    let c = rusqlite::Connection::open_with_flags(
        store_path(h, id),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    c.query_row("SELECT restore_epoch FROM meta", [], |r| r.get(0))
        .unwrap()
}

/// Waits until the Unix time in seconds is past `t`.
pub fn tick_past(t: i64) {
    let now = || {
        let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        i64::try_from(d.unwrap().as_secs()).unwrap()
    };
    while now() <= t {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The realm's sign-in page, not a silent sign-on.
pub fn signin_page(r: &Resp) -> bool {
    r.status == 200 && r.text().contains("data-mode=\"sign-in\"")
}
