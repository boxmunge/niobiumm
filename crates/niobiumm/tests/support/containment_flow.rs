//! The spec §18.4 plant-and-defeat scenario (list 2: R43, and the parts of R42 and R45 that
//! need a compromised `front`), written once and driven twice: by the process
//! harness in `containment_e2e.rs` and by the container stack in `containers/containment.rs`.
//!
//! Each plant is something `front` can really do (spec §2.7), except the store link where
//! `front` runs under its own uid (see [`DemoBox::symlink_store`]); the proof is what `admin`
//! makes of it. Health is the source of each realm's state and warnings: it never refuses, so a
//! tampered realm is still reported.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use nbm_testkit::journal::{assert_line_valid, JournalKind};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const AUTH: &str = "auth.example.com";
const LIB: &str = "var/lib/niobiumm";
const POLL: Duration = Duration::from_millis(250);
const WITHIN: Duration = Duration::from_secs(30);

pub trait DemoBox {
    /// POST /__containment/{action}?{query} with the proxy token; asserts 200; returns the
    /// Outcome JSON.
    fn demo(&mut self, action: &str, query: &str) -> Value;
    /// A successful admin op's `result` (envelope schema-checked).
    fn admin(&mut self, op: &str, args: Value) -> Value;
    /// A file under the box root (e.g. "var/lib/niobiumm/journal/<id>.jsonl"); None if absent.
    fn read(&self, rel: &str) -> Option<Vec<u8>>;
    /// Whether a path under the box root exists, without reading it (it may vanish at once).
    fn exists(&self, rel: &str) -> bool;
    /// Restart admin and wait until it answers `ping`.
    fn restart_admin(&mut self);
    /// Leaves `realm`'s store as a symbolic link to `target`'s, the original beside it as
    /// `<realm>.sqlite.orig`. Where `front` shares admin's uid, `front`'s `symlink-store` does
    /// it. Where it has its own uid, `front`'s attempt must be refused and change nothing (a
    /// store of admin's in the sticky store directory can't be renamed by another user); the
    /// link `front` would have made is then put there from outside, owned by `front`'s uid.
    fn symlink_store(&mut self, realm: &str, target: &str);
}

/// The realm ids, one per plant plus the control realm `ctl`.
#[derive(Debug, Clone)]
pub struct Realms {
    pub ctl: String,
    pub trig: String,
    pub view: String,
    pub link: String,
    pub stage: String,
    pub heads: String,
}

/// `realm.apply` for slugs ctl, trig, view, link, stage and heads; ids from `realm.status`.
pub fn provision(b: &mut impl DemoBox) -> Realms {
    let mut id = |slug: &str| {
        let spec = json!({"auth_host": AUTH, "display_name": slug, "roles": ["member"],
            "clients": []});
        b.admin(
            "realm.apply",
            json!({"realm": slug, "expected_revision": 0, "spec": spec}),
        );
        let st = b.admin("realm.status", json!({"realm": slug}));
        st["realm_id"].as_str().expect("realm_id").to_owned()
    };
    Realms {
        ctl: id("ctl"),
        trig: id("trig"),
        view: id("view"),
        link: id("link"),
        stage: id("stage"),
        heads: id("heads"),
    }
}

/// Polls `f` every 250 ms for up to 30 s until it gives `(true, _)`; panics with the last value.
fn wait_until<T: Debug>(what: &str, mut f: impl FnMut() -> (bool, T)) -> T {
    let start = Instant::now();
    loop {
        let (done, seen) = f();
        if done {
            return seen;
        }
        assert!(
            start.elapsed() < WITHIN,
            "{what}: not within {WITHIN:?}; last seen {seen:?}"
        );
        std::thread::sleep(POLL);
    }
}

/// `health`'s entry for `id`: `(state, warning codes, journal_head_ok)`.
fn realm_health(b: &mut impl DemoBox, id: &str) -> (String, BTreeSet<String>, Value) {
    let h = b.admin("health", json!({}));
    let r = h["realms"]
        .as_array()
        .expect("realms")
        .iter()
        .find(|r| r["realm_id"] == id)
        .unwrap_or_else(|| panic!("health does not list {id}: {h}"))
        .clone();
    (
        r["state"].as_str().expect("state").to_owned(),
        codes(&r["warnings"]),
        r["journal_head_ok"].clone(),
    )
}

fn codes(warnings: &Value) -> BTreeSet<String> {
    warnings
        .as_array()
        .expect("warnings")
        .iter()
        .map(|w| w["code"].as_str().expect("code").to_owned())
        .collect()
}

fn journal(b: &impl DemoBox, id: &str) -> Vec<Value> {
    let bytes = b
        .read(&format!("{LIB}/journal/{id}.jsonl"))
        .unwrap_or_else(|| panic!("no journal for {id}"));
    bytes
        .split(|c| *c == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| {
            assert_line_valid(JournalKind::Realm, l);
            serde_json::from_slice(l).expect("journal line")
        })
        .collect()
}

fn count(lines: &[Value], event: &str) -> usize {
    lines.iter().filter(|l| l["event"] == event).count()
}

/// `trig`'s staged row is still there and the planted trigger never fired, so
/// `admin` refused the store before writing anything. Read from a copy of the files.
fn trigger_never_fired(b: &impl DemoBox, trig: &str) {
    let dir = std::env::temp_dir().join(format!("nbm-trig-{}-{trig}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let db = dir.join("store.sqlite");
    let main = b
        .read(&format!("{LIB}/data/realms/{trig}.sqlite"))
        .expect("trig store");
    std::fs::write(&db, main).expect("copy store");
    if let Some(wal) = b.read(&format!("{LIB}/data/realms/{trig}.sqlite-wal")) {
        std::fs::write(dir.join("store.sqlite-wal"), wal).expect("copy wal");
    }
    let conn = rusqlite::Connection::open(&db).expect("open the copy");
    let one = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).expect(sql) };
    let staged = one("SELECT count(*) FROM journal_outbox");
    let fired = one("SELECT count(*) FROM audit WHERE event = 'containment.trigger_fired'");
    // The trigger is live: a delete on the copy fires it, so "never fired" means something.
    conn.execute("DELETE FROM journal_outbox", [])
        .expect("delete on the copy");
    let fires = one("SELECT count(*) FROM audit WHERE event = 'containment.trigger_fired'");
    drop(conn);
    std::fs::remove_dir_all(&dir).expect("remove the copy");
    assert!(staged >= 1, "trig's staged row was flushed");
    assert_eq!(fired, 0, "the planted trigger fired");
    assert_eq!(
        fires, 1,
        "the planted trigger is not live, so the check proves nothing"
    );
}

/// Steps 3, 4, 6 and 7, asserted live and again after the restart.
fn defeated_state(
    b: &mut impl DemoBox,
    r: &Realms,
    base: &BTreeMap<String, BTreeSet<String>>,
    heads_warn: &BTreeSet<String>,
    files: &[(String, Option<Vec<u8>>)],
) {
    for id in [&r.trig, &r.view, &r.link] {
        let (state, warn, _) = wait_until(&format!("{id} awaiting_finalise"), || {
            let seen = realm_health(b, id);
            (
                seen.0 == "awaiting_finalise" && seen.1.contains("store_schema_tampered"),
                seen,
            )
        });
        assert_eq!(state, "awaiting_finalise");
        assert!(warn.contains("store_schema_tampered"), "{id}: {warn:?}");
    }
    trigger_never_fired(b, &r.trig);
    let marker = format!("{LIB}/data/outbox-pending/{}", r.heads);
    wait_until("heads marker gone", || {
        let m = b.read(&marker);
        (m.is_none(), m)
    });
    // A journal head the witness never recorded can't tell the live store from an older
    // copy: the realm waits for finalise, with nothing rewritten and no tamper warning.
    let (state, warn, head_ok) = realm_health(b, &r.heads);
    assert_eq!(state, "awaiting_finalise", "heads");
    assert_eq!(head_ok, json!(true), "heads journal_head_ok");
    assert_eq!(&warn, heads_warn, "heads warnings");
    for (rel, bytes) in files {
        assert_eq!(&b.read(rel), bytes, "{rel} changed");
    }
    let (state, warn, _) = realm_health(b, &r.ctl);
    assert_eq!(state, "ready", "ctl");
    assert_eq!(&warn, &base[&r.ctl], "ctl warnings");
}

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn assert_consecutive(lines: &[Value]) {
    for (i, l) in lines.iter().enumerate() {
        assert_eq!(l["seq"], json!(i + 1), "seq runs consecutively: {l}");
    }
}

/// Runs `stage-forged` on `id` and returns the journal lines `admin` wrote for it, after
/// checking that their `seq` continues the file's own head (R42: no false gap, whatever the
/// store's `meta` claims) and that `at` is `admin`'s clock.
fn stage_forged_rows(b: &mut impl DemoBox, id: &str) -> Vec<Value> {
    let before = journal(b, id);
    let out = b.demo("stage-forged", &format!("realm={id}"));
    assert_eq!(out["ok"], true, "front can stage rows (spec §2.7): {out}");
    // The line is appended mid-commit: the commit's intent stays until the store and witness
    // are written, and health reports `intent_open` until then. So the flush is done only
    // when the line is there and the intent is gone; a stuck intent still fails here.
    let intent = format!("{LIB}/witness/{id}.intent");
    let lines = wait_until(
        &format!("{id}'s journal.refused line, intent closed"),
        || {
            let lines = journal(b, id);
            let refused = count(&lines, "journal.refused") > count(&before, "journal.refused");
            let open = b.exists(&intent);
            (refused && !open, (open, lines))
        },
    )
    .1;
    assert_consecutive(&lines);
    let new = lines[before.len()..].to_vec();
    assert_eq!(new[0]["seq"], json!(before.len() + 1), "{new:?}");
    for l in &new {
        assert!(
            (l["at"].as_i64().unwrap() - now()).abs() <= 300,
            "admin's clock: {l}"
        );
    }
    assert_eq!(
        count(&lines, "realm.applied"),
        count(&before, "realm.applied")
    );
    for e in ["journal.rejected", "snapshot.taken"] {
        assert_eq!(count(&new, e), 0, "{e} was journaled: {new:?}");
    }
    new
}

/// Step 5 (spec §18.4): the three `admin`-only events and the row with forged journal fields
/// become one `journal.refused` line; the `front` event with a forged time and actor is
/// journaled with `admin`'s own `seq` and time, its claims only in `details.claimed`.
fn forged_rows_handled(b: &mut impl DemoBox, r: &Realms, base: &BTreeSet<String>) {
    let new = stage_forged_rows(b, &r.stage);
    assert_eq!(
        new.len(),
        2,
        "one accepted front line and one refusal: {new:?}"
    );
    let refused = new
        .iter()
        .find(|l| l["event"] == "journal.refused")
        .unwrap();
    assert_eq!(refused["origin"], "admin");
    assert_eq!(
        refused["subject"],
        json!({"count": 4, "reasons": {"admin_only_event": 3, "bad_shape": 1}})
    );
    let front = new.iter().find(|l| l["event"] == "user.disabled").unwrap();
    assert_eq!(front["origin"], "front", "{front}");
    assert_eq!(front["actor"], json!({"kind": "front"}), "{front}");
    assert_eq!(
        front["details"],
        json!({"claimed": {"at": 1, "actor": {"kind": "user", "id": "01jf00000000000000000000a7"}}}),
        "the forged claims are kept only as claimed detail: {front}"
    );
    let (state, warn, _) = realm_health(b, &r.stage);
    assert_eq!(state, "ready", "stage");
    let mut expect = base.clone();
    expect.insert("journal_refused".to_owned());
    assert_eq!(warn, expect, "stage warnings");
}

/// The whole scenario.
pub fn plants_are_defeated(b: &mut impl DemoBox, r: &Realms) {
    let files: Vec<(String, Option<Vec<u8>>)> = [
        format!("{LIB}/config/{}.json", r.heads),
        format!("{LIB}/config/registry.json"),
    ]
    .into_iter()
    .map(|rel| {
        let bytes = b.read(&rel);
        assert!(bytes.is_some(), "{rel} is missing before the plants");
        (rel, bytes)
    })
    .collect();
    let base: BTreeMap<String, BTreeSet<String>> =
        [&r.ctl, &r.trig, &r.view, &r.link, &r.stage, &r.heads]
            .into_iter()
            .map(|id| (id.clone(), realm_health(b, id).1))
            .collect();
    // Every fresh realm has no admin; nothing else may be warned about before the plants.
    for (id, codes) in &base {
        let expect: BTreeSet<String> = ["no_signable_admin".to_owned()].into();
        assert_eq!(codes, &expect, "{id}'s warnings before the plants");
    }
    for (action, query) in [
        ("plant-trigger", format!("realm={}", r.trig)),
        ("plant-view", format!("realm={}", r.view)),
        ("forge-heads", format!("realm={}", r.heads)),
    ] {
        let out = b.demo(action, &query);
        assert_eq!(out["ok"], true, "front can {action} (spec §2.7): {out}");
    }
    b.symlink_store(&r.link, &r.ctl);
    let out = b.demo("unknown-store", "");
    assert_eq!(out["ok"], true, "{out}");
    let u = out["detail"]["realm_id"]
        .as_str()
        .expect("realm_id")
        .to_owned();

    defeated_state(b, r, &base, &base[&r.heads], &files);
    forged_rows_handled(b, r, &base[&r.stage]);

    b.restart_admin();
    let h = b.admin("health", json!({}));
    let unknown = h["warnings"].as_array().expect("warnings").iter().any(|w| {
        w["code"] == "unknown_store"
            && w["message"]
                .as_str()
                .unwrap()
                .contains(&format!("{u}.sqlite"))
    });
    assert!(unknown, "no unknown_store warning for {u}: {h}");
    let list = b.admin("realm.list", json!({}));
    assert!(
        !list.to_string().contains(&u),
        "realm.list names {u}: {list}"
    );
    defeated_state(b, r, &base, &base[&r.heads], &files);
}
