#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! Real process aborts: for every crash point `admin` defines (and the journal commit's), the
//! scripted op runs with `NBM_FAULT` set, admin aborts, a clean restart recovers (a
//! restore.finalise with the follow-up call the contract asks for), and the root matches an
//! uninterrupted run in a fresh root (random ids, keys and times aside).
mod support;
use nbm_journal::fault::COMMIT_POINTS;
use nbm_testkit::view::{assert_root_consistent, normalise, root_view};
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use std::os::unix::process::ExitStatusExt;
use std::sync::Mutex;
use std::time::Duration;
use support::*;

type Script = fn(&mut Harness) -> (&'static str, Value);

struct Scenario {
    /// Prepares the root with admin running clean, and returns the op to crash in.
    setup: Script,
    /// Runs with admin stopped, after `setup` and before the op, in every run (a restore
    /// puts a store file in place).
    stopped: Option<fn(&Harness)>,
    points: Vec<&'static str>,
    /// Points where recovery discards the op (the realm is as before it).
    discarded: &'static [&'static str],
    /// Points after which the op waits, parked, for its next call, which finishes it.
    resumed: &'static [&'static str],
}

fn shop(h: &Harness) -> (String, String) {
    let r = h.admin(
        "realm.apply",
        apply_args("shop", 0, spec("shop", "shop.example.com"), Some("shop")),
    );
    (
        r["realm_id"].as_str().unwrap().to_owned(),
        r["secret"]["client_id"].as_str().unwrap().to_owned(),
    )
}

fn brand(logo: &str) -> Value {
    json!({"logo": {"sha256": logo, "alt": "Shop"}, "font": "system-serif"})
}

fn create(_: &mut Harness) -> (&'static str, Value) {
    (
        "realm.apply",
        apply_args("shop", 0, spec("shop", "shop.example.com"), Some("shop")),
    )
}

/// The second apply names a new logo, so the clean-up deletes the first.
fn apply(h: &mut Harness) -> (&'static str, Value) {
    shop(h);
    let a = put_asset(h, "shop", 1);
    let mut s = spec("shop", "shop.example.com");
    s["brand"] = brand(&a);
    h.admin("realm.apply", apply_args("shop", 1, s.clone(), None));
    let b = put_asset(h, "shop", 2);
    s["brand"] = brand(&b);
    s["roles"] = json!(["admin", "member", "editor"]);
    ("realm.apply", apply_args("shop", 2, s, None))
}

fn prune(h: &mut Harness) -> (&'static str, Value) {
    let (id, cid) = shop(h);
    let mut s = spec("shop", "shop.example.com");
    s["roles"] = json!(["admin", "member", "editor"]);
    h.admin("realm.apply", apply_args("shop", 1, s, None));
    seed_families(h, &id, &cid);
    seed_roles(h, &id, &["editor", "member"]);
    let retire = json!({"auth_host": "auth.example.com", "display_name": "shop", "retire_roles": ["editor"]});
    h.admin("realm.apply", apply_args("shop", 2, retire, None));
    ("realm.prune", json!({"realm": "shop"}))
}

/// Refresh families in the store make `lines_from_effects` produce its journal lines.
fn client_rotate(h: &mut Harness) -> (&'static str, Value) {
    let (id, cid) = shop(h);
    seed_families(h, &id, &cid);
    (
        "client.rotate",
        json!({"realm": "shop", "label": "shop", "revoke_previous": false, "revoke_families": true}),
    )
}

fn keys_rotate(h: &mut Harness) -> (&'static str, Value) {
    shop(h);
    ("keys.rotate", json!({"realm": "shop"}))
}

fn tombstone(h: &mut Harness) -> (&'static str, Value) {
    shop(h);
    (
        "realm.tombstone",
        json!({"realm": "shop", "confirm": "shop"}),
    )
}

fn members(h: &Harness) {
    let (id, _) = shop(h);
    seed_members(h, &id);
}

fn member_args(extra: Value) -> Value {
    let mut a = json!({"realm": "shop", "user_id": MEMBER});
    a.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    a
}

fn member_disable(h: &mut Harness) -> (&'static str, Value) {
    members(h);
    ("member.disable", member_args(json!({})))
}

fn member_enable(h: &mut Harness) -> (&'static str, Value) {
    members(h);
    h.admin("member.disable", member_args(json!({})));
    ("member.enable", member_args(json!({})))
}

fn member_reinvite(h: &mut Harness) -> (&'static str, Value) {
    members(h);
    ("member.reinvite", member_args(json!({"ttl_seconds": 600})))
}

fn commit_and(own: &'static str) -> Vec<&'static str> {
    let mut p = vec![own];
    p.extend(COMMIT_POINTS);
    p
}

fn finalise_points(own: &[&'static str]) -> Vec<&'static str> {
    let mut p = own.to_vec();
    p.extend(COMMIT_POINTS);
    p
}

fn scenarios() -> Vec<Scenario> {
    let mut rotate: Vec<&'static str> = vec![
        "client_rotate.intent",
        "client_rotate.config",
        "client_rotate.commit",
    ];
    rotate.extend(COMMIT_POINTS);
    vec![
        Scenario {
            setup: create,
            stopped: None,
            points: vec![
                "create.intent",
                "create.keys",
                "create.config",
                "create.store",
                "create.instance_journal",
                "create.realm_journal",
                "admin.before_reply",
            ],
            discarded: &[
                "create.intent",
                "create.keys",
                "create.config",
                "create.store",
            ],
            resumed: &[],
        },
        Scenario {
            setup: apply,
            stopped: None,
            points: vec![
                "apply.config_written",
                "apply.committed",
                "apply.assets_collected",
            ],
            discarded: &[],
            resumed: &[],
        },
        Scenario {
            setup: prune,
            stopped: None,
            points: vec!["prune.intent", "prune.config", "prune.commit"],
            discarded: &[],
            resumed: &[],
        },
        Scenario {
            setup: client_rotate,
            stopped: None,
            points: rotate,
            discarded: &[],
            resumed: &[],
        },
        Scenario {
            setup: keys_rotate,
            stopped: None,
            points: vec![
                "keys_rotate.intent",
                "keys_rotate.config",
                "keys_rotate.signer",
                "keys_rotate.commit",
            ],
            discarded: &["keys_rotate.intent"],
            resumed: &[],
        },
        Scenario {
            setup: tombstone,
            stopped: None,
            points: vec![
                "tombstone.intent",
                "tombstone.cut_off",
                "tombstone.commit",
                "tombstone.config",
                "tombstone.signer",
            ],
            discarded: &["tombstone.intent"],
            resumed: &["tombstone.cut_off"],
        },
        Scenario {
            setup: member_disable,
            stopped: None,
            points: commit_and("member_disable.commit"),
            discarded: &[],
            resumed: &[],
        },
        Scenario {
            setup: member_enable,
            stopped: None,
            points: commit_and("member_enable.commit"),
            discarded: &[],
            resumed: &[],
        },
        Scenario {
            setup: member_reinvite,
            stopped: None,
            points: commit_and("member_reinvite.commit"),
            discarded: &[],
            resumed: &[],
        },
        Scenario {
            setup: export_snapshot,
            stopped: None,
            points: commit_and("export_snapshot.copied"),
            discarded: &["export_snapshot.copied"],
            resumed: &[],
        },
        Scenario {
            setup: finalise_setup,
            stopped: Some(place_old_snapshot),
            points: finalise_points(&[
                "finalise.intent",
                "finalise.migrated",
                "finalise.replayed",
                "finalise.keys_listed",
                "finalise.keys_made",
                "finalise.keys_set",
                "finalise.anchored",
                "finalise.sealing",
                "finalise.sealed",
                "finalise.gen_written",
            ]),
            discarded: &[],
            resumed: &[],
        },
        Scenario {
            setup: finalise_gap_setup,
            stopped: Some(place_raw_copy),
            points: finalise_points(&[
                "finalise.anchor_tmp",
                "finalise.anchor_aside",
                "finalise.anchor_swapped",
                "finalise.anchored",
            ]),
            discarded: &[],
            resumed: &[],
        },
    ]
}

fn export_snapshot(h: &mut Harness) -> (&'static str, Value) {
    shop(h);
    ("export.snapshot", json!({"realm": "shop"}))
}

/// The restore scenarios: `shop` with members, a snapshot (its name in `snap`), then the
/// op's own change. With `raw`, a raw copy of the store (in `raw`) is taken before it, from
/// a stopped admin with its WAL folded in.
fn restore_setup(h: &mut Harness, raw: bool) {
    let (id, _) = shop(h);
    seed_members(h, &id);
    std::fs::write(h.path("realm_id"), &id).unwrap();
    let snap = h.admin("export.snapshot", json!({"realm": "shop"}));
    std::fs::write(h.path("snap"), snap["file"].as_str().unwrap()).unwrap();
    if raw {
        h.kill(Role::Admin);
        let store = h.lib(&format!("data/realms/{id}.sqlite"));
        let dst = h.path("raw");
        std::fs::copy(&store, &dst).unwrap();
        let wal = store.with_extension("sqlite-wal");
        if wal.exists() {
            std::fs::copy(&wal, dst.with_extension("sqlite-wal")).unwrap();
        }
        rusqlite::Connection::open(&dst)
            .unwrap()
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        h.spawn(Role::Admin, &[]);
    }
    h.admin("member.disable", member_args(json!({})));
}

/// Puts `copy` in place of the realm's store, `-wal` and `-shm` removed.
fn place(h: &Harness, copy: &std::path::Path) {
    let id = std::fs::read_to_string(h.path("realm_id")).unwrap();
    let store = h.lib(&format!("data/realms/{id}.sqlite"));
    for ext in ["sqlite-wal", "sqlite-shm"] {
        let _ = std::fs::remove_file(store.with_extension(ext));
    }
    std::fs::copy(copy, &store).unwrap();
}

fn finalise_setup(h: &mut Harness) -> (&'static str, Value) {
    restore_setup(h, false);
    ("restore.finalise", json!({"realm": "shop"}))
}

/// The snapshot as an older release wrote it, so the migration step has work to do.
fn place_old_snapshot(h: &Harness) {
    let name = std::fs::read_to_string(h.path("snap")).unwrap();
    let snap = h.lib(&format!("export/{name}"));
    nbm_testkit::seed::downgrade_to_v1(&snap);
    place(h, &snap);
}

fn finalise_gap_setup(h: &mut Harness) -> (&'static str, Value) {
    restore_setup(h, true);
    (
        "restore.finalise",
        json!({"realm": "shop", "accept_journal_gap": true}),
    )
}

fn place_raw_copy(h: &Harness) {
    place(h, &h.path("raw"));
}

fn fresh() -> Harness {
    Harness::start(BIN, &[Role::Signer, Role::Admin])
}

/// The root after the scenario's op ran with no fault and admin was restarted once.
fn uninterrupted(s: &Scenario) -> Value {
    let mut h = fresh();
    let (op, args) = (s.setup)(&mut h);
    h.kill(Role::Admin);
    if let Some(stopped) = s.stopped {
        stopped(&h);
    }
    h.spawn(Role::Admin, &[]);
    h.admin(op, args);
    h.restart(Role::Admin);
    h.kill(Role::Admin);
    assert_root_consistent(&h.root);
    normalise(&root_view(&h.root))
}

fn crash_and_recover(s: &Scenario, point: &str, reference: &Value) {
    let mut h = fresh();
    let (op, args) = (s.setup)(&mut h);
    h.kill(Role::Admin);
    if let Some(stopped) = s.stopped {
        stopped(&h);
    }
    let before = normalise(&root_view(&h.root));
    h.spawn_armed(Role::Admin, point);
    assert!(
        h.admin_raw(op, args.clone()).is_err(),
        "{point}: {op} got a reply instead of an abort"
    );
    let status = h.wait_exit(Role::Admin, Duration::from_secs(20));
    assert_eq!(
        status.signal(),
        Some(6),
        "{point}: admin did not abort: {status}"
    );

    h.spawn(Role::Admin, &[]);
    if op == "restore.finalise" {
        // Start-up leaves a cut-short finalise open for its next call.
        let id = std::fs::read_to_string(h.path("realm_id")).unwrap();
        assert_eq!(
            nbm_testkit::view::realm_view(&h.root, &id)["intent"],
            true,
            "{point}: start-up must leave the finalise for its next call"
        );
        h.admin(op, args.clone());
        h.restart(Role::Admin);
    } else if s.resumed.contains(&point) {
        h.admin(op, args.clone());
        h.restart(Role::Admin);
    }
    assert_root_consistent(&h.root);
    let after = normalise(&root_view(&h.root));
    if s.discarded.contains(&point) {
        assert_eq!(
            after, before,
            "{point}: a discarded op must leave the root as it was"
        );
        // The control plane's retry of the op then gives the uninterrupted result.
        h.admin(op, args);
        h.restart(Role::Admin);
        h.kill(Role::Admin);
        assert_root_consistent(&h.root);
        assert_eq!(
            normalise(&root_view(&h.root)),
            *reference,
            "{point}: retry differs"
        );
    } else {
        h.kill(Role::Admin);
        assert_eq!(
            after, *reference,
            "{point}: recovery differs from the uninterrupted run"
        );
    }
}

/// Runs `f` over `items` on `workers` threads.
fn par<T: Sync, R: Send>(items: &[T], workers: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = Mutex::new(0usize);
    let out: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::new());
    std::thread::scope(|sc| {
        for _ in 0..workers {
            sc.spawn(|| loop {
                let i = {
                    let mut n = next.lock().unwrap();
                    let i = *n;
                    *n += 1;
                    i
                };
                let Some(item) = items.get(i) else { return };
                let r = f(item);
                out.lock().unwrap().push((i, r));
            });
        }
    });
    let mut v = out.into_inner().unwrap();
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, r)| r).collect()
}

#[test]
fn every_fault_point_has_a_scenario() {
    let mut covered: Vec<&str> = scenarios().iter().flat_map(|s| s.points.clone()).collect();
    covered.sort_unstable();
    for p in nbm_admin::FAULT_POINTS.iter().chain(COMMIT_POINTS) {
        assert!(
            covered.binary_search(p).is_ok(),
            "no scenario crashes at {p}"
        );
    }
}

#[test]
fn every_fault_point_recovers_to_uninterrupted_result() {
    let mut all = scenarios();
    // `FAULT_POINT_FILTER=<substring>` runs only the points whose name contains it.
    if let Ok(f) = std::env::var("FAULT_POINT_FILTER") {
        for s in &mut all {
            s.points.retain(|p| p.contains(&f));
        }
        all.retain(|s| !s.points.is_empty());
    }
    let refs = par(&all, 3, uninterrupted);
    let cases: Vec<(usize, &str)> = all
        .iter()
        .enumerate()
        .flat_map(|(i, s)| s.points.iter().map(move |p| (i, *p)))
        .collect();
    par(&cases, 4, |(i, point)| {
        crash_and_recover(&all[*i], point, &refs[*i])
    });
}
