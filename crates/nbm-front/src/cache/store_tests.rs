#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::*;
use crate::cache::fixtures::create_store;
use crate::cache::fixtures::{realm, REALM_A, REALM_B};
use crate::cache::restore::NotReadyState;
use nbm_store::witness::{witness_gen_path, write_gen, write_head};
use nbm_store::{Head, STORE_SCHEMA};
use std::fs;

const AWAITING: Opened = Opened::NotReady(NotReadyState::AwaitingFinalise);

const GEN: [u8; 32] = [0x5a; 32];

struct Env {
    _root: tempfile::TempDir,
    paths: Paths,
    stores: RealmStores,
    cap: crate::log::Captured,
    id: RealmId,
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}

fn put_gen(paths: &Paths, id: &RealmId, gen: [u8; 32]) {
    write_gen(&paths.witness_dir(), id, gen).unwrap();
}

fn put_head(paths: &Paths, id: &RealmId, seq: u64) {
    // A fresh store's head has a zero hash; the witness matches it at seq 0.
    write_head(&paths.witness_dir(), id, Head { seq, hash: [0; 32] }).unwrap();
}

fn env_idle(idle: Duration, with_gen: bool) -> Env {
    let root = tempfile::tempdir().unwrap();
    let canon = root.path().canonicalize().unwrap();
    let paths = Paths::new(canon);
    fs::create_dir_all(paths.stores_dir()).unwrap();
    fs::create_dir_all(paths.witness_dir()).unwrap();
    let id = realm(REALM_A);
    create_store(&paths.store(&id), &id, GEN).unwrap();
    if with_gen {
        put_gen(&paths, &id, GEN);
    }
    let (log, cap) = Logger::capture();
    let stores = RealmStores::new(paths.clone(), Pool::new(), log, idle).unwrap();
    Env {
        _root: root,
        paths,
        stores,
        cap,
        id,
    }
}

fn env(with_gen: bool) -> Env {
    env_idle(Duration::from_secs(300), with_gen)
}

impl Env {
    fn state(&self, rt: &tokio::runtime::Runtime) -> Opened {
        rt.block_on(self.stores.get(&self.id)).unwrap().1
    }

    fn failures(&self) -> Vec<String> {
        self.cap
            .lines()
            .iter()
            .filter(|l| l["event"] == "restore_check_failed")
            .map(|l| l["msg"].as_str().unwrap().to_owned())
            .collect()
    }
}

#[test]
fn fresh_store_ready() {
    let rt = rt();
    let e = env(true);
    let (store, opened) = rt.block_on(e.stores.get(&e.id)).unwrap();
    let Opened::Ready {
        restore_epoch,
        rate_salt,
    } = opened
    else {
        panic!("not ready: {opened:?}")
    };
    assert_eq!(restore_epoch, None);
    assert_ne!(rate_salt, [0; 32]);
    let seq: i64 = rt
        .block_on(store.read(|tx| {
            tx.query_row("SELECT journal_head_seq FROM meta", [], |r| r.get(0))
                .map_err(|e| StoreError::Tampered(e.to_string()))
        }))
        .unwrap();
    assert_eq!(seq, 0);
    rt.block_on(store.write(|tx| {
        tx.execute("UPDATE meta SET restore_epoch = 9", [])
            .map_err(|e| StoreError::Tampered(e.to_string()))
    }))
    .unwrap();
    assert!(e.failures().is_empty());
}

#[test]
fn missing_gen_awaiting() {
    let rt = rt();
    let e = env(false);
    assert_eq!(e.state(&rt), AWAITING);
    let (store, _) = rt.block_on(e.stores.get(&e.id)).unwrap();
    let refused = rt.block_on(store.read(|_| Ok(()))).unwrap_err();
    assert_eq!(refused.code, nbm_types::ErrorCode::RealmNotReady);
    let f = e.failures();
    assert_eq!(f.len(), 1, "logged once per stamp pair: {f:?}");
    assert!(f[0].contains("witness_missing"), "{f:?}");
}

#[test]
fn gen_mismatch_awaiting() {
    let rt = rt();
    let e = env(false);
    put_gen(&e.paths, &e.id, [0x11; 32]);
    assert_eq!(e.state(&rt), AWAITING);
    assert!(e.failures()[0].contains("generation_mismatch"));
}

#[test]
fn head_behind_awaiting() {
    let rt = rt();
    let e = env(true);
    put_head(&e.paths, &e.id, 1);
    assert_eq!(e.state(&rt), AWAITING);
    assert!(e.failures()[0].contains("head_behind"));
}

#[test]
fn missing_head_counts_as_zero() {
    let rt = rt();
    let e = env(true);
    let after = e.state(&rt);
    assert!(after.is_ready(), "{after:?} {:?}", e.failures());
    put_head(&e.paths, &e.id, 0);
    let after = e.state(&rt);
    assert!(after.is_ready(), "{after:?} {:?}", e.failures());
}

#[test]
fn schema_too_new_store_too_new() {
    let rt = rt();
    let e = env(true);
    let conn = nbm_testkit::raw_store(e.paths.store(&e.id)).unwrap();
    conn.execute(
        "UPDATE meta SET store_schema = ?1",
        [i64::from(STORE_SCHEMA) + 1],
    )
    .unwrap();
    drop(conn);
    assert_eq!(e.state(&rt), Opened::NotReady(NotReadyState::StoreTooNew));
    assert!(e.failures()[0].contains("store_too_new"));
}

#[test]
fn unmigrated_store_is_not_ready() {
    let rt = rt();
    let e = env(true);
    let conn = nbm_testkit::raw_store(e.paths.store(&e.id)).unwrap();
    conn.execute(
        "UPDATE meta SET store_schema = ?1",
        [i64::from(STORE_SCHEMA) - 1],
    )
    .unwrap();
    drop(conn);
    assert_eq!(e.state(&rt), AWAITING);
    assert!(e.failures()[0].contains("store_not_migrated"));
    // Admin's migration changes the store, not the witness: the verdict must not stick.
    let conn = nbm_testkit::raw_store(e.paths.store(&e.id)).unwrap();
    conn.execute(
        "UPDATE meta SET store_schema = ?1",
        [i64::from(STORE_SCHEMA)],
    )
    .unwrap();
    drop(conn);
    let after = e.state(&rt);
    assert!(after.is_ready(), "{after:?} {:?}", e.failures());
}

#[test]
fn missing_store_awaiting_without_slot() {
    let rt = rt();
    let e = env(true);
    fs::remove_file(e.paths.store(&e.id)).unwrap();
    assert_eq!(e.state(&rt), AWAITING);
    assert_eq!(e.state(&rt), AWAITING);
    assert_eq!(e.stores.slot_count(), 0);
    assert_eq!(e.failures().len(), 1);
    assert!(e.failures()[0].contains("store_missing"));
}

#[test]
fn witness_rename_detected_without_restart() {
    let rt = rt();
    let e = env(true);
    let after = e.state(&rt);
    assert!(after.is_ready(), "{after:?} {:?}", e.failures());
    let gen = witness_gen_path(&e.paths.witness_dir(), &e.id);
    fs::rename(&gen, gen.with_extension("gen.refused-x")).unwrap();
    assert_eq!(e.state(&rt), AWAITING);
    for _ in 0..20 {
        assert_eq!(e.state(&rt), AWAITING);
    }
    assert_eq!(e.failures().len(), 1);
    assert_eq!(e.stores.opens(), 1);
}

#[test]
fn restore_checks_rerun_on_reopen() {
    let rt = rt();
    let e = env_idle(Duration::from_secs(1), true);
    let after = e.state(&rt);
    assert!(after.is_ready(), "{after:?} {:?}", e.failures());
    let closer = {
        let _in_rt = rt.enter();
        e.stores.spawn_idle_closer()
    };
    rt.block_on(async { tokio::time::sleep(Duration::from_millis(2600)).await });
    assert!(!e.stores.is_open(&e.id), "idle connection was closed");
    put_gen(&e.paths, &e.id, [0x22; 32]);
    assert_eq!(e.state(&rt), AWAITING);
    assert_eq!(e.stores.opens(), 2);
    closer.abort();
}

#[test]
fn concurrent_first_requests_open_once() {
    let rt = rt();
    let e = env(true);
    let states: Vec<Opened> = rt.block_on(async {
        let hs: Vec<_> = (0..16)
            .map(|_| {
                let s = e.stores.clone();
                let id = e.id;
                tokio::spawn(async move { s.get(&id).await.unwrap().1 })
            })
            .collect();
        let mut out = Vec::new();
        for h in hs {
            out.push(h.await.unwrap());
        }
        out
    });
    assert!(states.iter().all(Opened::is_ready), "{states:?}");
    assert_eq!(e.stores.opens(), 1);
}

#[test]
fn symlinked_witness_awaiting() {
    let rt = rt();
    let e = env(true);
    let after = e.state(&rt);
    assert!(after.is_ready(), "{after:?} {:?}", e.failures());
    let gen = witness_gen_path(&e.paths.witness_dir(), &e.id);
    let real = e.paths.witness_dir().join("elsewhere");
    fs::rename(&gen, &real).unwrap();
    std::os::unix::fs::symlink(&real, &gen).unwrap();
    assert_eq!(e.state(&rt), AWAITING);
    assert!(
        e.failures()[0].contains("witness_unreadable"),
        "{:?}",
        e.failures()
    );
}

#[test]
fn zero_idle_refused() {
    let (log, _) = Logger::capture();
    let paths = Paths::new("/nonexistent".into());
    let err = RealmStores::new(paths, Pool::new(), log, Duration::ZERO)
        .err()
        .unwrap();
    assert_eq!(err.code, nbm_types::ErrorCode::InvalidValue);
}

#[test]
fn busy_realm_does_not_block_another_realm() {
    let rt = rt();
    let e = env(true);
    let b = realm(REALM_B);
    create_store(&e.paths.store(&b), &b, GEN).unwrap();
    put_gen(&e.paths, &b, GEN);
    let (a_store, _) = rt.block_on(e.stores.get(&e.id)).unwrap();
    let (b_store, _) = rt.block_on(e.stores.get(&b)).unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    rt.block_on(async {
        // Realm A's write holds its connection until released.
        let held = a_store.clone();
        let writer = tokio::spawn(async move {
            held.write(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(())
            })
            .await
        });
        while entered_rx.try_recv().is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // More requests than the pool has threads queue on realm A.
        let queued: Vec<_> = (0..8)
            .map(|_| {
                let s = a_store.clone();
                tokio::spawn(async move { s.read(|_| Ok(())).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let other = tokio::time::timeout(Duration::from_secs(5), b_store.read(|_| Ok(7))).await;
        release_tx.send(()).unwrap();
        assert_eq!(other.expect("realm B was blocked by realm A").unwrap(), 7);
        writer.await.unwrap().unwrap();
        for q in queued {
            q.await.unwrap().unwrap();
        }
    });
}

#[test]
fn full_realm_queue_answers_busy_and_spares_other_realms() {
    let rt = rt();
    let e = env(true);
    let b = realm(REALM_B);
    create_store(&e.paths.store(&b), &b, GEN).unwrap();
    put_gen(&e.paths, &b, GEN);
    let (a_store, _) = rt.block_on(e.stores.get(&e.id)).unwrap();
    let (b_store, _) = rt.block_on(e.stores.get(&b)).unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    rt.block_on(async {
        let held = a_store.clone();
        let writer = tokio::spawn(async move {
            held.write(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(())
            })
            .await
        });
        while entered_rx.try_recv().is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // The writer holds one place; fill the rest of realm A's queue.
        let queued: Vec<_> = (1..MAX_WAITERS)
            .map(|_| {
                let s = a_store.clone();
                tokio::spawn(async move { s.read(|_| Ok(())).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let over = tokio::time::timeout(Duration::from_secs(1), a_store.read(|_| Ok(())))
            .await
            .expect("a full queue answers at once");
        assert!(over.unwrap_err().message.contains("is busy"));
        let busy = tokio::time::timeout(Duration::from_secs(1), e.stores.get(&e.id)).await;
        // The verdict is cached, so a get needs no place in the queue.
        assert!(busy.unwrap().is_ok());
        let other = tokio::time::timeout(Duration::from_secs(5), b_store.read(|_| Ok(7))).await;
        release_tx.send(()).unwrap();
        assert_eq!(other.expect("realm B was blocked by realm A").unwrap(), 7);
        writer.await.unwrap().unwrap();
        for q in queued {
            q.await.unwrap().unwrap();
        }
        // Places are given back: the queue takes requests again.
        a_store.read(|_| Ok(())).await.unwrap();
    });
}

#[test]
fn store_read_fault_is_not_cached() {
    use std::os::unix::fs::PermissionsExt;
    let rt = rt();
    let e = env(true);
    let path = e.paths.store(&e.id);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&path).is_ok() {
        // Running with the power to open any file: the fault cannot be made here.
        return;
    }
    let Err(err) = rt.block_on(e.stores.get(&e.id)) else {
        panic!("a read fault was answered with a realm state")
    };
    assert_eq!(err.code, nbm_types::ErrorCode::Internal);
    assert!(!err.message.contains("finalis"));
    assert!(e.failures().is_empty());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(e.state(&rt).is_ready());
}

/// A main file that can't be read steadily beside a `-wal` with frames (a read torn by a
/// checkpoint, for as long as it lasts) is a read fault: refused for a retry and not cached,
/// never taken for a restore.
#[test]
fn unsteady_main_file_beside_frames_is_not_cached() {
    let rt = rt();
    let e = env(true);
    let path = e.paths.store(&e.id);
    let whole = fs::read(&path).unwrap();
    let mut torn = whole.clone();
    torn.iter_mut().skip(4096).for_each(|b| *b = 0xA5);
    fs::write(&path, &torn).unwrap();
    let wal = e.paths.stores_dir().join(format!("{}.sqlite-wal", e.id));
    fs::write(&wal, b"frames").unwrap();
    let Err(err) = rt.block_on(e.stores.get(&e.id)) else {
        panic!("an unsteady read was answered with a realm state")
    };
    assert_eq!(err.code, nbm_types::ErrorCode::Internal);
    assert!(e.failures().is_empty());
    fs::write(&wal, b"").unwrap();
    fs::write(&path, &whole).unwrap();
    assert!(e.state(&rt).is_ready());
}

#[test]
fn a_store_admin_has_not_opened_waits_and_serves_once_admin_has_without_a_restart() {
    let rt = rt();
    let e = env(true);
    let path = e.paths.store(&e.id);
    let side = |s: &str| e.paths.stores_dir().join(format!("{}.sqlite{s}", e.id));
    for s in ["-wal", "-shm"] {
        fs::remove_file(side(s)).unwrap();
    }
    let Err(err) = rt.block_on(e.stores.get(&e.id)) else {
        panic!("a store without its side files was opened")
    };
    assert_eq!(err.code, nbm_types::ErrorCode::Internal);
    assert!(
        err.message.contains("waiting for admin to open the store"),
        "{}",
        err.message
    );
    let warned = e.cap.lines().into_iter().any(|l| {
        l["event"] == "store_waiting"
            && l["level"] == "warn"
            && l["msg"]
                .as_str()
                .unwrap()
                .contains("check that admin is running")
    });
    assert!(warned, "{:?}", e.cap.lines());
    // Front made neither file, so admin can still open both for writing.
    assert!(!side("-wal").exists() && !side("-shm").exists());
    drop(nbm_store::open_store(&path, &e.id, nbm_store::OpenMode::Admin).unwrap());
    assert!(e.state(&rt).is_ready());
}

#[test]
fn a_symlinked_store_beside_frames_is_not_ready_rather_than_unreadable() {
    let rt = rt();
    let e = env(true);
    let path = e.paths.store(&e.id);
    nbm_testkit::raw_store(&path)
        .unwrap()
        .execute_batch("PRAGMA wal_autocheckpoint = 0; INSERT INTO rate_buckets VALUES (randomblob(32), 1, 1);")
        .unwrap();
    let aside = path.with_extension("orig");
    fs::rename(&path, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &path).unwrap();
    assert!(!e.state(&rt).is_ready());
}

/// How long the first read holds the realm's connection: longer than the store queue's
/// short wait, so every request then waiting for a place outlasts it.
const STALL: Duration = Duration::from_millis(120);

/// Gate checks as front serves them: through the source shares, each reading the realm's
/// store, whose first read stalls for [`STALL`] while the rest of the burst arrives.
fn gate_checks(store: &RealmStore) -> axum::Router {
    use crate::mw::source_share::{layer_with, ShareLimits};
    use std::sync::atomic::{AtomicBool, Ordering};
    let (store, stalled) = (store.clone(), Arc::new(AtomicBool::new(false)));
    let check = move || {
        let (store, stalled) = (store.clone(), Arc::clone(&stalled));
        async move {
            let read = store
                .read(move |_| {
                    if !stalled.swap(true, Ordering::Relaxed) {
                        std::thread::sleep(STALL);
                    }
                    Ok(())
                })
                .await;
            read.map_or(axum::http::StatusCode::SERVICE_UNAVAILABLE, |()| {
                axum::http::StatusCode::OK
            })
        }
    };
    axum::Router::new()
        .route("/gate/check", axum::routing::get(check))
        .layer(layer_with(Logger::capture().0, ShareLimits::PRODUCTION))
}
/// `n` gate checks from `ip` at once; the statuses that were not `200`.
async fn check_at_once(app: &axum::Router, ip: &str, n: usize) -> Vec<u16> {
    use tower::ServiceExt;
    let sent: Vec<_> = (0..n)
        .map(|_| {
            let mut req = axum::http::Request::get("/gate/check")
                .body(axum::body::Body::empty())
                .unwrap();
            let ip = crate::mw::request_id::ClientIp(ip.parse().unwrap());
            req.extensions_mut().insert(ip);
            tokio::spawn(app.clone().oneshot(req))
        })
        .collect();
    let mut refused = Vec::new();
    for s in sent {
        let status = s.await.unwrap().unwrap().status().as_u16();
        if status != 200 {
            refused.push(status);
        }
    }
    refused
}

fn stalling_gate() -> (tokio::runtime::Runtime, Env, axum::Router) {
    let rt = rt();
    let e = env(true);
    let (store, _) = rt.block_on(e.stores.get(&e.id)).unwrap();
    let app = gate_checks(&store);
    (rt, e, app)
}

#[test]
fn a_page_of_a_hundred_gated_assets_is_served_while_its_store_stalls() {
    let (rt, _e, app) = stalling_gate();
    assert_eq!(
        rt.block_on(check_at_once(&app, "192.0.2.1", 100)),
        Vec::<u16>::new()
    );
}

#[test]
fn a_page_of_a_hundred_gated_assets_from_one_ipv6_address_is_served_while_its_store_stalls() {
    let (rt, _e, app) = stalling_gate();
    assert_eq!(
        rt.block_on(check_at_once(&app, "2001:db8:5::1", 100)),
        Vec::<u16>::new()
    );
}

#[test]
fn a_page_of_gated_assets_beside_another_busy_source_is_served_and_leaves_newcomers_a_place() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (rt, _e, app) = stalling_gate();
    let done = Arc::new(AtomicBool::new(false));
    rt.block_on(async {
        // Another address keeps its own few checks going all the while.
        let busy: Vec<_> = (0..super::store_queue::SOURCE_PLACES)
            .map(|_| {
                let (app, done) = (app.clone(), Arc::clone(&done));
                tokio::spawn(async move {
                    let mut refused = Vec::new();
                    while !done.load(Ordering::Relaxed) {
                        refused.extend(check_at_once(&app, "192.0.2.2", 1).await);
                    }
                    refused
                })
            })
            .collect();
        let page = tokio::spawn({
            let app = app.clone();
            async move { check_at_once(&app, "192.0.2.1", 100).await }
        });
        tokio::time::sleep(STALL / 4).await;
        // A newcomer finds a place while both are busy.
        assert_eq!(check_at_once(&app, "192.0.2.3", 1).await, Vec::<u16>::new());
        assert_eq!(page.await.unwrap(), Vec::<u16>::new());
        done.store(true, Ordering::Relaxed);
        for b in busy {
            assert_eq!(b.await.unwrap(), Vec::<u16>::new());
        }
    });
}
