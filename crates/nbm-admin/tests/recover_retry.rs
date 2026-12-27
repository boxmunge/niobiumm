#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Recovery that can't finish yet (spec §10): the intent stays, the realm keeps
//! its derived state with `intent_open`, mutating ops are refused with `conflict`, and a
//! retry through `recover_realm` finishes it. Only tampering means `awaiting_finalise`.
mod common;
use common::apply::*;
use common::crash::{arm, assert_consistent, copy_root, disarm, restart, SERIAL};
use common::{outcome_name, rid, Env};
use nbm_admin::ctx::{RealmTable, SignerHandle};
use nbm_admin::locks::RealmLocks;
use nbm_admin::paths::Paths;
use nbm_admin::state::{inspect, RealmState};
use nbm_admin::{dispatch, recover_all, recover_realm, Ctx};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// Runs `op` on the live root with `point` armed and returns the copy taken there.
async fn crash_copy(l: &Live, point: &'static str, op: &str, a: Value) -> Env {
    let copy = Env::new();
    let fired = arm(point, &l.env, &copy);
    ok(op, &l.admin.call(op, a).await);
    disarm();
    assert!(fired.load(Ordering::SeqCst), "{point} was not reached");
    copy
}

/// A context on `env` as admin builds it, without the socket (so the test controls when
/// recovery runs relative to the signer).
async fn ctx_for(env: &Env) -> Ctx {
    let paths = Paths::new(env.root.clone());
    Ctx {
        config_lock: tokio::sync::Mutex::new(()),
        signer: SignerHandle::connect(paths.clone(), env.uid, Duration::from_secs(5))
            .await
            .unwrap(),
        realms: RealmTable::load(&paths).unwrap(),
        paths,
        clock: Arc::new(nbm_types::SystemClock),
        locks: RealmLocks::default(),
        pool: nbm_store::Pool::new(),
        starting: Default::default(),
        parked: Default::default(),
        finalising: Default::default(),
        exports: Default::default(),
    }
}

async fn call(ctx: &Ctx, op: &str, args: Value) -> Value {
    let line = common::req(op, args).to_string();
    let req = nbm_admin::envelope::parse_request(line.as_bytes()).unwrap();
    dispatch(ctx, req).await
}

fn state(env: &Env, id: &str) -> RealmState {
    inspect(&Paths::new(env.root.clone()), &rid(id), false, common::NOW).state
}

#[tokio::test]
async fn signer_down_leaves_intent_open_until_a_retry_finishes_it() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let copy = crash_copy(
        &l,
        "keys_rotate.config",
        "keys.rotate",
        json!({"realm": "shop"}),
    )
    .await;
    let (_signer, rt) = copy.start_killable_signer().await;
    let ctx = ctx_for(&copy).await;
    rt.shutdown_background();
    let report = recover_all(&ctx).await.unwrap();
    let got: Vec<_> = report
        .recovered
        .iter()
        .map(|(i, op, o)| (i.to_string(), op.clone(), outcome_name(o)))
        .collect();
    assert_eq!(got, vec![(id.clone(), "keys.rotate".into(), "unresolved")]);
    assert!(copy.lib(&format!("witness/{id}.intent")).exists());
    assert!(
        copy.lib(&format!("witness/{id}.gen")).exists(),
        "gen renamed"
    );
    assert_eq!(state(&copy, &id), RealmState::Ready);
    let h = call(&ctx, "health", json!({})).await;
    let shop = &h["result"]["realms"][0];
    assert!(
        shop["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["code"] == "intent_open"),
        "{h}"
    );
    for (op, args) in [
        ("keys.rotate", json!({"realm": "shop"})),
        ("realm.prune", json!({"realm": "shop"})),
        ("realm.apply", args("shop", 1, shop_spec(), None)),
    ] {
        let r = call(&ctx, op, args).await;
        assert_eq!(
            refused(&r),
            ("conflict".into(), Some("/args/realm".into())),
            "{op}: {r}"
        );
        assert!(r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("retried automatically"));
    }
    // The signer is back: the retry finishes the rotation, and ops work again.
    let _signer = copy.start_signer().await;
    let (op, out) = recover_realm(&ctx, rid(&id)).await.unwrap();
    assert_eq!(
        (op.as_str(), outcome_name(&out)),
        ("keys.rotate", "rolled_forward")
    );
    assert_consistent(&copy, &id);
    assert!(recover_realm(&ctx, rid(&id)).await.is_none());
    ok(
        "keys.rotate",
        &call(&ctx, "keys.rotate", json!({"realm": "shop"})).await,
    );
}

/// A creation discard whose clean-up can't delete a file keeps its intent; the retry ends it.
#[tokio::test]
async fn incomplete_creation_clean_up_is_retried() {
    use std::os::unix::fs::PermissionsExt;
    let _g = SERIAL.lock().await;
    let l = live().await;
    let copy = crash_copy(
        &l,
        "create.store",
        "realm.apply",
        args("shop", 0, shop_spec(), Some("shop")),
    )
    .await;
    let id = std::fs::read_dir(copy.lib("witness"))
        .unwrap()
        .find_map(|e| {
            let n = e.unwrap().file_name().to_string_lossy().into_owned();
            n.strip_suffix(".intent").map(str::to_owned)
        })
        .unwrap();
    let config = copy.lib("config");
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o555)).unwrap();
    let b = restart(copy).await;
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        b.admin.recovery,
        vec![(id.clone(), "realm.create".into(), "unresolved".into())]
    );
    assert!(b.env.lib(&format!("witness/{id}.intent")).exists());
    let (_, out) = recover_realm(&b.admin.ctx, rid(&id)).await.unwrap();
    assert_eq!(outcome_name(&out), "discarded");
    assert!(!b.env.lib(&format!("witness/{id}.intent")).exists());
    assert!(!b.env.lib(&format!("config/{id}.json")).exists());
}

/// A store behind its witness is tampering: the realm goes to awaiting finalise, and the
/// guard runs before anything is written (no config, no journal line).
#[tokio::test]
async fn store_behind_witness_refuses_before_writing() {
    refuses_before_writing("UPDATE meta SET journal_head_seq = journal_head_seq - 1").await;
}

/// So is a store head ahead of the witness that the interrupted operation didn't write.
#[tokio::test]
async fn store_head_neither_witness_nor_intent_refuses_before_writing() {
    refuses_before_writing("UPDATE meta SET journal_head_seq = journal_head_seq + 1000").await;
}

async fn refuses_before_writing(forge: &str) {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut spec = shop_spec();
    spec["display_name"] = json!("Shop 2");
    let copy = crash_copy(
        &l,
        "commit.intent_written",
        "realm.apply",
        args("shop", 1, spec, None),
    )
    .await;
    let before = Env::new();
    copy_root(&copy, &before);
    let c = rusqlite::Connection::open(copy.store_path(&id)).unwrap();
    c.execute(forge, []).unwrap();
    drop(c);
    let b = restart(copy).await;
    assert_eq!(
        b.admin.recovery,
        vec![(id.clone(), "realm.apply".into(), "refused".into())]
    );
    assert_eq!(
        std::fs::read(b.env.journal_path(&id)).unwrap(),
        std::fs::read(before.journal_path(&id)).unwrap()
    );
    assert_eq!(
        std::fs::read(b.env.lib(&format!("config/{id}.json"))).unwrap(),
        std::fs::read(before.lib(&format!("config/{id}.json"))).unwrap()
    );
    assert!(!b.env.lib(&format!("witness/{id}.gen")).exists());
    assert_eq!(state(&b.env, &id), RealmState::AwaitingFinalise);
}
