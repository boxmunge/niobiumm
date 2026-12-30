#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Start-up recovery of realm creation and tombstoning, whose commit point is the instance
//! journal, and of intents recovery can't resolve (spec §10).
mod common;
use common::apply::*;
use common::crash::{arm, assert_same, copy_root, disarm, restart, view, Restarted, SERIAL};
use common::{rid, Env};
use nbm_journal::{write_intent, Event, IntentRecord, JournalFile, JournalLine, Origin};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::time::Duration;

async fn crash_during(l: &Live, point: &'static str, op: &str, a: Value) -> (Value, Restarted) {
    let copy = Env::new();
    let fired = arm(point, &l.env, &copy);
    let reply = l.admin.call(op, a).await;
    disarm();
    assert!(fired.load(Ordering::SeqCst), "{point} was not reached");
    (reply, restart(copy).await)
}

fn shop_args() -> Value {
    args("shop", 0, shop_spec(), Some("shop"))
}

fn realm_count(list: &Value) -> usize {
    list["result"]["realms"].as_array().unwrap().len()
}

async fn create_discarded(point: &'static str) {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let (reply, b) = crash_during(&l, point, "realm.apply", shop_args()).await;
    let id = ok("realm.apply", &reply)["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        b.admin.recovery,
        vec![(id.clone(), "realm.create".into(), "discarded".into())]
    );
    let v = view(&b.env, &id);
    for k in ["config", "store", "signer_realm"] {
        assert!(v[k].is_null(), "{k} left behind: {v}");
    }
    assert_eq!(v["keys"], json!([]));
    assert_eq!(v["journal"], json!([]));
    assert_eq!(
        (v["gen"].clone(), v["intent"].clone()),
        (json!(false), json!(false))
    );
    assert!(
        !b.env.lib(&format!("keys/{id}")).exists(),
        "realm.drop not called"
    );
    assert_eq!(realm_count(&b.admin.call("realm.list", json!({})).await), 0);
    // The name is free again.
    let again = b.admin.call("realm.apply", shop_args()).await;
    ok("realm.apply", &again);
}

#[tokio::test]
async fn create_discarded_at_intent() {
    create_discarded("create.intent").await;
}

#[tokio::test]
async fn create_discarded_at_keys() {
    create_discarded("create.keys").await;
}

#[tokio::test]
async fn create_discarded_at_config() {
    create_discarded("create.config").await;
}

#[tokio::test]
async fn create_discarded_at_store() {
    create_discarded("create.store").await;
}

async fn create_forward(point: &'static str) {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let (reply, b) = crash_during(&l, point, "realm.apply", shop_args()).await;
    let id = ok("realm.apply", &reply)["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        b.admin.recovery,
        vec![(id.clone(), "realm.create".into(), "rolled_forward".into())]
    );
    assert_same(&l.env, &b.env, &id);
    assert_eq!(
        b.admin.call("realm.status", json!({"realm": "shop"})).await["result"]["state"],
        "ready"
    );
}

#[tokio::test]
async fn create_rolls_forward_after_instance_journal() {
    create_forward("create.instance_journal").await;
}

#[tokio::test]
async fn create_rolls_forward_from_intent_written() {
    create_forward("commit.intent_written").await;
}

#[tokio::test]
async fn create_rolls_forward_from_appended() {
    create_forward("commit.appended").await;
}

#[tokio::test]
async fn create_rolls_forward_from_store_committed() {
    create_forward("commit.store_committed").await;
}

#[tokio::test]
async fn create_rolls_forward_from_witness_written() {
    create_forward("commit.witness_written").await;
}

fn tombstone_args() -> Value {
    json!({"realm": "shop", "confirm": "shop"})
}

#[tokio::test]
async fn tombstone_discarded_before_commit_point() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let before = Env::new();
    copy_root(&l.env, &before);
    let (reply, b) =
        crash_during(&l, "tombstone.intent", "realm.tombstone", tombstone_args()).await;
    ok("realm.tombstone", &reply);
    assert_eq!(
        b.admin.recovery,
        vec![(id.clone(), "realm.tombstone".into(), "discarded".into())]
    );
    assert_eq!(view(&before, &id), view(&b.env, &id));
    assert_eq!(
        b.admin.call("realm.status", json!({"realm": "shop"})).await["result"]["state"],
        "ready"
    );
}

async fn tombstone_forward(point: &'static str) {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (reply, b) = crash_during(&l, point, "realm.tombstone", tombstone_args()).await;
    ok("realm.tombstone", &reply);
    assert_eq!(
        b.admin.recovery,
        vec![(
            id.clone(),
            "realm.tombstone".into(),
            "rolled_forward".into()
        )]
    );
    assert_tombstoned(&b, &id).await;
    assert_eq!(view(&l.env, &id), view(&b.env, &id));
}

async fn assert_tombstoned(b: &Restarted, id: &str) {
    let v = view(&b.env, id);
    for k in ["config", "store", "signer_realm"] {
        assert!(v[k].is_null(), "{k} left behind: {v}");
    }
    assert_eq!(
        (v["gen"].clone(), v["intent"].clone()),
        (json!(false), json!(false))
    );
    assert!(!b.env.lib(&format!("witness/{id}.head")).exists());
    assert!(
        !b.env.lib(&format!("keys/{id}")).exists(),
        "realm.drop not called"
    );
    // The realm journal is kept.
    JournalFile::verify_chain(&b.env.journal_path(id)).unwrap();
    let r = b.admin.call("realm.status", json!({"realm": "shop"})).await;
    assert_eq!(refused(&r).0, "realm_tombstoned");
}

#[tokio::test]
async fn tombstone_rolls_forward_after_commit_point() {
    tombstone_forward("tombstone.commit").await;
}

/// A tombstone cut short after front stopped serving the realm and before the tombstone was
/// recorded leaves the realm offline, not tombstoned: recovery parks it, health and its ops
/// say so, and running realm.tombstone again finishes it.
#[tokio::test]
async fn tombstone_cut_short_after_cut_off_stays_offline_until_run_again() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, b) = crash_during(&l, "tombstone.cut_off", "realm.tombstone", tombstone_args()).await;
    assert_eq!(
        b.admin.recovery,
        vec![(id.clone(), "realm.tombstone".into(), "unresolved".into())]
    );
    let v = view(&b.env, &id);
    assert!(
        v["config"].is_null(),
        "front still has its configuration: {v}"
    );
    assert_eq!(v["intent"], json!(true));
    let h = b.admin.call("health", json!({})).await;
    let realm = &h["result"]["realms"][0];
    let w = realm["warnings"].as_array().unwrap();
    assert!(
        w.iter().any(|w| w["code"] == "intent_open"
            && w["message"]
                .as_str()
                .unwrap()
                .contains("offline and not tombstoned")),
        "{h}"
    );
    let r = b.admin.call("realm.apply", shop_args()).await;
    assert_eq!(refused(&r).0, "conflict");
    // Run again and cut short before its own cut-off: the realm stays offline and waiting,
    // never undone into a realm with no configuration and no record.
    let copy = Env::new();
    let fired = arm("tombstone.intent", &b.env, &copy);
    let _ = b.admin.call("realm.tombstone", tombstone_args()).await;
    disarm();
    assert!(fired.load(Ordering::SeqCst));
    let c = restart(copy).await;
    assert_eq!(
        c.admin.recovery,
        vec![(id.clone(), "realm.tombstone".into(), "unresolved".into())]
    );
    assert_eq!(view(&c.env, &id)["intent"], json!(true));
    ok(
        "realm.tombstone",
        &c.admin.call("realm.tombstone", tombstone_args()).await,
    );
    assert_tombstoned(&c, &id).await;
}

fn blog_spec() -> Value {
    json!({"auth_host": "auth.blog.example.com", "display_name": "Blog", "roles": ["member"],
           "clients": [client("blog", &["https://blog.example.com/cb"], &["member"], json!([]))]})
}

/// A realm whose configuration is missing for some other reason was never cut off: a refused
/// tombstone of it leaves no record and parks nothing, as in 2.11.
#[tokio::test]
async fn a_refused_tombstone_of_a_realm_without_its_configuration_parks_nothing() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    std::fs::remove_file(l.admin.ctx.paths.config(&rid(&id))).unwrap();
    // A creation whose line can't be synced leaves the instance journal unsettled, so the
    // tombstone is refused before it changes anything.
    std::env::set_var("NBM_TEST_FAIL_SYNC", l.admin.ctx.paths.instance_journal());
    let r = l
        .admin
        .call("realm.apply", args("blog", 0, blog_spec(), Some("blog")))
        .await;
    std::env::remove_var("NBM_TEST_FAIL_SYNC");
    assert_eq!(refused(&r).0, "internal");
    let r = l.admin.call("realm.tombstone", tombstone_args()).await;
    assert_eq!(refused(&r).0, "internal");
    assert!(!l.env.lib(&format!("witness/{id}.intent")).exists());
    assert!(!l.admin.ctx.parked.is_parked(&rid(&id)));
}

#[tokio::test]
async fn tombstone_rolls_forward_after_config() {
    tombstone_forward("tombstone.config").await;
}

#[tokio::test]
async fn tombstone_rolls_forward_after_signer() {
    tombstone_forward("tombstone.signer").await;
}

/// The tombstone's line reached the instance journal but its sync failed: the op is refused
/// with its intent kept (a retry in this process leaves it too), and the next start, which
/// reads the line, finishes the tombstone.
#[tokio::test]
async fn tombstone_whose_line_was_not_synced_is_settled_by_the_next_start() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let instance = l.admin.ctx.paths.instance_journal();
    std::env::set_var("NBM_TEST_FAIL_SYNC", &instance);
    let r = l.admin.call("realm.tombstone", tombstone_args()).await;
    std::env::remove_var("NBM_TEST_FAIL_SYNC");
    assert_eq!(refused(&r).0, "internal");
    let intent = l.env.lib(&format!("witness/{id}.intent"));
    assert!(intent.exists());
    let retried = nbm_admin::recover_realm(&l.admin.ctx, rid(&id)).await;
    assert!(matches!(
        retried,
        Some((_, nbm_admin::Outcome::Unresolved(_)))
    ));
    assert!(intent.exists());
    let copy = Env::new();
    copy_root(&l.env, &copy);
    let b = restart(copy).await;
    assert_eq!(
        b.admin.recovery,
        vec![(
            id.clone(),
            "realm.tombstone".into(),
            "rolled_forward".into()
        )]
    );
    assert_tombstoned(&b, &id).await;
}

/// The tombstone's line reached the instance journal but its sync failed, and the next start
/// can't sync the file either: the line it reads may not be on disk, so the tombstone stays
/// open (its intent kept) until a start syncs the file.
#[tokio::test]
async fn an_unsynced_tombstone_waits_for_a_start_that_syncs_the_instance_journal() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let instance = l.admin.ctx.paths.instance_journal();
    std::env::set_var("NBM_TEST_FAIL_SYNC", &instance);
    let r = l.admin.call("realm.tombstone", tombstone_args()).await;
    std::env::remove_var("NBM_TEST_FAIL_SYNC");
    assert_eq!(refused(&r).0, "internal");
    let copy = Env::new();
    copy_root(&l.env, &copy);
    std::env::set_var("NBM_TEST_FAIL_SYNC", copy.lib("journal/instance.jsonl"));
    let b = restart(copy).await;
    std::env::remove_var("NBM_TEST_FAIL_SYNC");
    assert_eq!(
        b.admin.recovery,
        vec![(id.clone(), "realm.tombstone".into(), "unresolved".into())]
    );
    assert!(b.env.lib(&format!("witness/{id}.intent")).exists());
}

/// The creation's line reached the instance journal but its sync failed: nothing is undone
/// (a retry in this process leaves the intent too), and the next start, which reads the
/// line, finishes the creation.
#[tokio::test]
async fn creation_whose_line_was_not_synced_is_settled_by_the_next_start() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let instance = l.admin.ctx.paths.instance_journal();
    std::env::set_var("NBM_TEST_FAIL_SYNC", &instance);
    let r = l.admin.call("realm.apply", shop_args()).await;
    std::env::remove_var("NBM_TEST_FAIL_SYNC");
    assert_eq!(refused(&r).0, "internal");
    let intent = std::fs::read_dir(l.env.lib("witness"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "intent"))
        .expect("the creation's intent is kept");
    let id = intent.file_stem().unwrap().to_str().unwrap().to_owned();
    assert!(l.env.lib(&format!("keys/{id}")).exists(), "keys kept");
    let retried = nbm_admin::recover_realm(&l.admin.ctx, rid(&id)).await;
    assert!(matches!(
        retried,
        Some((_, nbm_admin::Outcome::Unresolved(_)))
    ));
    assert!(intent.exists());
    let copy = Env::new();
    copy_root(&l.env, &copy);
    let b = restart(copy).await;
    assert_eq!(
        b.admin.recovery,
        vec![(id.clone(), "realm.create".into(), "rolled_forward".into())]
    );
    assert_eq!(
        b.admin.call("realm.status", json!({"realm": "shop"})).await["result"]["state"],
        "ready"
    );
}

/// The signer was gone when the tombstone ran: its intent stays, and the next start drops
/// the keys and removes it.
#[tokio::test]
async fn tombstone_drop_failure_is_retried_at_start_up() {
    let _g = SERIAL.lock().await;
    let env = Env::new();
    let (_signer, rt) = env.start_killable_signer().await;
    let admin = env.start_admin(Duration::from_secs(30)).await;
    let r = admin.call("realm.apply", shop_args()).await;
    let id = ok("realm.apply", &r)["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    rt.shutdown_background();
    let r = admin.call("realm.tombstone", tombstone_args()).await;
    assert_eq!(refused(&r).0, "internal");
    assert!(env.lib(&format!("witness/{id}.intent")).exists());
    assert!(env.lib(&format!("keys/{id}")).exists());
    let copy = Env::new();
    copy_root(&env, &copy);
    let b = restart(copy).await;
    assert_eq!(
        b.admin.recovery,
        vec![(
            id.clone(),
            "realm.tombstone".into(),
            "rolled_forward".into()
        )]
    );
    assert_tombstoned(&b, &id).await;
}

/// A tombstone whose signer step fails still stops the realm being served: the registry no
/// longer lists it, its configuration is gone and its sessions are ended. Once the signer is
/// back, the tick finishes the clean-up without a restart.
#[tokio::test]
async fn tombstone_stops_serving_before_the_signer_step_and_the_tick_finishes_it() {
    let _g = SERIAL.lock().await;
    let env = Env::new();
    let (_signer, rt) = env.start_killable_signer().await;
    let admin = env.start_admin(Duration::from_secs(30)).await;
    let r = admin.call("realm.apply", shop_args()).await;
    let id = ok("realm.apply", &r)["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let c = rusqlite::Connection::open(env.store_path(&id)).unwrap();
    c.execute_batch(
        "INSERT INTO users VALUES ('01jf0000000000000000000005', x'00112233445566778899aabbccddeeff', 'u', 'active', 0, 1, 1);
         INSERT INTO sessions (session_hash, public_sid, user_id, created_at, last_seen_at, idle_expires_at, absolute_expires_at, auth_time, amr)
         VALUES (zeroblob(32), '01jf0000000000000000000006', '01jf0000000000000000000005', 1, 1, 9999999999, 9999999999, 1, '[]');",
    )
    .unwrap();
    drop(c);
    rt.shutdown_background();
    let r = admin.call("realm.tombstone", tombstone_args()).await;
    assert_eq!(refused(&r).0, "internal");
    let reg = std::fs::read_to_string(env.lib("config/registry.json")).unwrap();
    assert!(!reg.contains(&id), "{reg}");
    assert!(!env.lib(&format!("config/{id}.json")).exists());
    let c = rusqlite::Connection::open(env.store_path(&id)).unwrap();
    let open: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM sessions WHERE ended_at IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(open, 0);
    drop(c);
    assert!(env.lib(&format!("witness/{id}.intent")).exists());
    let _back = env.start_signer().await;
    let report = nbm_admin::tick::run_tick_once(&admin.ctx).await;
    assert!(
        !env.lib(&format!("witness/{id}.intent")).exists(),
        "{report:?}"
    );
    assert!(!env.lib(&format!("keys/{id}")).exists());
    assert!(!env.store_path(&id).exists());
}

fn health_realm(h: &Value, slug: &str) -> Value {
    h["result"]["realms"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["realm"] == slug)
        .unwrap()
        .clone()
}

/// An intent whose lines don't extend the journal can't be finished: the realm goes to
/// awaiting finalise with `intent_open`, and admin still starts and serves the other realm.
#[tokio::test]
async fn unresolvable_intent_leaves_realm_awaiting_finalise() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let blog = json!({"auth_host": "auth.example.com", "display_name": "Blog",
                      "roles": ["admin"], "clients": []});
    ok("realm.apply", &l.apply(args("blog", 0, blog, None)).await);
    let copy = Env::new();
    copy_root(&l.env, &copy);
    let realm_id = rid(&id);
    let head = JournalFile::verify_chain(&copy.journal_path(&id)).unwrap();
    let forged = nbm_store::Head {
        seq: head.seq,
        hash: [1; 32],
    };
    let line = JournalLine::seal(
        forged,
        common::NOW,
        Origin::Admin,
        &realm_id,
        Event::ClientSecretRotated,
        json!({"client_id": "cl_01jf0000000000000000000002"}),
        json!({"kind": "system"}),
        json!({}),
    )
    .unwrap();
    let rec = IntentRecord {
        op: "client.rotate".into(),
        args_redacted: json!({}),
        target_config: None,
        head_before: forged,
        lines: vec![line],
        staging_ids: vec![],
        step: "appended".into(),
        kids: vec![],
        rows: None,
    };
    write_intent(&copy.lib("witness"), &realm_id, &rec).unwrap();
    let b = restart(copy).await;
    assert_eq!(
        b.admin.recovery,
        vec![(id.clone(), "client.rotate".into(), "refused".into())]
    );
    assert!(b.env.lib(&format!("witness/{id}.intent")).exists());
    let refused_gen = std::fs::read_dir(b.env.lib("witness")).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(&format!("{id}.gen.refused-"))
    });
    assert!(refused_gen, "gen not renamed");
    let h = b.admin.call("health", json!({})).await;
    let shop = health_realm(&h, "shop");
    assert_eq!(shop["state"], "awaiting_finalise");
    assert!(shop["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w["code"] == "intent_open"));
    assert_eq!(health_realm(&h, "blog")["state"], "ready");
}
