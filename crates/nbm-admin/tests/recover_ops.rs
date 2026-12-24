#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Start-up recovery of the journaled configuration ops (spec §10 "Crash recovery"): for each
//! step a crash can stop at, the copy taken there recovers to the uninterrupted result.
mod common;
use common::apply::*;
use common::crash::{
    arm, assert_consistent, assert_same, disarm, restart, view, Restarted, SERIAL,
};
use common::Env;
use serde_json::{json, Value};

const USER: &str = "01jf0000000000000000000005";

fn sql(env: &Env, id: &str, sql: &str) {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    c.execute_batch(sql).unwrap();
}

/// A user and live refresh families: two of `cid`, one of a client the configuration
/// doesn't know, and one already revoked.
fn families(env: &Env, id: &str, cid: &str) {
    let fam = |f: &str, gid: &str, client: &str| {
        format!("INSERT INTO families (family_id, public_gid, client_id, user_id, session_hash, offline, scope, created_at, idle_expires_at, absolute_expires_at) VALUES ('{f}', '{gid}', '{client}', '{USER}', zeroblob(32), 0, 'openid', 1, 9999999999, 9999999999);")
    };
    sql(
        env,
        id,
        &format!(
            "INSERT INTO users VALUES ('{USER}', x'00112233445566778899aabbccddeeff', 'u', 'active', 0, 1, 1);
             {} {} {}
             INSERT INTO families (family_id, public_gid, client_id, user_id, session_hash, offline, scope, created_at, idle_expires_at, absolute_expires_at, revoked_at, revoke_reason)
             VALUES ('f4', '01jf0000000000000000000009', '{cid}', '{USER}', zeroblob(32), 0, 'openid', 1, 9999999999, 9999999999, 5, 'logout');",
            fam("f1", "01jf0000000000000000000006", cid),
            fam("f2", "01jf0000000000000000000007", cid),
            fam("f3", "01jf0000000000000000000008", "cl_01jf0000000000000000000099"),
        ),
    );
}

/// Runs `op` on the live root with `point` armed, then restarts the copy taken there.
async fn crash_during(l: &Live, point: &'static str, op: &str, a: Value) -> (Value, Restarted) {
    let copy = Env::new();
    let fired = arm(point, &l.env, &copy);
    let reply = l.admin.call(op, a).await;
    disarm();
    assert!(
        fired.load(std::sync::atomic::Ordering::SeqCst),
        "{point} was not reached"
    );
    (reply, restart(copy).await)
}

fn recovered(r: &Restarted, id: &str, op: &str, outcome: &str) {
    assert_eq!(
        r.admin.recovery,
        vec![(id.to_owned(), op.to_owned(), outcome.to_owned())]
    );
}

/// `shop` with live families on its client; returns `(realm_id, client_id)`.
async fn shop_with_families(l: &Live) -> (String, String) {
    let r = l.create_shop().await;
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let cid = r["secret"]["client_id"].as_str().unwrap().to_owned();
    families(&l.env, &id, &cid);
    (id, cid)
}

async fn apply_case(point: &'static str) {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let (id, cid) = shop_with_families(&l).await;
    let spec = json!({"auth_host": "auth.example.com", "display_name": "Shop 2",
        "roles": ["admin", "member", "editor"], "remove_clients": [cid]});
    let (reply, b) = crash_during(&l, point, "realm.apply", args("shop", 1, spec, None)).await;
    ok("realm.apply", &reply);
    recovered(&b, &id, "realm.apply", "rolled_forward");
    assert_same(&l.env, &b.env, &id);
}

#[tokio::test]
async fn apply_recovers_from_intent_written() {
    apply_case("commit.intent_written").await;
}

#[tokio::test]
async fn apply_recovers_from_config_written() {
    apply_case("apply.config_written").await;
}

#[tokio::test]
async fn apply_recovers_from_appended() {
    apply_case("commit.appended").await;
}

#[tokio::test]
async fn apply_recovers_from_store_committed() {
    apply_case("commit.store_committed").await;
}

#[tokio::test]
async fn apply_recovers_from_witness_written() {
    apply_case("commit.witness_written").await;
}

/// An apply that creates a role, stopped before its store transaction commits, recovers with
/// the role starting with no holders, as its own commit would have left it.
#[tokio::test]
async fn apply_recovered_before_its_commit_starts_created_roles_empty() {
    let _g = SERIAL.lock().await;
    for point in ["commit.intent_written", "apply.config_written"] {
        let l = live().await;
        let id = l.create_shop().await["realm_id"]
            .as_str()
            .unwrap()
            .to_owned();
        sql(
            &l.env,
            &id,
            &format!(
                "INSERT INTO users VALUES ('{USER}', randomblob(16), 'u', 'active', 0, 1, 1);
                 INSERT INTO user_roles VALUES ('{USER}', 'editor'), ('{USER}', 'member');"
            ),
        );
        let mut spec = shop_spec();
        spec["roles"] = json!(["admin", "member", "editor"]);
        let (reply, b) = crash_during(&l, point, "realm.apply", args("shop", 1, spec, None)).await;
        ok("realm.apply", &reply);
        recovered(&b, &id, "realm.apply", "rolled_forward");
        let c = rusqlite::Connection::open(b.env.store_path(&id)).unwrap();
        let held: String = c
            .query_row("SELECT group_concat(role) FROM user_roles", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(held, "member", "{point}");
    }
}

async fn prune_case(point: &'static str) {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut spec = shop_spec();
    spec["roles"] = json!(["admin", "member", "editor"]);
    ok("realm.apply", &l.apply(args("shop", 1, spec, None)).await);
    sql(
        &l.env,
        &id,
        &format!(
            "INSERT INTO users VALUES ('{USER}', randomblob(16), 'u', 'active', 0, 1, 1);
                  INSERT INTO user_roles VALUES ('{USER}', 'editor'), ('{USER}', 'member');"
        ),
    );
    let spec = json!({"auth_host": "auth.example.com", "display_name": "Shop",
                      "retire_roles": ["editor"]});
    ok("realm.apply", &l.apply(args("shop", 2, spec, None)).await);
    let (reply, b) = crash_during(&l, point, "realm.prune", json!({"realm": "shop"})).await;
    ok("realm.prune", &reply);
    recovered(&b, &id, "realm.prune", "rolled_forward");
    assert_same(&l.env, &b.env, &id);
}

#[tokio::test]
async fn prune_recovers_from_intent() {
    prune_case("prune.intent").await;
}

#[tokio::test]
async fn prune_recovers_from_config() {
    prune_case("prune.config").await;
}

#[tokio::test]
async fn prune_recovers_from_appended() {
    prune_case("commit.appended").await;
}

#[tokio::test]
async fn prune_recovers_from_store_committed() {
    prune_case("commit.store_committed").await;
}

async fn rotate_case(point: &'static str) {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let (id, _) = shop_with_families(&l).await;
    let a = json!({"realm": "shop", "label": "shop", "revoke_previous": false, "revoke_families": true});
    let (reply, b) = crash_during(&l, point, "client.rotate", a).await;
    assert_eq!(ok("client.rotate", &reply)["families_revoked"], 2);
    recovered(&b, &id, "client.rotate", "rolled_forward");
    assert_same(&l.env, &b.env, &id);
}

#[tokio::test]
async fn client_rotate_recovers_from_intent() {
    rotate_case("client_rotate.intent").await;
}

#[tokio::test]
async fn client_rotate_recovers_from_config() {
    rotate_case("client_rotate.config").await;
}

#[tokio::test]
async fn client_rotate_recovers_from_appended() {
    rotate_case("commit.appended").await;
}

#[tokio::test]
async fn client_rotate_recovers_from_store_committed() {
    rotate_case("commit.store_committed").await;
}

async fn keys_case(point: &'static str) {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (reply, b) = crash_during(&l, point, "keys.rotate", json!({"realm": "shop"})).await;
    ok("keys.rotate", &reply);
    recovered(&b, &id, "keys.rotate", "rolled_forward");
    assert_same(&l.env, &b.env, &id);
}

#[tokio::test]
async fn keys_rotate_recovers_from_intent_written() {
    keys_case("commit.intent_written").await;
}

#[tokio::test]
async fn keys_rotate_recovers_from_config() {
    keys_case("keys_rotate.config").await;
}

#[tokio::test]
async fn keys_rotate_recovers_from_signer() {
    keys_case("keys_rotate.signer").await;
}

#[tokio::test]
async fn keys_rotate_recovers_from_appended() {
    keys_case("commit.appended").await;
}

#[tokio::test]
async fn keys_rotate_recovers_from_store_committed() {
    keys_case("commit.store_committed").await;
}

/// Before its first visible effect a rotation is discarded: the keys the signer made for it
/// go, and the realm is as it was.
#[tokio::test]
async fn keys_rotate_discarded_before_commit_deletes_its_keys() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let before = Env::new();
    common::crash::copy_root(&l.env, &before);
    let (reply, copy) = {
        let copy = Env::new();
        let fired = arm("keys_rotate.intent", &l.env, &copy);
        let reply = l.admin.call("keys.rotate", json!({"realm": "shop"})).await;
        disarm();
        assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
        (reply, copy)
    };
    ok("keys.rotate", &reply);
    // The crash came after the signer made a key: the intent lists it at step `keys`.
    let mut signer = copy.start_signer().await;
    let made = signer
        .call(nbm_proto::SignerRequest::KeyGenerate {
            realm_id: common::rid(&id),
        })
        .await
        .unwrap();
    let kid = made["public_jwk"]["kid"].as_str().unwrap().to_owned();
    let w = copy.lib("witness");
    let mut rec = nbm_journal::read_intent(&w, &common::rid(&id))
        .unwrap()
        .unwrap();
    rec.step = "keys".into();
    rec.kids = vec![kid.clone()];
    nbm_journal::write_intent(&w, &common::rid(&id), &rec).unwrap();
    assert!(copy.lib(&format!("keys/{id}/{kid}.key")).exists());
    let admin = copy.start_admin(std::time::Duration::from_secs(30)).await;
    assert_eq!(
        admin.recovery,
        vec![(id.clone(), "keys.rotate".into(), "discarded".into())]
    );
    assert!(!copy.lib(&format!("keys/{id}/{kid}.key")).exists());
    assert_consistent(&copy, &id);
    assert_eq!(view(&before, &id), view(&copy, &id));
}

/// A commit that failed after writing the configuration (here: the intent update after the
/// file write is refused) leaves the new secret hash in the file. Recovery rolls the op
/// forward, so the configuration, journal and store all carry the rotation.
#[tokio::test]
async fn failed_commit_after_config_write_rolls_forward() {
    use std::os::unix::fs::PermissionsExt;
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let witness = l.env.lib("witness");
    let w = witness.clone();
    nbm_journal::fault::set_observer(Some(Box::new(move |name| {
        if name == "client_rotate.config" {
            std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
    })));
    let a = json!({"realm": "shop", "label": "shop"});
    let reply = l.admin.call("client.rotate", a).await;
    disarm();
    std::fs::set_permissions(&witness, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(refused(&reply).0, "internal");
    let rotated = view(&l.env, &id)["config"].clone();
    let copy = Env::new();
    common::crash::copy_root(&l.env, &copy);
    let b = restart(copy).await;
    recovered(&b, &id, "client.rotate", "rolled_forward");
    assert_consistent(&b.env, &id);
    let after = view(&b.env, &id);
    assert_eq!(after["config"], rotated);
    let journal = after["journal"].as_array().unwrap();
    assert_eq!(journal.last().unwrap()[1], "client.secret_rotated");
    let audit = after["store"]["audit"].as_array().unwrap();
    assert_eq!(audit.last().unwrap(), &json!(["client.secret_rotated"]));
}

/// A plain flush interrupted after its lines were appended: the staging rows are deleted
/// and the heads written.
#[tokio::test]
async fn flush_recovers_from_appended() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let copy = Env::new();
    let fired = arm("commit.appended", &l.env, &copy);
    l.env.refuse_at(&id, common::NOW);
    disarm();
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst));
    let b = restart(copy).await;
    recovered(&b, &id, "flush", "rolled_forward");
    assert_same(&l.env, &b.env, &id);
    assert_eq!(view(&b.env, &id)["store"]["outbox"], json!([[0]]));
}
