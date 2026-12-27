#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! `restore.finalise` steps 5–11 and the result (contract §6.20, §9.3 steps 5–11; spec §11
//! tests 1, 2, 3–5 at the store level, 13).
mod common;
use common::apply::*;
use common::hex;
use common::restore::*;
use common::{rid, Env};
use nbm_proto::{SignerClient, SignerRequest};
use nbm_testkit::journal::{assert_file_valid, JournalKind};
use nbm_testkit::seed::{holdings_sql, member_sql, staged_sql, HOLD_LIVE_SIDS};
use nbm_testkit::{assert_schema, view, SchemaKind};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

const U: &str = "01jf1000000000000000000001";
const V: &str = "01jf1000000000000000000002";

fn sql(env: &Env, id: &str, sql: &str) {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    c.execute_batch(sql).unwrap();
}

fn int(env: &Env, id: &str, sql: &str) -> i64 {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    c.query_row(sql, [], |r| r.get(0)).unwrap()
}

fn config(env: &Env, id: &str) -> Value {
    serde_json::from_slice(&std::fs::read(env.lib(&format!("config/{id}.json"))).unwrap()).unwrap()
}

fn journal(env: &Env, id: &str) -> Vec<Value> {
    std::fs::read_to_string(env.journal_path(id))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Runs a finalise that must succeed and checks what every successful one leaves.
async fn finalised(r: &Restored, id: &str, args: Value) -> Value {
    let res = ok("restore.finalise", &finalise(&r.admin, args).await);
    assert_schema("restore.finalise", SchemaKind::Result, &res);
    let s = ok(
        "realm.status",
        &r.admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(s["state"], "ready", "{s}");
    assert!(!s["finalised_at"].is_null(), "{s}");
    assert_eq!(s["finalised_at"], res["restore_epoch"]);
    view::assert_consistent(&r.env.root, id);
    assert_file_valid(&r.env.journal_path(id), JournalKind::Realm);
    assert!(!r.env.lib(&format!("witness/{id}.intent")).exists());
    res
}

/// `shop` with members seeded by `seed`, snapshotted; `after` then runs on the live root.
async fn restored_after(
    seed: &str,
    after: impl AsyncFnOnce(&Live, &str),
) -> (Live, Restored, String) {
    let l = live().await;
    let id = shop(&l).await;
    sql(&l.env, &id, seed);
    let snap = snapshot(&l, "shop").await;
    after(&l, &id).await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    (l, r, id)
}

#[tokio::test]
async fn finalise_result_shape() {
    let (l, r, id) = restored_after("", async |_, _| {}).await;
    let taken = journal(&l.env, &id)
        .into_iter()
        .rfind(|l| l["event"] == "snapshot.taken")
        .unwrap();
    let res = finalised(&r, &id, json!({"realm": "shop"})).await;
    assert_eq!(res["journal"], "complete");
    assert_eq!(res["configuration"], "journal");
    assert_eq!(res["revision"], 2, "shop was created at revision 1");
    let cfg = config(&r.env, &id);
    assert_eq!(cfg["realm"]["revision"], 2);
    let active = cfg["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["state"] == "active");
    assert_eq!(res["active_kid"], active.unwrap()["kid"]);
    let j = journal(&r.env, &id);
    let tail: Vec<_> = j[j.len() - 2..]
        .iter()
        .map(|l| l["event"].clone())
        .collect();
    assert_eq!(tail, [json!("realm.applied"), json!("restore.finalised")]);
    let last = &j[j.len() - 1]["subject"];
    assert_eq!(last["snapshot_head"], taken["subject"]["head"]);
    assert!(j.iter().all(|l| l["event"] != "journal.rejected"));
    // The one entry after the attested head is the detection-only `snapshot.taken`.
    let walked = [
        "journal_entries_replayed",
        "journal_entries_skipped",
        "journal_entries_rejected",
    ];
    assert_eq!(walked.map(|k| res[k].as_u64().unwrap()), [1, 0, 0], "{res}");
    assert_eq!(res["realm_admins_signable"], 0);
    assert_eq!(res["brand_assets_missing"], json!([]));
}

#[tokio::test]
async fn disabled_user_stays_disabled() {
    let seed = member_sql(U, "Una", false, 1, 1);
    let (_l, r, id) = restored_after(&seed, async |l, _| {
        let a = json!({"realm": "shop", "user_id": U});
        ok("member.disable", &l.admin.call("member.disable", a).await);
    })
    .await;
    assert_eq!(
        int(
            &r.env,
            &id,
            &format!("SELECT state = 'active' FROM users WHERE user_id = '{U}'")
        ),
        1
    );
    let res = finalised(&r, &id, json!({"realm": "shop"})).await;
    assert_eq!(res["users_disabled_by_replay"], 1);
    assert!(
        res["journal_entries_replayed"].as_u64().unwrap() >= 1,
        "{res}"
    );
    let state = int(
        &r.env,
        &id,
        &format!("SELECT state = 'disabled' FROM users WHERE user_id = '{U}'"),
    );
    assert_eq!(state, 1);
}

#[tokio::test]
async fn removed_passkey_stays_removed() {
    let seed = [
        member_sql(U, "Una", false, 1, 1),
        member_sql(V, "Vic", false, 1, 2),
    ]
    .concat();
    let (_l, r, id) = restored_after(&seed, async |l, id| {
        let c = rusqlite::Connection::open(l.env.store_path(id)).unwrap();
        let q = format!("SELECT credential_id FROM credentials WHERE user_id = '{U}'");
        let cred: Vec<u8> = c.query_row(&q, [], |r| r.get(0)).unwrap();
        let cred = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, cred);
        let subject = json!({"user_id": U, "credential_id": cred});
        let staged = staged_sql("credential.removed", &subject, common::NOW);
        c.execute_batch(&format!(
            "DELETE FROM credentials WHERE user_id = '{U}';{staged}"
        ))
        .unwrap();
        drop(c);
        nbm_admin::flush::flush_realm(&l.admin.ctx, rid(id))
            .await
            .unwrap();
        assert!(journal(&l.env, id)
            .iter()
            .any(|l| l["event"] == "credential.removed"));
    })
    .await;
    let res = finalised(&r, &id, json!({"realm": "shop"})).await;
    assert_eq!(res["passkeys_removed_by_replay"], 1);
    let n = |u: &str| {
        int(
            &r.env,
            &id,
            &format!("SELECT COUNT(*) FROM credentials WHERE user_id = '{u}'"),
        )
    };
    assert_eq!((n(U), n(V)), (0, 1));
}

#[tokio::test]
async fn runtime_is_reset() {
    let seed = [
        member_sql(U, "Una", false, 1, 1),
        member_sql(V, "Vic", false, 1, 2),
        holdings_sql(U, V),
        // One session still live at the epoch; the others are expired or ended.
        format!(
            "UPDATE sessions SET idle_expires_at = 4000000000, absolute_expires_at = 4000000000 \
             WHERE public_sid = '{}';",
            HOLD_LIVE_SIDS[0]
        ),
        format!(
            "INSERT INTO refresh_tokens VALUES (x'{}', 'fam0', NULL, NULL, 1);",
            "aa".repeat(32)
        ),
    ]
    .concat();
    let (_l, r, id) = restored_after(&seed, async |_, _| {}).await;
    let res = finalised(&r, &id, json!({"realm": "shop"})).await;
    assert_eq!(res["sessions_ended"], 1);
    for t in [
        "sessions",
        "refresh_tokens",
        "families",
        "codes",
        "gate_sessions",
        "ceremonies",
        "journal_outbox",
    ] {
        assert_eq!(
            int(&r.env, &id, &format!("SELECT COUNT(*) FROM {t}")),
            0,
            "{t}"
        );
    }
    let open = "SELECT COUNT(*) FROM invites WHERE consumed_at IS NULL AND voided_at IS NULL";
    assert_eq!(int(&r.env, &id, open), 0);
    assert!(
        int(
            &r.env,
            &id,
            "SELECT COUNT(*) FROM invites WHERE voided_at IS NOT NULL"
        ) >= 2
    );
    let epoch = int(&r.env, &id, "SELECT restore_epoch FROM meta");
    let voided = int(
        &r.env,
        &id,
        "SELECT MIN(voided_at) FROM invites WHERE voided_at IS NOT NULL",
    );
    assert_eq!(voided, epoch);
}

async fn signer_kids(env: &Env, id: &str) -> Vec<String> {
    let sock = env.root.join("run/niobiumm/signer/signer.sock");
    let mut s = SignerClient::connect(&sock, env.uid).await.unwrap();
    let r = s
        .call(SignerRequest::KeyList { realm_id: rid(id) })
        .await
        .unwrap();
    let mut kids: Vec<String> = r["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect();
    kids.sort();
    kids
}

fn config_kids(cfg: &Value) -> Vec<String> {
    let mut kids: Vec<String> = cfg["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect();
    kids.sort();
    kids
}

#[tokio::test]
async fn secrets_invalidated_and_keys_replaced() {
    let (_l, r, id) = restored_after("", async |_, _| {}).await;
    let old = signer_kids(&r.env, &id).await;
    let res = finalised(&r, &id, json!({"realm": "shop"})).await;
    let cfg = config(&r.env, &id);
    let apps: Vec<&Value> = cfg["clients"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == "app")
        .collect();
    assert_eq!(apps.len(), 1);
    for c in &apps {
        assert_eq!(c["secrets_invalidated"], true, "{c}");
        for k in ["secret_hash", "prev_secret_hash", "prev_valid_until"] {
            assert!(c[k].is_null(), "{k}: {c}");
        }
    }
    assert_eq!(res["secrets_invalidated"], 1);
    let s = ok(
        "realm.status",
        &r.admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert!(
        s["clients"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["has_secret"] == false),
        "{s}"
    );
    let new = signer_kids(&r.env, &id).await;
    assert_eq!(new.len(), 2);
    assert!(new.iter().all(|k| !old.contains(k)), "{old:?} {new:?}");
    assert_eq!(res["keys_retired"], old.len());
    assert_eq!(config_kids(&cfg), new);
}

#[tokio::test]
async fn finalise_migrates_restored_v1_snapshot() {
    finalise_migrates_restored_snapshot(nbm_testkit::seed::downgrade_to_v1).await;
}

/// A snapshot taken by the binary before this schema restores and is migrated at finalise.
#[tokio::test]
async fn finalise_migrates_restored_v2_snapshot() {
    finalise_migrates_restored_snapshot(nbm_testkit::seed::downgrade_to_v2).await;
}

#[tokio::test]
async fn finalise_migrates_restored_v3_snapshot() {
    finalise_migrates_restored_snapshot(nbm_testkit::seed::downgrade_to_v3).await;
}

async fn finalise_migrates_restored_snapshot(downgrade: fn(&Path)) {
    let l = live().await;
    let id = shop(&l).await;
    sql(
        &l.env,
        &id,
        &[
            member_sql(U, "Una", true, 2, 1),
            member_sql(V, "Vic", false, 1, 2),
        ]
        .concat(),
    );
    let snap = snapshot(&l, "shop").await;
    downgrade(&snap);
    // Snapshots of earlier versions are in DELETE mode; finalise puts them in WAL mode.
    nbm_testkit::seed::to_delete_mode(&snap);
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let res = finalised(&r, &id, json!({"realm": "shop"})).await;
    let schema = i64::from(nbm_store::STORE_SCHEMA);
    let version = int(&r.env, &id, "PRAGMA user_version");
    assert_eq!(
        (version, int(&r.env, &id, "SELECT store_schema FROM meta")),
        (schema, schema)
    );
    assert_eq!(
        int(
            &r.env,
            &id,
            "SELECT COUNT(*) FROM users WHERE state = 'active'"
        ),
        2
    );
    assert_eq!(int(&r.env, &id, "SELECT COUNT(*) FROM credentials"), 3);
    assert_eq!(res["realm_admins_signable"], 1);
}

/// SHA-256 of every file under the data tree, so "nothing written anywhere" can be shown.
fn tree_digest(dir: &Path, out: &mut Vec<(String, String)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        if e.file_type().unwrap().is_dir() {
            tree_digest(&e.path(), out);
        } else if e.file_type().unwrap().is_file() && !name.ends_with("-shm") {
            let bytes = std::fs::read(e.path()).unwrap_or_default();
            if !(name.ends_with("-wal") && bytes.is_empty()) {
                out.push((e.path().display().to_string(), hex(&Sha256::digest(&bytes))));
            }
        }
    }
}

#[tokio::test]
async fn signer_down_refuses_before_any_change() {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let mut r = restore(&l.env, &id, &snap, Signer::Killable, |_| {}).await;
    r.kill_signer();
    let digest = || {
        let mut d = Vec::new();
        tree_digest(&r.env.lib(""), &mut d);
        d.sort();
        d
    };
    let (before, root_before) = (digest(), root_digest(&r.env, &id));
    let v = finalise(&r.admin, json!({"realm": "shop"})).await;
    assert_eq!(refused(&v), ("internal".into(), None), "{v}");
    // An `internal` message carries its log reference in place of the full stop.
    let msg = v["error"]["message"].as_str().unwrap();
    let want = "The signer is not reachable, so restore.finalise can't replace the realm's keys; nothing was changed";
    assert!(msg.starts_with(want), "{msg}");
    assert_eq!(
        v["error"]["fix"],
        "Start the signer, then run restore.finalise again."
    );
    assert_eq!(root_digest(&r.env, &id), root_before);
    assert_eq!(digest(), before);
    assert!(!r.env.lib(&format!("witness/{id}.intent")).exists());
}

#[tokio::test]
async fn gap_finalise_reanchors_the_journal() {
    for kind in [Gap::Superseded, Gap::RawCopy] {
        let (_l, r, id) = gap_case(kind).await;
        let before = journal(&r.env, &id).last().unwrap()["hash"].clone();
        let args = json!({"realm": "shop", "accept_journal_gap": true});
        let res = finalised(&r, &id, args).await;
        assert_eq!(res["journal"], "gap", "{kind:?}");
        let j = journal(&r.env, &id);
        let events: Vec<_> = j.iter().map(|l| l["event"].as_str().unwrap()).collect();
        assert_eq!(
            events,
            ["journal.started", "realm.applied", "restore.finalised"],
            "{kind:?}"
        );
        let link = &j[0]["subject"];
        assert_eq!(link["superseded_last_hash"], before, "{kind:?}");
        let old = r.env.lib(&format!(
            "journal/{}",
            link["superseded_file"].as_str().unwrap()
        ));
        assert_file_valid(&old, JournalKind::Realm);
    }
}
