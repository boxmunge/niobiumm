#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! The restore scenario matrix (spec §11 tests 12, 17-20, 22, 23, 25; R36, R38, R41, R44,
//! R47): what stays revoked, narrowed or removed after `restore.finalise`, and the gaps.
mod common;
use common::apply::*;
use common::restore::*;
use common::{rid, Env};
use nbm_journal::History;
use nbm_proto::{SignerClient, SignerRequest};
use nbm_testkit::journal::{assert_file_valid, JournalKind};
use nbm_testkit::seed::{member_sql, staged_sql};
use nbm_testkit::{assert_schema, view, SchemaKind};
use serde_json::{json, Value};
use std::path::Path;
use std::time::{Duration, Instant};

const U: &str = "01jf1000000000000000000001";
const V: &str = "01jf1000000000000000000002";
const W: &str = "01jf1000000000000000000003";
const CALLBACK_A: &str = "https://shop.example.com/auth/callback";
const CALLBACK_B: &str = "https://shop.example.com/auth/other";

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
    lines_of(&env.journal_path(id))
}

fn lines_of(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The entries of `cfg[list]` whose `key` field equals `want`.
fn find<'a>(cfg: &'a Value, list: &str, key: &str, want: &str) -> &'a Value {
    let items = cfg[list].as_array().unwrap();
    items.iter().find(|i| i[key] == want).unwrap()
}

fn app_clients(cfg: &Value) -> Vec<Value> {
    let all = cfg["clients"].as_array().unwrap();
    all.iter().filter(|c| c["kind"] == "app").cloned().collect()
}

/// Finalises, checking the result's schema and what every successful finalise leaves.
async fn finalised(r: &Restored, id: &str, args: Value) -> Value {
    let res = ok("restore.finalise", &finalise(&r.admin, args).await);
    assert_schema("restore.finalise", SchemaKind::Result, &res);
    let s = r.admin.call("realm.status", json!({"realm": "shop"})).await;
    let s = ok("realm.status", &s);
    assert_eq!(s["state"], "ready", "{s}");
    assert_eq!(s["finalised_at"], res["restore_epoch"]);
    view::assert_consistent(&r.env.root, id);
    assert_file_valid(&r.env.journal_path(id), JournalKind::Realm);
    assert!(!r.env.lib(&format!("witness/{id}.intent")).exists());
    res
}

/// `shop` created from `spec` (secret minted for `shop`) with `seed` run on its store, then
/// snapshotted; `after` runs on the live root, then the snapshot is restored on a copy.
async fn scenario(
    spec: Value,
    seed: &str,
    after: impl AsyncFnOnce(&Live, &str),
) -> (Live, Restored, String) {
    let l = live().await;
    let created = ok(
        "realm.apply",
        &l.apply(args("shop", 0, spec, Some("shop"))).await,
    );
    let id = created["realm_id"].as_str().unwrap().to_owned();
    sql(&l.env, &id, seed);
    let snap = snapshot(&l, "shop").await;
    after(&l, &id).await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    (l, r, id)
}

/// A `realm.apply` of `spec` at `rev` that must succeed.
async fn applied(l: &Live, rev: u64, spec: Value, mint_for: Option<&str>) -> Value {
    ok(
        "realm.apply",
        &l.apply(args("shop", rev, spec, mint_for)).await,
    )
}

fn base_spec() -> Value {
    json!({"auth_host": "auth.example.com", "display_name": "Shop"})
}

fn with(mut spec: Value, fields: Value) -> Value {
    spec.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    spec
}

fn route(roles: &[&str]) -> Value {
    json!([{"host": "shop.example.com", "route_id": "web-admin", "roles": roles}])
}

#[tokio::test]
async fn client_removed_stays_removed() {
    let blog = client("blog", &[], &["member"], json!([]));
    let mut spec = shop_spec();
    spec["clients"].as_array_mut().unwrap().push(blog);
    let blog_id = std::cell::RefCell::new(String::new());
    let (_l, r, id) = scenario(spec, "", async |l, id| {
        let cfg = config(&l.env, id);
        *blog_id.borrow_mut() = find(&cfg, "clients", "label", "blog")["client_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let gone = with(
            base_spec(),
            json!({"remove_clients": [blog_id.borrow().clone()]}),
        );
        applied(l, 1, gone, None).await;
    })
    .await;
    let res = finalised(&r, &id, json!({"realm": "shop"})).await;
    assert_eq!(res["clients_removed_by_replay"], 1);
    let ids: Vec<Value> = app_clients(&config(&r.env, &id))
        .iter()
        .map(|c| c["client_id"].clone())
        .collect();
    assert_eq!(ids.len(), 1, "{ids:?}");
    assert!(!ids.contains(&json!(blog_id.borrow().clone())));
}

#[tokio::test]
async fn narrowed_config_stays_narrowed() {
    let wide = client(
        "shop",
        &[CALLBACK_A, CALLBACK_B],
        &["admin", "member", "editor"],
        route(&["admin", "member"]),
    );
    let spec = with(
        base_spec(),
        json!({"roles": ["admin", "member", "editor"], "clients": [wide],
               "session": {"idle_seconds": 86_400, "absolute_seconds": 604_800}}),
    );
    let live_cfg = std::cell::RefCell::new(Value::Null);
    let (_l, r, id) = scenario(spec, "", async |l, id| {
        let narrow = client("shop", &[CALLBACK_A], &["admin"], route(&["admin"]));
        let spec = with(
            base_spec(),
            json!({"roles": ["admin", "member"], "retire_roles": ["editor"], "clients": [narrow],
                   "session": {"idle_seconds": 3_600, "absolute_seconds": 604_800}}),
        );
        applied(l, 1, spec, None).await;
        *live_cfg.borrow_mut() = config(&l.env, id);
    })
    .await;
    finalised(&r, &id, json!({"realm": "shop"})).await;
    let (cfg, live) = (config(&r.env, &id), live_cfg.borrow().clone());
    let shop = &app_clients(&cfg)[0];
    assert_eq!(shop["redirect_uris"], json!([CALLBACK_A]));
    assert_eq!(shop["allowed_roles"], json!(["admin"]));
    assert_eq!(cfg["gate_routes"][0]["roles"], json!(["admin"]));
    assert_eq!(cfg["realm"]["idle_seconds"], 3_600);
    assert!(!find(&cfg, "roles", "name", "editor")["disabled_at"].is_null());
    for k in ["roles", "gate_routes"] {
        assert_eq!(cfg[k], live[k], "{k}");
    }
    // Finalise bumps the revision once.
    let live_rev = live["realm"]["revision"].as_u64().unwrap();
    assert_eq!(cfg["realm"]["revision"], live_rev + 1);
}

#[tokio::test]
async fn client_created_after_snapshot_returns_without_secret() {
    let blog_id = std::cell::RefCell::new(String::new());
    let (_l, r, id) = scenario(shop_spec(), "", async |l, _| {
        let blog = client(
            "blog",
            &["https://blog.example.com/cb"],
            &["member"],
            json!([]),
        );
        let spec = with(base_spec(), json!({"clients": [blog]}));
        let minted = applied(l, 1, spec, Some("blog")).await;
        *blog_id.borrow_mut() = minted["secret"]["client_id"].as_str().unwrap().to_owned();
    })
    .await;
    let blog_id = blog_id.borrow().clone();
    finalised(&r, &id, json!({"realm": "shop"})).await;
    let has_secret = || async {
        let s = r.admin.call("realm.status", json!({"realm": "shop"})).await;
        let s = ok("realm.status", &s);
        let c = find(&s, "clients", "client_id", &blog_id).clone();
        c["has_secret"].clone()
    };
    assert_eq!(has_secret().await, false);
    let rotate = json!({"realm": "shop", "label": "blog"});
    let out = ok(
        "client.rotate",
        &r.admin.call("client.rotate", rotate).await,
    );
    assert_eq!(out["client_id"], blog_id.as_str());
    assert_eq!(has_secret().await, true);
}

#[tokio::test]
async fn purged_role_gone_with_assignments() {
    let spec = with(shop_spec(), json!({"roles": ["admin", "member", "editor"]}));
    let seed = [
        member_sql(U, "Una", false, 1, 1),
        member_sql(V, "Vic", false, 1, 2),
        format!(
            "INSERT INTO user_roles VALUES ('{U}', 'editor'); \
             INSERT INTO user_roles VALUES ('{U}', 'member'); \
             INSERT INTO user_roles VALUES ('{V}', 'editor');"
        ),
    ]
    .concat();
    let (_l, r, id) = scenario(spec, &seed, async |l, _| {
        applied(
            l,
            1,
            with(base_spec(), json!({"retire_roles": ["editor"]})),
            None,
        )
        .await;
        let pruned = l.admin.call("realm.prune", json!({"realm": "shop"})).await;
        ok("realm.prune", &pruned);
    })
    .await;
    finalised(&r, &id, json!({"realm": "shop"})).await;
    let roles = |role: &str| {
        let q = format!("SELECT COUNT(*) FROM user_roles WHERE role = '{role}'");
        int(&r.env, &id, &q)
    };
    assert_eq!((roles("editor"), roles("member")), (0, 1));
    let cfg = config(&r.env, &id);
    let names: Vec<&Value> = cfg["roles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| &r["name"])
        .collect();
    assert!(!names.contains(&&json!("editor")), "{names:?}");
}

#[tokio::test]
async fn raw_copy_before_signout_detected() {
    let l = live().await;
    let id = shop(&l).await;
    sql(&l.env, &id, &member_sql(U, "Una", false, 1, 1));
    let raw = raw_copy(&l, &id);
    let ended = json!({"user_id": U, "sid": "01jf5500000000000000000001"});
    sql(
        &l.env,
        &id,
        &staged_sql("session.ended", &ended, common::NOW),
    );
    nbm_admin::flush::flush_realm(&l.admin.ctx, rid(&id))
        .await
        .unwrap();
    assert!(journal(&l.env, &id)
        .iter()
        .any(|j| j["event"] == "session.ended"));
    let r = restore(&l.env, &id, &raw, Signer::Plain, |_| {}).await;
    let s = ok(
        "realm.status",
        &r.admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(s["state"], "awaiting_finalise", "{s}");
    let v = finalise(&r.admin, json!({"realm": "shop"})).await;
    let (code, field) = refused(&v);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/accept_journal_gap"))
    );
    let msg = "The restored store of shop has no attested journal head (a raw copy, not an export.snapshot).";
    assert_eq!(v["error"]["message"], msg);
}

fn attested_seq(snapshot: &Path) -> u64 {
    let c = rusqlite::Connection::open(snapshot).unwrap();
    let n: i64 = c
        .query_row("SELECT attested_head_seq FROM meta", [], |r| r.get(0))
        .unwrap();
    u64::try_from(n).unwrap()
}

async fn flush(l: &Live, id: &str) {
    nbm_admin::flush::flush_realm(&l.admin.ctx, rid(id))
        .await
        .unwrap();
}

#[tokio::test]
async fn replay_until_seq_rejects_front_grants_and_sticks() {
    let l = live().await;
    let id = shop(&l).await;
    sql(
        &l.env,
        &id,
        &[
            member_sql(U, "Una", false, 1, 1),
            member_sql(V, "Vic", false, 1, 2),
            member_sql(W, "Wil", false, 1, 3),
        ]
        .concat(),
    );
    let snap = snapshot(&l, "shop").await;
    // The cut is the snapshot's own `snapshot.taken` line, right after the head it attests.
    let h = attested_seq(&snap) + 1;
    // After the snapshot: a front grant, an admin disable and a front passkey removal.
    let c = rusqlite::Connection::open(l.env.store_path(&id)).unwrap();
    let q = format!("SELECT credential_id FROM credentials WHERE user_id = '{W}'");
    let cred: Vec<u8> = c.query_row(&q, [], |r| r.get(0)).unwrap();
    drop(c);
    let cred = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, cred);
    let staged = [
        staged_sql(
            "role.assigned",
            &json!({"user_id": U, "role": "member"}),
            common::NOW,
        ),
        staged_sql(
            "credential.removed",
            &json!({"user_id": W, "credential_id": cred}),
            common::NOW,
        ),
    ]
    .concat();
    sql(
        &l.env,
        &id,
        &format!("DELETE FROM credentials WHERE user_id = '{W}';{staged}"),
    );
    flush(&l, &id).await;
    let a = json!({"realm": "shop", "user_id": V});
    ok("member.disable", &l.admin.call("member.disable", a).await);
    let assigned = journal(&l.env, &id)
        .iter()
        .find(|j| j["event"] == "role.assigned")
        .unwrap()["seq"]
        .as_u64()
        .unwrap();
    assert!(assigned > h);
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let res = finalised(&r, &id, json!({"realm": "shop", "replay_until_seq": h})).await;
    assert_eq!(res["journal_entries_rejected"], 1, "{res}");
    assert_eq!(res["users_disabled_by_replay"], 1);
    assert_eq!(res["passkeys_removed_by_replay"], 1);
    let state = |u: &str| format!("SELECT state = 'disabled' FROM users WHERE user_id = '{u}'");
    assert_eq!(int(&r.env, &id, "SELECT COUNT(*) FROM user_roles"), 0);
    assert_eq!(int(&r.env, &id, &state(V)), 1);
    let w = format!("SELECT COUNT(*) FROM credentials WHERE user_id = '{W}'");
    assert_eq!(int(&r.env, &id, &w), 0);
    let j = journal(&r.env, &id);
    let rejected = j.iter().find(|j| j["event"] == "journal.rejected").unwrap();
    assert_eq!(rejected["subject"]["rejected"], json!([assigned]));
    assert_eq!(rejected["subject"]["after_seq"], h);
    // The rejection sticks: restoring the same snapshot on this root, with no cut.
    let again = restore(&r.env, &id, &snap, Signer::Plain, |_| {}).await;
    let res = finalised(&again, &id, json!({"realm": "shop"})).await;
    assert_eq!(res["journal_entries_rejected"], 0, "{res}");
    assert!(
        res["journal_entries_skipped"].as_u64().unwrap() >= 1,
        "{res}"
    );
    assert_eq!(int(&again.env, &id, "SELECT COUNT(*) FROM user_roles"), 0);
    assert_eq!(int(&again.env, &id, &state(V)), 1);
}

/// The `journal.started` link of the current file: `(superseded file, last hash)`.
fn link(env: &Env, id: &str) -> (Option<String>, Option<String>) {
    let first = &journal(env, id)[0];
    assert_eq!(first["event"], "journal.started");
    let s = &first["subject"];
    let name = s["superseded_file"].as_str().map(str::to_owned);
    (name, s["superseded_last_hash"].as_str().map(str::to_owned))
}

#[tokio::test]
async fn gap_accepted_reanchors_and_verifies() {
    let accept = json!({"realm": "shop", "accept_journal_gap": true});
    let cases = [
        (Gap::RebuiltBox, "missing"),
        (Gap::RawCopy, "gap"),
        (Gap::ForgedAttested, "gap"),
        (Gap::Superseded, "gap"),
    ];
    for (kind, want) in cases {
        let (_l, r, id) = gap_case(kind).await;
        let res = finalised(&r, &id, accept.clone()).await;
        assert_eq!(res["journal"], want, "{kind:?}");
        let (file, hash) = link(&r.env, &id);
        match file {
            None => {
                // No old journal: the link is all null.
                assert!(
                    matches!(kind, Gap::RebuiltBox) && hash.is_none(),
                    "{kind:?}"
                );
            }
            Some(name) => {
                let old = r.env.lib(&format!("journal/{name}"));
                assert_file_valid(&old, JournalKind::Realm);
                let last = lines_of(&old).pop().unwrap();
                assert_eq!(hash.as_deref(), last["hash"].as_str(), "{kind:?}");
            }
        }
        let h = History::open(&r.env.lib("journal"), &rid(&id))
            .unwrap()
            .unwrap();
        let oldest = lines_of(&h.files()[0]);
        assert!(
            oldest[0]["event"] == "realm.created" || want == "missing",
            "{kind:?}"
        );
    }
}

/// (d) with a disable made after the snapshot: replayed through the superseded file.
#[tokio::test]
async fn superseded_gap_replays_a_later_disable() {
    let l = live().await;
    let id = shop(&l).await;
    sql(&l.env, &id, &member_sql(U, "Una", false, 1, 1));
    let snap = snapshot(&l, "shop").await;
    let a = json!({"realm": "shop", "user_id": U});
    ok("member.disable", &l.admin.call("member.disable", a).await);
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        reanchor_on(e, &id);
    })
    .await;
    let args = json!({"realm": "shop", "accept_journal_gap": true});
    let res = finalised(&r, &id, args).await;
    assert_eq!(res["journal"], "gap");
    assert_eq!(res["users_disabled_by_replay"], 1, "{res}");
    let q = format!("SELECT state = 'disabled' FROM users WHERE user_id = '{U}'");
    assert_eq!(int(&r.env, &id, &q), 1);
    let (file, _) = link(&r.env, &id);
    assert!(file.is_some());
}

#[tokio::test]
async fn forged_config_copy_ignored() {
    let (_l, r, id) = scenario(shop_spec(), "", async |_, _| {}).await;
    let mut forged = config(&r.env, &id);
    forged["roles"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "root", "disabled_at": null}));
    forged["realm"]["revision"] = json!(99);
    let mut extra = forged["clients"][0].clone();
    extra["client_id"] = json!("nbmc_forged");
    extra["label"] = json!("evil");
    forged["clients"].as_array_mut().unwrap().push(extra);
    let c = rusqlite::Connection::open(r.env.store_path(&id)).unwrap();
    c.execute(
        "UPDATE config_copy SET json = ?1, revision = 99",
        [forged.to_string()],
    )
    .unwrap();
    drop(c);
    let live_cfg = config(&r.env, &id);
    finalised(&r, &id, json!({"realm": "shop"})).await;
    let cfg = config(&r.env, &id);
    for k in ["roles", "gate_routes"] {
        assert_eq!(cfg[k], live_cfg[k], "{k}");
    }
    assert_eq!(
        cfg["clients"].as_array().unwrap().len(),
        live_cfg["clients"].as_array().unwrap().len()
    );
    assert_eq!(
        cfg["realm"]["revision"],
        live_cfg["realm"]["revision"].as_u64().unwrap() + 1
    );
}

#[tokio::test]
async fn gap_without_applied_requires_apply() {
    let (_l, r, id) = gap_case(Gap::RebuiltBox).await;
    // Members and their role rows are in the restored store, whatever the configuration.
    sql(
        &r.env,
        &id,
        &format!(
            "{}INSERT INTO user_roles VALUES ('{U}', 'member');",
            member_sql(U, "Una", false, 1, 1)
        ),
    );
    let args = json!({"realm": "shop", "accept_journal_gap": true});
    let res = finalised(&r, &id, args).await;
    assert_eq!(res["configuration"], "requires_apply");
    assert_eq!(res["revision"], 1);
    assert_eq!(res["brand_assets_missing"], json!([]));
    let cfg = config(&r.env, &id);
    assert_eq!(cfg["clients"].as_array().unwrap().len(), 1);
    assert_eq!(cfg["clients"][0]["kind"], "gate");
    assert_eq!(cfg["roles"], json!([]));
    let s = r.admin.call("realm.status", json!({"realm": "shop"})).await;
    assert_eq!(ok("realm.status", &s)["brand"], json!({}));
    let q = "SELECT COUNT(*) FROM user_roles WHERE role = 'member'";
    assert_eq!(int(&r.env, &id, q), 1);
}

#[tokio::test]
async fn no_signable_admin_after_restore() {
    let seed = member_sql(U, "Una", true, 1, 1);
    let (_l, r, id) = scenario(shop_spec(), &seed, async |l, id| {
        // The live op refuses the only signable admin, so the entry comes from front.
        let staged = staged_sql("user.reinvited", &json!({"user_id": U}), common::NOW);
        sql(&l.env, id, &staged);
        flush(l, id).await;
    })
    .await;
    let res = finalised(&r, &id, json!({"realm": "shop"})).await;
    assert_eq!(res["realm_admins_signable"], 0, "{res}");
    let h = ok("health", &r.admin.call("health", json!({})).await);
    let shop = h["realms"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["realm"] == "shop")
        .unwrap();
    let codes: Vec<&Value> = shop["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| &w["code"])
        .collect();
    assert!(codes.contains(&&json!("no_signable_admin")), "{codes:?}");
}

async fn signer_kids(env: &Env, id: &str) -> Vec<String> {
    let sock = env.root.join("run/niobiumm/signer/signer.sock");
    let mut s = SignerClient::connect(&sock, env.uid).await.unwrap();
    let r = s
        .call(SignerRequest::KeyList { realm_id: rid(id) })
        .await
        .unwrap();
    r["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn two_concurrent_finalises_one_wins() {
    let (_l, r, id) = scenario(shop_spec(), "", async |_, _| {}).await;
    let (mut a, mut b) = (r.admin.connect().await, r.admin.connect().await);
    let req = common::req("restore.finalise", json!({"realm": "shop"}));
    a.send(&req).await;
    b.send(&req).await;
    let (x, y) = (a.recv().await, b.recv().await);
    let (won, lost) = if x["ok"] == true { (x, y) } else { (y, x) };
    assert_schema(
        "restore.finalise",
        SchemaKind::Result,
        &ok("restore.finalise", &won),
    );
    let (code, field) = refused(&lost);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/realm"))
    );
    assert_eq!(
        lost["error"]["message"],
        "Realm shop isn't waiting for a restore to be finalised."
    );
    assert_eq!(signer_kids(&r.env, &id).await.len(), 2);
    assert_file_valid(&r.env.journal_path(&id), JournalKind::Realm);
}

/// 1,000 members and 50,000 journal lines staged after the snapshot, so the replay walks
/// them all. `test-hooks` can't compile in release (the release feature guard), so it runs optimised.
#[tokio::test]
#[ignore = "perf, reported not gated; build optimised: CARGO_PROFILE_DEV_OPT_LEVEL=3 CARGO_PROFILE_DEV_DEBUG=0 cargo test -p nbm-admin --features test-hooks --test finalise_scenarios -- --ignored finalise_1000 --nocapture"]
async fn finalise_1000_members_50k_lines_timed() {
    let l = live().await;
    let id = shop(&l).await;
    let mut members = String::from("BEGIN;\n");
    for i in 0..1000 {
        members.push_str(&member_sql(&format!("01jf{i:022}"), "Member", false, 1, 1));
    }
    members.push_str("COMMIT;");
    sql(&l.env, &id, &members);
    let snap = snapshot(&l, "shop").await;
    let staging = Instant::now();
    for batch in 0..5 {
        let mut s = String::from("BEGIN;\n");
        for i in 0..10_000 {
            let n = batch * 10_000 + i;
            let subject = json!({"user_id": format!("01jf{:022}", n % 1000),
                                 "sid": format!("01jf{n:022}")});
            s.push_str(&staged_sql("session.ended", &subject, common::NOW));
        }
        s.push_str("COMMIT;");
        sql(&l.env, &id, &s);
        // Each flush re-reads the journal, so few big batches keep staging affordable.
        while int(&l.env, &id, "SELECT COUNT(*) FROM journal_outbox") > 0 {
            flush(&l, &id).await;
        }
    }
    println!("staged 50,000 lines in {:?}", staging.elapsed());
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    // The harness's 10 s reply bound is shorter than a debug-build run of this size, and the
    // admin's signer connection is closed by the signer after 30 s idle: a first attempt
    // that fails with that `internal` refusal changed nothing and is retried (timed apart).
    let mut res = Value::Null;
    let mut took = Duration::ZERO;
    for attempt in 1..=2 {
        let start = Instant::now();
        // The intent file appears when the checks (the scans) are over.
        let intent = r.env.lib(&format!("witness/{id}.intent"));
        let watch = tokio::spawn(async move {
            while !intent.exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            println!("checks done after {:?}", start.elapsed());
        });
        let mut c = r.admin.connect().await;
        let req = common::req("restore.finalise", json!({"realm": "shop"}));
        c.send(&req).await;
        let mut buf = Vec::new();
        tokio::io::AsyncBufReadExt::read_until(&mut c.r, b'\n', &mut buf)
            .await
            .unwrap();
        took = start.elapsed();
        watch.abort();
        let v: Value = serde_json::from_slice(&buf).unwrap();
        println!("attempt {attempt}: {took:?} ok={} {}", v["ok"], v["error"]);
        if v["ok"] == true {
            res = v["result"].clone();
            break;
        }
        assert_eq!(v["error"]["code"], "internal", "{v}");
    }
    println!("finalise: {took:?} ({res})");
    assert!(
        res["journal_entries_replayed"].as_u64().unwrap() >= 50_000,
        "{res}"
    );
    // Spec §6.1's 5 s is a target, reported above and not asserted.
}
