#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! What restore.finalise accepts of a put-back store and of the configuration it rebuilds: a
//! store is placed by its snapshot's entry only while it holds that copy's member rows, and a
//! rebuilt configuration never takes a gate host another realm holds.
mod common;
use common::apply::*;
use common::restore::*;
use nbm_testkit::seed::member_sql;
use serde_json::{json, Value};

const U: &str = "01jf1000000000000000000001";

/// A put-back export whose member rows were changed afterwards is refused with
/// `snapshot_changed`, with or without a confirmed gap or a cut.
#[tokio::test]
async fn a_put_back_store_with_other_member_rows_is_not_placed() {
    let l = live().await;
    let id = shop(&l).await;
    let c = rusqlite::Connection::open(l.env.store_path(&id)).unwrap();
    c.execute_batch(&member_sql(U, "Una", false, 1, 1)).unwrap();
    drop(c);
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        let c = rusqlite::Connection::open(e.store_path(&id)).unwrap();
        c.execute_batch(&format!("INSERT INTO user_roles VALUES ('{U}', 'admin');"))
            .unwrap();
    })
    .await;
    let want = ("snapshot_changed".into(), Some("/args/realm".into()));
    let plain = finalise(&r.admin, json!({"realm": "shop"})).await;
    assert_eq!(refused(&plain), want, "{plain}");
    let msg = plain["error"]["message"].as_str().unwrap();
    assert!(msg.contains("doesn't hold the members"), "{plain}");
    let fix = plain["error"]["fix"].as_str().unwrap();
    assert!(
        fix.contains("§9.2 step 3") && !fix.contains("accept_journal_gap"),
        "{plain}"
    );
    // Accepting a gap doesn't make the store the snapshot, and a cut is refused the same way.
    let gap = finalise(
        &r.admin,
        json!({"realm": "shop", "accept_journal_gap": true}),
    )
    .await;
    assert_eq!(refused(&gap), want, "{gap}");
    let head = l.journal_lines(&id).len();
    let cut = finalise(&r.admin, json!({"realm": "shop", "replay_until_seq": head})).await;
    assert_eq!(refused(&cut), want, "{cut}");
}

/// The same export, unchanged, is placed and finalised as `complete`.
#[tokio::test]
async fn an_unchanged_put_back_export_is_placed() {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let done = ok(
        "restore.finalise",
        &finalise(&r.admin, json!({"realm": "shop"})).await,
    );
    assert_eq!(done["journal"], "complete");
}

fn blog_spec(route_host: &str) -> Value {
    json!({
        "auth_host": "blog-auth.example.com",
        "display_name": "Blog",
        "clients": [client("blog", &[], &[], json!([{"host": route_host, "route_id": "web", "roles": []}]))]
    })
}

/// A finalise parked because its rebuilt configuration names a gate host blog took since.
async fn parked_finalise() -> (Restored, String, Value) {
    let l = live().await;
    let id = shop(&l).await;
    ok(
        "realm.apply",
        &l.apply(args("blog", 0, blog_spec("blog.example.com"), None))
            .await,
    );
    let snap = snapshot(&l, "shop").await;
    let old_journal = l.env.root.join("old-journal.jsonl");
    std::fs::copy(l.env.journal_path(&id), &old_journal).unwrap();
    let mut spec = shop_spec();
    spec["clients"][0]["gate_routes"][0]["host"] = json!("shop2.example.com");
    ok("realm.apply", &l.apply(args("shop", 1, spec, None)).await);
    ok(
        "realm.apply",
        &l.apply(args("blog", 1, blog_spec("shop.example.com"), None))
            .await,
    );
    let r = restore(&l.env, &id, &snap, Signer::Plain, |e| {
        std::fs::copy(&old_journal, e.journal_path(&id)).unwrap();
        for ext in ["head", "gen"] {
            std::fs::remove_file(e.lib(&format!("witness/{id}.{ext}"))).unwrap();
        }
    })
    .await;
    let gap = json!({"realm": "shop", "accept_journal_gap": true});
    let held = finalise(&r.admin, gap.clone()).await;
    assert_eq!(
        refused(&held),
        ("conflict".into(), Some("/args/realm".into())),
        "{held}"
    );
    let msg = held["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("shop.example.com") && msg.contains("blog"),
        "{held}"
    );
    assert!(r.env.lib(&format!("witness/{id}.intent")).exists());
    // Parked: the tick and recovery's retry leave it until it is called again.
    let realm = common::rid(&id);
    assert!(r.admin.ctx.parked.is_parked(&realm));
    assert!(nbm_admin::recover::recover_realm(&r.admin.ctx, realm)
        .await
        .is_none());
    assert!(r.env.lib(&format!("witness/{id}.intent")).exists());
    (r, id, gap)
}

/// A journal older than the box (an off-box copy on a rebuilt box) names a gate host another
/// realm took since: the configuration is not written and the finalise stays open.
#[tokio::test]
async fn a_rebuilt_configuration_never_takes_a_gate_host_another_realm_holds() {
    let (r, id, gap) = parked_finalise().await;
    let realm = common::rid(&id);
    // Reports and refusals say what it waits for, not that it is being retried.
    let h = r.admin.call("health", json!({})).await;
    let waits = h["result"]["realms"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|x| x["warnings"].as_array().unwrap().clone())
        .any(|w| {
            w["code"] == "intent_open"
                && w["message"].as_str().unwrap().contains("shop.example.com")
        });
    assert!(waits, "{h}");
    let v = r
        .admin
        .call("invite.create", json!({"realm": "shop"}))
        .await;
    assert_eq!(v["error"]["code"], "conflict", "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("shop.example.com"),
        "{v}"
    );
    // Once blog lets the host go, calling again resumes it.
    ok(
        "realm.apply",
        &r.admin
            .call(
                "realm.apply",
                args("blog", 2, blog_spec("blog3.example.com"), None),
            )
            .await,
    );
    ok("restore.finalise", &finalise(&r.admin, gap).await);
    assert!(!r.admin.ctx.parked.is_parked(&realm));
}

/// A parked finalise doesn't keep the owner from retiring the realm: realm.tombstone takes
/// its record with the rest of the realm.
#[tokio::test]
async fn a_realm_with_a_parked_finalise_can_be_tombstoned() {
    let (r, id, _) = parked_finalise().await;
    ok(
        "realm.tombstone",
        &r.admin
            .call(
                "realm.tombstone",
                json!({"realm": "shop", "confirm": "shop"}),
            )
            .await,
    );
    for f in ["intent", "intent.retiring", "finalise-members"] {
        assert!(!r.env.lib(&format!("witness/{id}.{f}")).exists(), "{f}");
    }
}
