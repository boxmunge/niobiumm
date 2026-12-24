#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! `export.snapshot`'s one deadline, the realm's lock during the copy, and how an export
//! ends when it runs out of time, when admin stops and when its client leaves.
mod common;
use common::run_dir::{admin_dir, ends_file, note, wait_started};
use common::tick::{call, ctx_for, events, Moving, USER};
use common::views::{codes, health_realm, ok, two_realms};
use common::{req, Admin, Env, RealmOpts, NOW, SHOP};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Makes the store large enough to be copied in several steps.
fn fatten(env: &Env, id: &str) {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    let tx = c.unchecked_transaction().unwrap();
    for n in 0..2500u32 {
        tx.execute(
            "INSERT INTO users VALUES (?1, ?2, ?3, 'active', 0, 1, 1)",
            rusqlite::params![
                format!("fat{n:023}"),
                (u128::from(n) | (1 << 120)).to_be_bytes().to_vec(),
                "n".repeat(1200)
            ],
        )
        .unwrap();
    }
    tx.commit().unwrap();
}

fn hook(env: &Env, name: &str, ms: u64) {
    std::fs::create_dir_all(admin_dir(env)).unwrap();
    std::fs::write(admin_dir(env).join(name), ms.to_string()).unwrap();
}

fn unhook(env: &Env, name: &str) {
    std::fs::remove_file(admin_dir(env).join(name)).unwrap();
}

fn export_names(env: &Env) -> Vec<String> {
    std::fs::read_dir(env.lib("export"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

fn has_partial(env: &Env) -> bool {
    export_names(env).iter().any(|n| n.contains(".partial-"))
}

/// Waits until the copy has begun (its partial file exists).
async fn wait_for_partial(env: &Env) {
    let until = Instant::now() + Duration::from_secs(20);
    while !has_partial(env) {
        assert!(Instant::now() < until, "the copy never began");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn shop() -> Value {
    json!({"realm": "shop"})
}

fn admin_on(env: &Env, ctx: Arc<nbm_admin::Ctx>) -> Admin {
    Admin {
        sock: env.root.join("run/niobiumm/admin/admin.sock"),
        ctx,
        recovery: Vec::new(),
    }
}

/// The realm's other ops run while its store is copied, and the copy holds the store as it
/// was when the copy began; `snapshot.taken` comes after their lines.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_realms_ops_run_while_its_store_is_copied() {
    let (env, _signer) = two_realms().await;
    fatten(&env, SHOP);
    rusqlite::Connection::open(env.store_path(SHOP))
        .unwrap()
        .execute_batch(&nbm_testkit::seed::member_sql(
            USER, "Member", false, 1, NOW,
        ))
        .unwrap();
    hook(&env, "test-copy-step-pause-ms", 1500);
    let ctx = Arc::new(ctx_for(&env, Moving::at(NOW)).await);
    let export = {
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move { call(&ctx, "export.snapshot", shop()).await })
    };
    wait_for_partial(&env).await;
    let disabled = tokio::time::timeout(
        Duration::from_secs(1),
        call(
            &ctx,
            "member.disable",
            json!({"realm": "shop", "user_id": USER}),
        ),
    )
    .await
    .expect("member.disable waited for the copy");
    ok("member.disable", &disabled);
    assert!(!export.is_finished());
    let r = ok("export.snapshot", &export.await.unwrap());
    let (head, taken) = (
        r["journal_head"]["seq"].as_u64().unwrap(),
        r["taken_seq"].as_u64().unwrap(),
    );
    assert!(taken > head + 1, "{r}");
    let copy = env.lib(&format!("export/{}", r["file"].as_str().unwrap()));
    let state = |p: &std::path::Path| -> String {
        rusqlite::Connection::open(p)
            .unwrap()
            .query_row("SELECT state FROM users WHERE user_id = ?1", [USER], |r| {
                r.get(0)
            })
            .unwrap()
    };
    assert_eq!(state(&copy), "active");
    assert_eq!(state(&env.store_path(SHOP)), "disabled");
}

/// A copy that runs out of the op's time answers `export_too_slow`, keeps nothing and is
/// warned of in `health` until an export finishes within half the time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_out_of_time_answers_export_too_slow_until_one_finishes() {
    let (env, _signer) = two_realms().await;
    fatten(&env, SHOP);
    hook(&env, "test-export-deadline-ms", 1200);
    hook(&env, "test-copy-step-pause-ms", 1000);
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    let v = call(&ctx, "export.snapshot", shop()).await;
    assert_eq!(v["error"]["code"], "export_too_slow", "{v}");
    assert_eq!(v["error"]["field"], "/args/realm");
    let m = v["error"]["message"].as_str().unwrap();
    assert!(m.contains("MB/s") && m.contains("bytes"), "{m}");
    assert!(export_names(&env).is_empty(), "{:?}", export_names(&env));
    assert!(!events(&env, SHOP).contains(&"snapshot.taken".to_owned()));
    let warned =
        |h: &Value| codes(&health_realm(h, "shop")["warnings"]).contains(&"store_export_slow");
    assert!(warned(&ok(
        "health",
        &call(&ctx, "health", json!({})).await
    )));
    unhook(&env, "test-export-deadline-ms");
    unhook(&env, "test-copy-step-pause-ms");
    ok(
        "export.snapshot",
        &call(&ctx, "export.snapshot", shop()).await,
    );
    assert!(!warned(&ok(
        "health",
        &call(&ctx, "health", json!({})).await
    )));
}

/// A stop during a copy ends it at its next step: the partial file goes, the client is told
/// to retry, and the stop charges no realm.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_during_a_copy_removes_its_partial_file() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    fatten(&env, SHOP);
    hook(&env, "test-copy-step-pause-ms", 3000);
    let cfg = nbm_admin::AdminConfig::new(env.root.clone(), env.uid);
    let server = nbm_admin::Server::bind(cfg).await.unwrap();
    let admin = admin_on(&env, server.ctx());
    wait_started(&admin.ctx).await;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(server.serve_until(async {
        let _ = stopped.await;
    }));
    let mut conn = admin.connect().await;
    conn.send(&req("export.snapshot", shop())).await;
    wait_for_partial(&env).await;
    stop.send(()).unwrap();
    let served = tokio::time::timeout(Duration::from_secs(10), serving)
        .await
        .expect("the stop waited for the copy")
        .unwrap();
    served.unwrap();
    assert!(export_names(&env).is_empty(), "{:?}", export_names(&env));
    let v = conn.recv().await;
    assert_eq!(v["error"]["code"], "store_settling", "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("stopping"),
        "{v}"
    );
    assert!(!note(&env).exists());
    assert!(!ends_file(&env).exists());
}

/// A client that leaves during a copy does not end the op: it still ends by its deadline
/// and leaves nothing in the export directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_leaves_during_a_copy_leaves_no_partial_file() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    fatten(&env, SHOP);
    hook(&env, "test-export-deadline-ms", 1500);
    hook(&env, "test-copy-step-pause-ms", 1000);
    let admin = env.start_admin(Duration::from_secs(30)).await;
    {
        let mut conn = admin.connect().await;
        conn.send(&req("export.snapshot", shop())).await;
        wait_for_partial(&env).await;
    }
    let until = Instant::now() + Duration::from_secs(10);
    while has_partial(&env) {
        assert!(Instant::now() < until, "the export ran past its deadline");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(export_names(&env).is_empty(), "{:?}", export_names(&env));
    let h = ok("health", &admin.call("health", json!({})).await);
    assert!(codes(&health_realm(&h, "shop")["warnings"]).contains(&"store_export_slow"));
}

/// The flush ahead of the copy is never stopped inside a commit: an export that runs out of
/// time while it flushes answers `store_settling` and leaves no open record, so the next
/// export runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_out_of_time_in_the_flush_leaves_no_open_record() {
    let (env, _signer) = two_realms().await;
    {
        let mut store = nbm_store::open_store(
            &env.store_path(SHOP),
            &common::rid(SHOP),
            nbm_store::OpenMode::Front,
        )
        .unwrap();
        let row = json!({"event": "user.created", "subject": {"user_id": USER},
            "claimed_at": NOW, "claimed_actor": {"kind": "system"}})
        .to_string();
        store
            .write_tx(|tx| {
                for _ in 0..6000 {
                    nbm_store::outbox::stage(tx, row.as_bytes())?;
                }
                Ok(())
            })
            .unwrap();
    }
    hook(&env, "test-export-deadline-ms", 150);
    let ctx = ctx_for(&env, Moving::at(NOW)).await;
    let v = call(&ctx, "export.snapshot", shop()).await;
    assert_eq!(v["error"]["code"], "store_settling", "{v}");
    let intent = env.lib(&format!("witness/{SHOP}.intent"));
    assert!(!intent.exists(), "an open record was left");
    unhook(&env, "test-export-deadline-ms");
    ok(
        "export.snapshot",
        &call(&ctx, "export.snapshot", shop()).await,
    );
}

/// Out of time after the copy (the realm's lock taken by other work meanwhile): a copy that
/// used most of the time answers `export_too_slow`, a short one `store_settling`; either way
/// `health` warns that the export ran out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_out_of_time_after_the_copy_is_judged_by_the_copys_share() {
    for (pause, deadline, want) in [
        (700, 3000, "export_too_slow"),
        (100, 10_000, "store_settling"),
    ] {
        let (env, _signer) = two_realms().await;
        fatten(&env, SHOP);
        hook(&env, "test-export-deadline-ms", deadline);
        hook(&env, "test-copy-step-pause-ms", pause);
        let ctx = Arc::new(ctx_for(&env, Moving::at(NOW)).await);
        let c = Arc::clone(&ctx);
        let export = tokio::spawn(async move { call(&c, "export.snapshot", shop()).await });
        wait_for_partial(&env).await;
        let held = ctx.locks.lock(&common::rid(SHOP)).await;
        let v = export.await.unwrap();
        drop(held);
        assert_eq!(v["error"]["code"], want, "{v}");
        let h = ok("health", &call(&ctx, "health", json!({})).await);
        let shop = health_realm(&h, "shop");
        assert!(
            codes(&shop["warnings"]).contains(&"store_export_slow"),
            "{shop}"
        );
    }
}

/// On a realm awaiting finalise the copy holds the realm's lock throughout, so a finalise or
/// another export of the realm waits for it rather than meeting the store mid-copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_of_a_realm_awaiting_finalise_keeps_the_realms_lock() {
    let (env, _signer) = two_realms().await;
    fatten(&env, SHOP);
    let gen = env.lib(&format!("witness/{SHOP}.gen"));
    std::fs::rename(&gen, gen.with_extension("aside")).unwrap();
    hook(&env, "test-copy-step-pause-ms", 500);
    let ctx = Arc::new(ctx_for(&env, Moving::at(NOW)).await);
    let c = Arc::clone(&ctx);
    let export = tokio::spawn(async move { call(&c, "export.snapshot", shop()).await });
    wait_for_partial(&env).await;
    let id = common::rid(SHOP);
    let early = tokio::time::timeout(Duration::from_millis(300), ctx.locks.lock(&id)).await;
    assert!(early.is_err(), "the realm's lock was free during the copy");
    let r = ok("export.snapshot", &export.await.unwrap());
    assert!(r.get("taken_seq").is_none(), "{r}");
    drop(ctx.locks.lock(&id).await);
}

/// Exports waiting for a realm locked for long hold no copy turn, so another realm's export
/// runs at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exports_waiting_for_a_locked_realm_leave_the_others_their_turn() {
    let (env, _signer) = two_realms().await;
    let ctx = Arc::new(ctx_for(&env, Moving::at(NOW)).await);
    let held = ctx.locks.lock(&common::rid(SHOP)).await;
    let waiting: Vec<_> = (0..2)
        .map(|_| {
            let c = Arc::clone(&ctx);
            tokio::spawn(async move { call(&c, "export.snapshot", shop()).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let blog = call(&ctx, "export.snapshot", json!({"realm": "blog"}));
    let r = tokio::time::timeout(Duration::from_secs(10), blog).await;
    ok(
        "export.snapshot",
        &r.expect("blog's export waited for shop's"),
    );
    drop(held);
    // The clock stands still, so the second copy of the same second finds the name taken.
    let mut done = Vec::new();
    for w in waiting {
        done.push(w.await.unwrap()["ok"].clone());
    }
    assert!(done.contains(&json!(true)), "{done:?}");
}
