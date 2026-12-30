#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod common;
use common::views::*;
use common::*;
use nbm_store::outbox;
use nbm_testkit::assert_error_envelope;
use serde_json::{json, Value};
use std::time::Duration;

const LONG: Duration = Duration::from_secs(30);

#[tokio::test]
async fn realm_list_is_sorted_by_slug_and_matches_the_schema() {
    let (env, _s) = two_realms().await;
    let admin = env.start_admin(LONG).await;
    let r = ok("realm.list", &admin.call("realm.list", json!({})).await);
    let rows = r["realms"].as_array().unwrap();
    assert_eq!(
        rows.iter()
            .map(|x| x["realm"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["blog", "shop"]
    );
    assert_eq!(rows[1]["realm_id"], SHOP);
    assert_eq!(rows[1]["state"], "ready");
    assert_eq!(rows[1]["display_name"], "shop realm");
    assert_eq!(
        (
            rows[1]["revision"].clone(),
            rows[1]["clients"].clone(),
            rows[1]["users_active"].clone()
        ),
        (json!(4), json!(1), json!(0))
    );
    assert_eq!(rows[1]["auth_host"], "auth.example.com");
}

#[tokio::test]
async fn realm_status_of_a_ready_realm() {
    let (env, _s) = two_realms().await;
    let admin = env.start_admin(LONG).await;
    let r = ok(
        "realm.status",
        &admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(r["realm_id"], SHOP);
    assert_eq!(r["issuer"], "https://auth.example.com/r/shop");
    assert_eq!(r["state"], "ready");
    assert_eq!(r["revision"], 4);
    assert_eq!(
        r["session"],
        json!({"idle_seconds": 864_000, "absolute_seconds": 2_592_000})
    );
    assert_eq!(r["brand"], json!({}));
    assert_eq!(r["brand_assets_missing"], json!([]));
    assert_eq!(
        r["roles"],
        json!([{"name": "admin", "state": "active", "disabled_at": null, "assigned_users": 0}])
    );
    assert_eq!(r["clients"][0]["has_secret"], false);
    assert_eq!(r["clients"][0]["secret_rotated_at"], Value::Null);
    assert_eq!(
        r["users"],
        json!({"active": 0, "disabled": 0, "invited": 0})
    );
    assert_eq!(
        (
            r["realm_admins"].clone(),
            r["realm_admins_signable"].clone()
        ),
        (json!(0), json!(0))
    );
    assert_eq!(r["keys"]["active_since"], "2025-12-17T19:35:00Z");
    assert_eq!(r["created_at"], "2025-12-17T19:33:20Z");
    assert_eq!(r["finalised_at"], Value::Null);
    assert_ne!(r["keys"]["active_kid"], r["keys"]["next_kid"]);
}

#[tokio::test]
async fn unknown_and_tombstoned_realms_are_refused() {
    let (env, _s) = two_realms().await;
    // Retire blog before admin takes the journal.
    env.instance()
        .append_tombstoned(NOW, &nbm_journal::Actor::Socket("t"), &rid(BLOG))
        .unwrap();
    let admin = env.start_admin(LONG).await;
    let r = admin.call("realm.status", json!({"realm": "nope"})).await;
    assert_error_envelope(&r);
    assert_eq!(
        (r["error"]["code"].clone(), r["error"]["field"].clone()),
        (json!("realm_not_found"), json!("/args/realm"))
    );
    let r = admin.call("realm.status", json!({"realm": "blog"})).await;
    assert_error_envelope(&r);
    assert_eq!(r["error"]["code"], "realm_tombstoned");
    let list = ok("realm.list", &admin.call("realm.list", json!({})).await);
    assert_eq!(list["realms"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn health_of_ready_realms() {
    let (env, _s) = two_realms().await;
    let admin = env.start_admin(LONG).await;
    let h = ok("health", &admin.call("health", json!({})).await);
    assert_eq!(
        (
            h["contract"].clone(),
            h["store_schema"].clone(),
            h["signer"].clone()
        ),
        (json!(2), json!(nbm_store::STORE_SCHEMA), json!("ok"))
    );
    assert_eq!(h["journal_writable"], true);
    assert_eq!(h["warnings"], json!([]));
    let shop = health_realm(&h, "shop");
    assert_eq!(shop["state"], "ready");
    assert_eq!(shop["journal_last_seq"], 2);
    assert_eq!(shop["journal_last_at"], "2025-12-19T10:40:00Z");
    assert_eq!(shop["journal_pending"], 0);
    assert_eq!(shop["journal_head_ok"], true);
    assert_eq!(shop["keys_consistent"], true);
    assert_eq!(shop["store_schema"], nbm_store::STORE_SCHEMA);
    // With no members yet, nobody can sign in as realm admin (the correct warning).
    assert_eq!(codes(&shop["warnings"]), ["no_signable_admin"]);
    assert_eq!(shop["key_rotation_due_at"], "2026-03-17T19:35:00Z");
}

#[tokio::test]
async fn health_lists_unknown_store_top_level() {
    let (env, _s) = two_realms().await;
    std::fs::write(env.store_path(STRANGER), b"not a database").unwrap();
    std::fs::write(env.store_path(STRANGER).with_extension("sqlite-wal"), b"x").unwrap();
    let admin = env.start_admin(LONG).await;
    let h = ok("health", &admin.call("health", json!({})).await);
    let w = h["warnings"].as_array().unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0]["code"], "unknown_store");
    assert!(w[0]["message"]
        .as_str()
        .unwrap()
        .contains(&format!("{STRANGER}.sqlite")));
    // It belongs to no realm: not listed, and no realm carries the warning.
    let list = ok("realm.list", &admin.call("realm.list", json!({})).await);
    assert!(!list.to_string().contains(STRANGER));
    assert!(!h["realms"].to_string().contains(STRANGER));
}

#[tokio::test]
async fn health_counts_pending_journal_lines_and_flags_inconsistent_keys() {
    let (env, mut signer) = two_realms().await;
    // Rows staged after start-up stay pending: only a marker or the tick flushes them.
    let admin = env.start_admin(LONG).await;
    let mut store = nbm_store::open_store(
        &env.store_path(SHOP),
        &rid(SHOP),
        nbm_store::OpenMode::Admin,
    )
    .unwrap();
    store
        .write_tx(|tx| outbox::stage(tx, b"{}").map(|_| ()))
        .unwrap();
    store
        .write_tx(|tx| outbox::stage(tx, b"{}").map(|_| ()))
        .unwrap();
    drop(store);
    // The signer gains a key the configuration doesn't list.
    signer
        .call(nbm_proto::SignerRequest::KeyGenerate {
            realm_id: rid(SHOP),
        })
        .await
        .unwrap();
    let h = ok("health", &admin.call("health", json!({})).await);
    let shop = health_realm(&h, "shop");
    assert_eq!(shop["journal_pending"], 2);
    assert_eq!(shop["keys_consistent"], false);
    assert_eq!(health_realm(&h, "blog")["keys_consistent"], true);
}

#[tokio::test]
async fn a_truncated_journal_is_head_not_ok() {
    let (env, _s) = two_realms().await;
    let path = env.journal_path(SHOP);
    let text = std::fs::read_to_string(&path).unwrap();
    let first = text.lines().next().unwrap();
    std::fs::write(&path, format!("{first}\n")).unwrap();
    let admin = env.start_admin(LONG).await;
    let h = ok("health", &admin.call("health", json!({})).await);
    let shop = health_realm(&h, "shop");
    assert_eq!(shop["journal_head_ok"], false);
    assert_eq!(shop["journal_last_seq"], 1);
    assert_eq!(
        shop["state"], "ready",
        "a short journal is reported, it doesn't change the state"
    );
}

#[tokio::test]
async fn missing_brand_asset_is_reported_in_status_and_health() {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    let hash = "ab".repeat(32);
    let brand = json!({"logo": {"sha256": hash, "alt": "Shop"}});
    env.make_realm(
        &mut signer,
        SHOP,
        "shop",
        RealmOpts {
            brand: Some(brand.clone()),
        },
    )
    .await;
    let admin = env.start_admin(LONG).await;
    let r = ok(
        "realm.status",
        &admin.call("realm.status", json!({"realm": "shop"})).await,
    );
    assert_eq!(r["brand_assets_missing"], json!([hash]));
    assert_eq!(r["brand"], brand);
    let h = ok("health", &admin.call("health", json!({})).await);
    assert!(codes(&health_realm(&h, "shop")["warnings"]).contains(&"brand_asset_missing"));
}

#[tokio::test]
async fn reads_do_not_wait_for_a_realm_lock() {
    let (env, _s) = two_realms().await;
    let admin = env.start_admin(LONG).await;
    let _held = admin.ctx.locks.lock(&rid(SHOP)).await;
    let r = tokio::time::timeout(Duration::from_secs(5), async {
        let a = admin.call("realm.status", json!({"realm": "shop"})).await;
        let b = admin.call("health", json!({})).await;
        let c = admin.call("realm.list", json!({})).await;
        (a, b, c)
    })
    .await
    .expect("reads must not wait for a held realm lock");
    ok("realm.status", &r.0);
    ok("health", &r.1);
    ok("realm.list", &r.2);
}

// ---- health warnings, refusals and references ----

fn now_secs() -> i64 {
    nbm_types::Clock::now(&nbm_types::SystemClock)
}

#[tokio::test]
async fn journal_refused_warns_for_24_hours_of_admin_clock() {
    let (env, _s) = two_realms().await;
    let now = now_secs();
    env.refuse_at(SHOP, now - 23 * 3600);
    env.refuse_at(BLOG, now - 25 * 3600);
    let admin = env.start_admin(LONG).await;
    let h = ok("health", &admin.call("health", json!({})).await);
    assert!(codes(&health_realm(&h, "shop")["warnings"]).contains(&"journal_refused"));
    assert!(!codes(&health_realm(&h, "blog")["warnings"]).contains(&"journal_refused"));
    assert_eq!(
        health_realm(&h, "shop")["state"],
        "ready",
        "a refusal never takes a realm offline"
    );
}

#[tokio::test]
async fn gen_file_with_newline_or_uppercase_is_a_mismatch() {
    let (env, _s) = two_realms().await;
    let shop = env.lib(&format!("witness/{SHOP}.gen"));
    let blog = env.lib(&format!("witness/{BLOG}.gen"));
    std::fs::write(&shop, format!("{}\n", hex(&GEN))).unwrap();
    std::fs::write(&blog, hex(&GEN).to_uppercase()).unwrap();
    let admin = env.start_admin(LONG).await;
    assert_eq!(
        status_of(&admin, "shop").await["state"],
        "awaiting_finalise"
    );
    assert_eq!(
        status_of(&admin, "blog").await["state"],
        "awaiting_finalise"
    );
}

#[tokio::test]
async fn a_missing_head_file_is_fine_only_for_a_genesis_store() {
    let (env, _s) = two_realms().await;
    for id in [SHOP, BLOG] {
        std::fs::remove_file(env.lib(&format!("witness/{id}.head"))).unwrap();
    }
    // SHOP's store is rewound to genesis; BLOG's has committed lines.
    let mut store = nbm_store::open_store(
        &env.store_path(SHOP),
        &rid(SHOP),
        nbm_store::OpenMode::Admin,
    )
    .unwrap();
    store
        .write_tx(|tx| {
            nbm_store::meta::set_journal_head(
                tx,
                nbm_store::Head {
                    seq: 0,
                    hash: [0; 32],
                },
            )
        })
        .unwrap();
    drop(store);
    let admin = env.start_admin(LONG).await;
    let shop = status_of(&admin, "shop").await;
    assert_eq!(shop["state"], "ready");
    assert_eq!(
        status_of(&admin, "blog").await["state"],
        "awaiting_finalise"
    );
    let h = ok("health", &admin.call("health", json!({})).await);
    assert_eq!(health_realm(&h, "shop")["journal_head_ok"], Value::Null);
}

#[tokio::test]
async fn health_with_the_signer_down_is_quick_and_reports_unknowns() {
    let env = Env::new();
    let (mut signer, rt) = env.start_killable_signer().await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    let admin = env.start_admin(LONG).await;
    rt.shutdown_background();
    let started = std::time::Instant::now();
    let h = ok("health", &admin.call("health", json!({})).await);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "took {:?}",
        started.elapsed()
    );
    assert_eq!(h["signer"], "unreachable");
    for slug in ["shop", "blog"] {
        assert_eq!(health_realm(&h, slug)["keys_consistent"], Value::Null);
    }
}

fn drop_active_key(env: &Env, id: &str) {
    let path = env.lib(&format!("config/{id}.json"));
    let mut cfg = nbm_store::read_config(&path, &rid(id)).unwrap();
    cfg.keys.retain(|k| k.state != nbm_store::KeyState::Active);
    nbm_store::write_config(&env.lib("config"), &cfg).unwrap();
}

#[tokio::test]
async fn a_configuration_without_an_active_key_is_awaiting_with_null_keys() {
    let (env, _s) = two_realms().await;
    drop_active_key(&env, SHOP);
    let admin = env.start_admin(LONG).await;
    let shop = status_of(&admin, "shop").await;
    assert_eq!(
        (shop["state"].clone(), shop["keys"].clone()),
        (json!("awaiting_finalise"), Value::Null)
    );
    assert_eq!(
        shop["display_name"], "shop realm",
        "the rest of the configuration is still reported"
    );
    let h = ok("health", &admin.call("health", json!({})).await);
    assert_eq!(health_realm(&h, "shop")["active_kid"], Value::Null);
    assert_eq!(health_realm(&h, "shop")["state"], "awaiting_finalise");
}

#[tokio::test]
async fn internal_refusals_carry_a_reference() {
    let (env, _s) = two_realms().await;
    let admin = env.start_admin(LONG).await;
    // An intent record admin can't read (a directory in its place) is an `internal` refusal.
    std::fs::create_dir(env.lib(&format!("witness/{SHOP}.intent"))).unwrap();
    let r = admin
        .call("restore.finalise", json!({"realm": "shop"}))
        .await;
    assert_error_envelope(&r);
    assert_eq!(r["error"]["code"], "internal", "{r}");
    let msg = r["error"]["message"].as_str().unwrap();
    let reference = msg
        .rsplit_once("(reference ")
        .unwrap()
        .1
        .trim_end_matches(')');
    assert_eq!(reference.len(), 12);
    assert!(reference.chars().all(|c| c.is_ascii_hexdigit()), "{msg}");
    // Other codes carry no reference.
    let r = admin.call("realm.status", json!({"realm": "nope"})).await;
    assert!(!r["error"]["message"]
        .as_str()
        .unwrap()
        .contains("reference"));
}

#[tokio::test]
async fn invalid_value_messages_are_plain_sentences() {
    let (env, _s) = two_realms().await;
    let admin = env.start_admin(LONG).await;
    for bad in [json!(5), json!(["a"]), json!(null)] {
        let r = admin.call("realm.status", json!({"realm": bad})).await;
        assert_error_envelope(&r);
        assert_eq!(r["error"]["code"], "invalid_value");
        let m = r["error"]["message"].as_str().unwrap();
        assert!(m.contains("/args/realm"), "{m}");
        for jargon in ["invalid type", "expected", "u8", "u64", "visit"] {
            assert!(!m.contains(jargon), "{m}");
        }
    }
    let r = admin.call("realm.status", json!({"realm": 5})).await;
    assert_eq!(
        r["error"]["message"],
        "The value at /args/realm must be a string."
    );
}

#[tokio::test]
async fn intent_open_is_warned_while_an_intent_file_exists() {
    let (env, _s) = two_realms().await;
    let rec = env.lib(&format!("witness/{SHOP}.intent"));
    std::fs::write(&rec, br#"{"op":"realm.prune"}"#).unwrap();
    let admin = env.start_admin(LONG).await;
    let h = ok("health", &admin.call("health", json!({})).await);
    let shop = &health_realm(&h, "shop")["warnings"];
    let open = shop
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["code"] == "intent_open");
    assert!(
        open.unwrap()["message"]
            .as_str()
            .unwrap()
            .contains("realm.prune"),
        "{h}"
    );
    assert!(!codes(&health_realm(&h, "blog")["warnings"]).contains(&"intent_open"));
    // A record that can't be read is reported as such, never as no record.
    std::fs::write(&rec, b"{}").unwrap();
    let h = ok("health", &admin.call("health", json!({})).await);
    let realm = health_realm(&h, "shop");
    let shop = codes(&realm["warnings"]);
    assert!(
        shop.contains(&"intent_unreadable") && !shop.contains(&"intent_open"),
        "{h}"
    );
}

/// A witness directory admin can search but not list holds up no realm: start-up finishes,
/// the other realm serves its ops, and the realm whose record can't be read reports it.
#[tokio::test]
async fn start_up_finishes_when_the_witness_directory_cant_be_listed() {
    use std::os::unix::fs::PermissionsExt;
    let (env, _s) = two_realms().await;
    std::fs::write(env.lib(&format!("witness/{SHOP}.intent")), b"{}").unwrap();
    let mode = |m| std::fs::set_permissions(env.lib("witness"), std::fs::Permissions::from_mode(m));
    mode(0o300).unwrap();
    let admin = env.start_admin(LONG).await;
    let h = ok("health", &admin.call("health", json!({})).await);
    let blog = admin.call("realm.status", json!({"realm": "blog"})).await;
    mode(0o750).unwrap();
    assert!(!codes(&h["warnings"]).contains(&"admin_starting"), "{h}");
    assert_eq!(ok("realm.status", &blog)["state"], "ready");
    let realm = health_realm(&h, "shop");
    assert!(
        codes(&realm["warnings"]).contains(&"intent_unreadable"),
        "{h}"
    );
}
