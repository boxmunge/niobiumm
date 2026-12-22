#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! A store put back under an open `restore.finalise` is never sealed: the run is
//! abandoned with its intent removed, and the next finalise starts over and resets it all.
//! Its own binary, with one sequential test: the fault observer is process-wide.
mod common;
use common::apply::*;
use common::restore::*;
use common::Env;
use nbm_testkit::seed::{holdings_sql, member_sql, HOLD_LIVE_SIDS};
use serde_json::json;
use std::path::{Path, PathBuf};

const U: &str = "01jf1000000000000000000001";
const V: &str = "01jf1000000000000000000002";

fn int(env: &Env, id: &str, sql: &str) -> i64 {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    c.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// What the operator does after a failed finalise: the snapshot goes back in place.
fn put_back(snap: &Path, store: &Path) {
    std::fs::copy(snap, store).unwrap();
    for ext in ["sqlite-wal", "sqlite-shm"] {
        let _ = std::fs::remove_file(store.with_extension(ext));
    }
}

/// Runtime rows that a finalise must leave dead: tables emptied, no invite still open.
fn runtime_rows(env: &Env, id: &str) -> i64 {
    let tables = [
        "sessions",
        "refresh_tokens",
        "families",
        "codes",
        "gate_sessions",
    ];
    let open = "SELECT COUNT(*) FROM invites WHERE consumed_at IS NULL AND voided_at IS NULL";
    let mut n = int(env, id, open);
    for t in tables.into_iter().chain(["ceremonies"]) {
        n += int(env, id, &format!("SELECT COUNT(*) FROM {t}"));
    }
    n
}

#[tokio::test]
async fn store_put_back_under_an_open_finalise_is_never_sealed() {
    for point in [
        "finalise.replayed",
        "finalise.keys_set",
        "finalise.anchored",
    ] {
        let l = live().await;
        let id = shop(&l).await;
        let seed = [
            member_sql(U, "Una", false, 1, 1),
            member_sql(V, "Vic", false, 1, 2),
            holdings_sql(U, V),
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
        rusqlite::Connection::open(l.env.store_path(&id))
            .unwrap()
            .execute_batch(&seed)
            .unwrap();
        let snap = snapshot(&l, "shop").await;
        let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
        let (from, store): (PathBuf, PathBuf) = (snap.clone(), r.env.store_path(&id));
        nbm_journal::fault::set_observer(Some(Box::new(move |name| {
            if name == point {
                put_back(&from, &store);
            }
        })));
        let v = finalise(&r.admin, json!({"realm": "shop"})).await;
        nbm_journal::fault::set_observer(None);
        assert_eq!(refused(&v), ("internal".into(), None), "{point}: {v}");
        let msg = v["error"]["message"].as_str().unwrap();
        let want = "The store of shop changed while restore.finalise was open";
        assert!(msg.starts_with(want), "{point}: {msg}");
        assert!(
            !r.env.lib(&format!("witness/{id}.intent")).exists(),
            "{point}"
        );
        assert!(
            runtime_rows(&r.env, &id) > 0,
            "{point}: the put-back store is unsealed"
        );
        assert_eq!(r.status_state().await, "awaiting_finalise", "{point}");

        let res = ok(
            "restore.finalise",
            &finalise(&r.admin, json!({"realm": "shop"})).await,
        );
        assert_eq!(r.status_state().await, "ready", "{point}");
        assert_eq!(res["sessions_ended"], 1, "{point}");
        assert_eq!(runtime_rows(&r.env, &id), 0, "{point}");
        let epoch = int(&r.env, &id, "SELECT restore_epoch FROM meta");
        let voided = "SELECT MIN(voided_at) FROM invites WHERE voided_at IS NOT NULL";
        assert_eq!(int(&r.env, &id, voided), epoch, "{point}");
        nbm_testkit::view::assert_consistent(&r.env.root, &id);
    }
}

trait State {
    async fn status_state(&self) -> String;
}

impl State for Restored {
    async fn status_state(&self) -> String {
        let s = self
            .admin
            .call("realm.status", json!({"realm": "shop"}))
            .await;
        ok("realm.status", &s)["state"].as_str().unwrap().to_owned()
    }
}
