#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
//! Each role runs no more threads than `contract/v2/resource-budget.json` allows, however
//! many CPUs the host has. `TOKIO_WORKER_THREADS=64` stands in for a 64-CPU host: a runtime
//! sized by default would start 64 workers, the fixed budget ignores it. Linux only: the
//! thread count comes from `/proc/<pid>/task`.
#![cfg(target_os = "linux")]
mod support;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use support::{apply_args, spec, BIN};

const MANY_CPUS: [(&str, &str); 1] = [("TOKIO_WORKER_THREADS", "64")];

fn budget(role: Role) -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contract/v2/resource-budget.json"
    );
    let doc: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    doc["roles"][role.name()].clone()
}

fn threads(h: &Harness, role: Role) -> u64 {
    let dir = format!("/proc/{}/task", h.pid(role));
    let n = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{dir}: {e}"))
        .count();
    u64::try_from(n).unwrap()
}

#[test]
fn roles_keep_to_their_thread_budget_on_a_many_cpu_host() {
    let mut h = Harness::new(BIN);
    for role in [Role::Signer, Role::Admin, Role::Front] {
        h.spawn(role, &MANY_CPUS);
    }
    // Work that reaches the blocking pools: a realm (store jobs and signer calls from them)
    // and every health check.
    h.admin(
        "realm.apply",
        apply_args("shop", 0, spec("shop", "shop.example.com"), Some("shop")),
    );
    h.admin("member.list", json!({"realm": "shop"}));
    for role in [Role::Signer, Role::Admin, Role::Front] {
        assert!(h.healthcheck(role).0, "{} unhealthy", role.name());
    }
    for role in [Role::Signer, Role::Admin, Role::Front] {
        let b = budget(role);
        let workers = b["worker_threads"].as_u64().unwrap();
        let most = 1 + workers + b["max_blocking_threads"].as_u64().unwrap();
        let n = threads(&h, role);
        assert!(
            n <= most,
            "{}: {n} threads, budget {most} (resource-budget.json)",
            role.name()
        );
        assert!(
            n > workers,
            "{}: {n} threads, fewer than its workers",
            role.name()
        );
    }
}
