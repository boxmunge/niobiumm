#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
//! The budget in code, in `deploy/compose.yaml` and in `contract/v2/resource-budget.json`
//! must agree, and every role's threads must fit its `pids_limit` with [`MARGIN`] to spare.
use super::*;
use serde_json::Value;

const COMPOSE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../deploy/compose.yaml"
));
const CONTRACT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contract/v2/resource-budget.json"
));

const ROLES: [Role; 3] = [Role::Signer, Role::Admin, Role::Front];

/// The value of `key: ` in `service`'s block of the reference compose file.
fn compose_value(service: &str, key: &str) -> String {
    let (_, rest) = COMPOSE
        .split_once(&format!("\n  {service}:\n"))
        .unwrap_or_else(|| panic!("no service {service} in compose.yaml"));
    // The service's block ends at the next line indented by exactly two spaces.
    let block: String = rest
        .lines()
        .take_while(|l| l.is_empty() || l.starts_with("    "))
        .map(|l| format!("{l}\n"))
        .collect();
    let (_, v) = block
        .split_once(&format!("\n    {key}: "))
        .or_else(|| block.split_once(&format!("    {key}: ")))
        .unwrap_or_else(|| panic!("{service} has no {key} in compose.yaml"));
    v.lines().next().unwrap().trim().to_owned()
}

fn contract_role(role: Role) -> Value {
    let doc: Value = serde_json::from_str(CONTRACT).expect("resource-budget.json parses");
    doc["roles"][role.name()].clone()
}

fn as_usize(v: &Value, what: &str) -> usize {
    usize::try_from(
        v.as_u64()
            .unwrap_or_else(|| panic!("{what} is not a count: {v}")),
    )
    .unwrap()
}

#[test]
fn every_role_fits_its_pids_limit_with_margin() {
    for role in ROLES {
        let b = budget(role);
        assert!(
            b.min_pids_limit() + MARGIN <= b.pids_limit,
            "{}: {} threads + {} for a health check + margin {MARGIN} exceed pids_limit {}",
            role.name(),
            b.threads.total(),
            HEALTHCHECK.total(),
            b.pids_limit
        );
    }
}

#[test]
fn compose_limits_match_the_budget() {
    for role in ROLES {
        let (name, b) = (role.name(), budget(role));
        let pids: usize = compose_value(name, "pids_limit").parse().unwrap();
        assert_eq!(pids, b.pids_limit, "{name}: compose pids_limit");
        let mem = compose_value(name, "mem_limit");
        assert_eq!(
            mem,
            format!("{}m", b.mem_limit_mib),
            "{name}: compose mem_limit"
        );
    }
}

/// Front's descriptor limit covers its connection cap with room for its stores, and no role is
/// left down by Docker after a crash or a reboot.
#[test]
fn compose_front_nofile_covers_its_connections() {
    let v = compose_value("front", "nofile");
    assert_eq!(v, "{ soft: 1024, hard: 1024 }", "front: compose nofile");
    // Three descriptors (store, -wal, -shm) for each open store, for at least 200 realms.
    let cap = nbm_front::http::serve::MAX_CONNECTIONS;
    assert!(
        cap + 3 * 200 + 32 <= 1024,
        "MAX_CONNECTIONS {cap} outgrew nofile 1024"
    );
    assert!(
        COMPOSE.contains("\n  restart: unless-stopped\n"),
        "restart policy"
    );
}

#[test]
fn contract_budget_matches_the_code() {
    let doc: Value = serde_json::from_str(CONTRACT).expect("resource-budget.json parses");
    let hc = &doc["healthcheck"];
    assert_eq!(hc["runtime"], "current_thread", "healthcheck runtime");
    assert_eq!(
        as_usize(&hc["worker_threads"], "healthcheck"),
        HEALTHCHECK.workers
    );
    assert_eq!(
        as_usize(&hc["max_blocking_threads"], "healthcheck"),
        HEALTHCHECK.max_blocking
    );
    assert_eq!(as_usize(&hc["threads"], "healthcheck"), HEALTHCHECK.total());
    for role in ROLES {
        let (name, b, c) = (role.name(), budget(role), contract_role(role));
        let runtime = if b.threads.workers == 0 {
            "current_thread"
        } else {
            "multi_thread"
        };
        assert_eq!(c["runtime"], runtime, "{name}: runtime");
        let field = |k: &str| as_usize(&c[k], &format!("{name}.{k}"));
        assert_eq!(
            field("worker_threads"),
            b.threads.workers,
            "{name}: workers"
        );
        assert_eq!(
            field("max_blocking_threads"),
            b.threads.max_blocking,
            "{name}: max_blocking_threads"
        );
        assert_eq!(c["other_threads"]["main"], 1, "{name}: main thread");
        assert_eq!(
            as_usize(&c["other_threads"]["healthcheck"], name),
            HEALTHCHECK.total(),
            "{name}: healthcheck threads"
        );
        assert_eq!(field("min_pids_limit"), b.min_pids_limit(), "{name}: min");
        assert_eq!(
            field("recommended_pids_limit"),
            b.pids_limit,
            "{name}: pids_limit"
        );
        assert_eq!(
            c["recommended_mem_limit_mib"].as_u64(),
            Some(b.mem_limit_mib),
            "{name}: mem_limit"
        );
    }
}

/// The runtime really has the budgeted shape, whatever the host's CPU count.
#[test]
fn runtimes_build_with_the_budgeted_workers() {
    for role in ROLES {
        for mode in [Mode::Run, Mode::Healthcheck] {
            let rt = build(role, mode).unwrap();
            let want = match mode {
                Mode::Run => budget(role).threads.workers.max(1),
                Mode::Healthcheck => 1,
            };
            assert_eq!(rt.metrics().num_workers(), want, "{} {mode:?}", role.name());
        }
    }
}
