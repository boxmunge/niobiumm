#![allow(clippy::arithmetic_side_effects)]
//! Spec §15 idle budgets, measured on the release image (`NBM_IMAGE`): with 64
//! idle realms the three containers together hold at most 40 MB, and each idle realm costs at
//! most 200 KB (decimal units).
//!
//! Two stacks, one realm and 64 realms, run side by side on private networks,
//! so one real idle-close wait serves both: the release image has no test flags, so the wait
//! is `IDLE_CLOSE` plus the closer's period plus a margin. A host-side test-hooks harness provisions the realms and SQL adds the members.
use crate::stack::{image_inspect, image_ref, record, Stack, SERVICES};
use crate::wire::{cookie_value, gate_request, install, member_rows, Conn, AUTH};
use nbm_testkit::{Harness, Role};
use serde_json::json;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_niobiumm");
const MEMBERS: usize = 10;
const BUDGET_TOTAL: u64 = 40_000_000;
const BUDGET_PER_REALM: u64 = 200_000;
/// The closer runs every `min(IDLE_CLOSE, 60 s)`; 30 s of margin on top.
const IDLE_WAIT: Duration = Duration::from_secs(nbm_front::IDLE_CLOSE.as_secs() + 60 + 30);

fn site(k: usize) -> String {
    format!("g{k:02}.example.com")
}

/// The per-realm figure, `(sum64 - sum1) / 63`. A 64-realm stack that measured less than the
/// 1-realm one makes the figure meaningless: that fails, it never underflows into a pass.
pub fn per_realm(sum1: u64, sum64: u64) -> u64 {
    sum64.checked_sub(sum1).unwrap_or_else(|| {
        panic!("the 64-realm stack measured less than the 1-realm stack ({sum64} < {sum1} bytes)")
    }) / 63
}

/// `n` realms `r<NN>`, each with client `app`, the gate route `(g<NN>.example.com, web,
/// [member])` and ten members; member 0 holds a session and a gate session.
fn seed_realms(n: usize) -> Harness {
    let mut h = Harness::start(BIN, &[Role::Signer, Role::Admin]);
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after the epoch")
            .as_secs(),
    )
    .expect("seconds fit i64");
    let mut stores = Vec::new();
    for k in 0..n {
        let (slug, host) = (format!("r{k:02}"), site(k));
        let client = json!({
            "label": "app", "redirect_uris": [format!("https://{host}/auth/callback")],
            "post_logout_redirect_uris": [], "allowed_roles": ["member"],
            "gate_routes": [{"host": host, "route_id": "web", "roles": ["member"]}],
        });
        let spec = json!({"auth_host": AUTH, "display_name": slug, "roles": ["member"],
            "clients": [client]});
        let applied = h.admin(
            "realm.apply",
            json!({"realm": slug, "expected_revision": 0, "spec": spec, "mint_for": "app"}),
        );
        h.note_secret(
            applied["secret"]["client_secret"]
                .as_str()
                .expect("minted secret"),
        );
        let id = h.admin("realm.status", json!({"realm": slug}))["realm_id"]
            .as_str()
            .expect("realm_id")
            .to_owned();
        let store = h.lib(&format!("data/realms/{id}.sqlite"));
        let mut sql = String::from("BEGIN;\n");
        for i in 0..MEMBERS {
            let cookie = (i == 0).then(|| cookie_value(k));
            sql.push_str(&member_rows(i, i + 1, now, &host, cookie.as_deref()));
        }
        sql.push_str("COMMIT;\n");
        rusqlite::Connection::open(&store)
            .expect("open the realm store")
            .execute_batch(&sql)
            .expect("seed the realm store");
        stores.push(store);
    }
    for r in [Role::Admin, Role::Signer] {
        h.kill(r);
    }
    for store in &stores {
        rusqlite::Connection::open(store)
            .expect("reopen the realm store")
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("checkpoint the realm store");
    }
    h
}

/// One gate check per realm: opens each store and configuration in `front`.
fn touch_each(s: &Stack, n: usize) {
    let token = s.proxy_token();
    let mut conn = Conn::open(&s.front_addr());
    for k in 0..n {
        let (status, head) = conn.exchange(&gate_request(&site(k), &cookie_value(k), &token));
        assert_eq!(status, 200, "realm r{k:02}: {head}");
    }
}

/// The summed `memory.current` of the three containers; each container's figures recorded.
fn measure(s: &Stack, label: &str, report: &mut Vec<String>) -> u64 {
    let mut sum = 0u64;
    for svc in SERVICES {
        let m = s.memory(svc);
        let line = format!(
            "idle {label} {svc}: memory.current {} anon {} file {} kernel {}",
            m.current, m.anon, m.file, m.kernel
        );
        record(&line);
        report.push(line);
        sum = sum.checked_add(m.current).expect("memory sum fits u64");
    }
    sum
}

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the container-proofs workflow"]
fn idle_rss_within_budget_64_realms() {
    // Only the shipped image is measured.
    let labels = &image_inspect()["Config"]["Labels"];
    assert_eq!(
        labels["niobiumm.build"], "release",
        "NBM_IMAGE is not the release build: {labels}"
    );
    let image = image_ref();
    let (one, many) = (seed_realms(1), seed_realms(64));
    let a = Stack::prepare_private("rss1", &image);
    let b = Stack::prepare_private("rss64", &image);
    install(&one.root, a.root());
    install(&many.root, b.root());
    drop((one, many));
    // Both stacks map the same image files, and cgroup v2 charges a shared page-cache page to
    // the cgroup that faults it first. The 64-realm stack goes first, so it carries the shared
    // pages: the total is then conservative, and the per-realm figure overstated, never under.
    b.up_wait();
    touch_each(&b, 64);
    a.up_wait();
    touch_each(&a, 1);
    std::thread::sleep(IDLE_WAIT);

    let mut report = Vec::new();
    let sum1 = measure(&a, "1 realm", &mut report);
    let sum64 = measure(&b, "64 realms", &mut report);
    let per = per_realm(sum1, sum64);
    let totals = format!(
        "idle totals (release image, after {IDLE_WAIT:?}): 1 realm {sum1} B, 64 realms {sum64} B, \
         per realm {per} B (budgets {BUDGET_TOTAL} B and {BUDGET_PER_REALM} B)"
    );
    record(&totals);
    report.push(totals);
    let all = report.join("\n");
    assert!(sum64 <= BUDGET_TOTAL, "64-realm total over budget:\n{all}");
    assert!(
        per <= BUDGET_PER_REALM,
        "per-realm figure over budget:\n{all}"
    );
}

#[test]
#[should_panic(expected = "64-realm stack measured less")]
fn per_realm_delta_refuses_negative() {
    per_realm(10, 9);
}

#[test]
fn per_realm_divides_by_63() {
    assert_eq!(per_realm(1_000, 64_000), 1_000);
}
