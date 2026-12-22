#![allow(clippy::arithmetic_side_effects)]
//! Spec §15: the gate check's latency with 1,000 live gate sessions is measured and reported
//! (p50, p95, p99). The 1 ms p95 in the spec is a target, never a pass/fail threshold.
//!
//! This measures the release IMAGE (`NBM_IMAGE`, built without `test-hooks`), so the
//! `compile_error!` that bars `test-hooks` from release builds never applies and no
//! `CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS` override is needed. Only the seeding runs in the debug
//! test binary; its speed does not enter the number.
//!
//! The rows are seeded outside the stack by a host-side harness running the test-hooks build of
//! the binary (the image job passes `--features test-hooks` to cargo, never to the image build), then copied into the stack's
//! mount root. The timing is client-observed over the host's bridge to `front`, so it includes
//! the network round trip and is conservative.
use crate::stack::{record, Stack};
use crate::wire::{cookie_value, gate_request, install, member_rows, Conn, AUTH};
use nbm_testkit::{Harness, Role};
use serde_json::json;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_niobiumm");
const SESSIONS: usize = 1_000;
const TIMED: usize = 2_000;
/// Timed checks must follow the warm-up by less than the once-a-minute touch interval.
const WITHIN: Duration = Duration::from_secs(60);
const SITE: &str = "site.example.com";

/// Provisions realm `acme` with the route `(SITE, web, [member])`, seeds the sessions and
/// stops the roles; the returned harness still owns the root holding the result.
fn seed() -> Harness {
    let mut h = Harness::start(BIN, &[Role::Signer, Role::Admin]);
    let client = json!({
        "label": "acme", "redirect_uris": [format!("https://{SITE}/auth/callback")],
        "post_logout_redirect_uris": [], "allowed_roles": ["member"],
        "gate_routes": [{"host": SITE, "route_id": "web", "roles": ["member"]}],
    });
    let spec = json!({
        "auth_host": AUTH, "display_name": "acme", "roles": ["member"], "clients": [client],
    });
    let applied = h.admin(
        "realm.apply",
        json!({"realm": "acme", "expected_revision": 0, "spec": spec, "mint_for": "acme"}),
    );
    h.note_secret(
        applied["secret"]["client_secret"]
            .as_str()
            .expect("minted secret"),
    );
    let id = h.admin("realm.status", json!({"realm": "acme"}))["realm_id"]
        .as_str()
        .expect("realm_id")
        .to_owned();
    let store = h.lib(&format!("data/realms/{id}.sqlite"));
    assert!(store.exists(), "no realm store at {}", store.display());
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after the epoch")
            .as_secs(),
    )
    .expect("seconds fit i64");
    let mut sql = String::from("BEGIN;\n");
    for i in 0..SESSIONS {
        sql.push_str(&member_rows(i, i + 1, now, SITE, Some(&cookie_value(i))));
    }
    sql.push_str("COMMIT;\n");
    rusqlite::Connection::open(&store)
        .expect("open the realm store")
        .execute_batch(&sql)
        .expect("seed the realm store");
    // Stop the roles (their logs are scanned on drop) and fold the write-ahead log in.
    for r in [Role::Admin, Role::Signer] {
        h.kill(r);
    }
    rusqlite::Connection::open(&store)
        .expect("reopen the realm store")
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .expect("checkpoint the realm store");
    h
}

#[test]
#[ignore = "container test: needs Docker, the built image and passwordless sudo; run by the CI image job"]
fn gate_check_latency_1000_sessions() {
    let seeded = seed();
    let s = Stack::prepare("latency");
    install(&seeded.root, s.root());
    drop(seeded);
    s.up_wait();

    let token = s.proxy_token();
    let reqs: Vec<Vec<u8>> = (0..SESSIONS)
        .map(|i| gate_request(SITE, &cookie_value(i), &token))
        .collect();

    let mut conn = Conn::open(&s.front_addr());
    let check = |conn: &mut Conn, i: usize| {
        let (status, head) = conn.exchange(&reqs[i % SESSIONS]);
        assert_eq!(status, 200, "session {i}: {head}");
    };
    // The warm-up takes each session's once-a-minute touch (a write), so the timed
    // checks below take the read path.
    let warmed = Instant::now();
    for i in 0..SESSIONS {
        check(&mut conn, i);
    }
    let mut times = Vec::with_capacity(TIMED);
    for i in 0..TIMED {
        let t = Instant::now();
        let (status, head) = conn.exchange(&reqs[i % SESSIONS]);
        times.push(t.elapsed());
        assert_eq!(status, 200, "session {}: {head}", i % SESSIONS);
    }
    assert!(
        warmed.elapsed() < WITHIN,
        "the run took {:?}; the timed checks left the read path",
        warmed.elapsed()
    );
    times.sort_unstable();
    let at = |q: usize| times[TIMED * q / 100 - 1];
    let (p50, p95, p99) = (at(50), at(95), at(99));
    let line = format!(
        "gate check over {SESSIONS} sessions, {TIMED} timed (client-observed, release image): \
         p50 {p50:?} p95 {p95:?} p99 {p99:?}"
    );
    println!("{line}");
    record(&line);
}
