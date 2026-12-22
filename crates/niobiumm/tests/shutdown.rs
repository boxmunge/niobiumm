#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Shutdown on SIGTERM: admin runs one final flush of the staged events, then exits 0;
//! front and signer stop serving and exit 0.
mod support;
use nbm_store::{open_store, outbox, OpenMode};
use nbm_testkit::{Harness, Role};
use nbm_types::RealmId;
use serde_json::json;

const SLUG: &str = "shop";

#[test]
fn sigterm_flushes_staged_events_before_admin_exits() {
    let mut h = Harness::start(support::BIN, &[Role::Signer, Role::Admin]);
    let r = h.admin(
        "realm.apply",
        support::apply_args(SLUG, 0, support::spec(SLUG, "app.example.com"), Some(SLUG)),
    );
    h.note_secret(r["secret"]["client_secret"].as_str().unwrap());
    let realm_id = r["realm_id"].as_str().unwrap().to_owned();
    // Staged as `front` does, with no marker: the 2 s poll has nothing to act on.
    let event = json!({"event": "user.created", "subject": {"user_id": support::USER},
        "claimed_at": 1_700_000_000, "claimed_actor": {"kind": "system"}});
    let mut store = open_store(
        &h.lib(&format!("data/realms/{realm_id}.sqlite")),
        &RealmId::parse(&realm_id).unwrap(),
        OpenMode::Front,
    )
    .unwrap();
    store
        .write_tx(|tx| outbox::stage(tx, event.to_string().as_bytes()).map(|_| ()))
        .unwrap();
    drop(store);
    let journal = h.lib(&format!("journal/{realm_id}.jsonl"));
    assert!(!std::fs::read_to_string(&journal)
        .unwrap()
        .contains("user.created"));

    let status = h.terminate(Role::Admin);
    assert!(
        status.success(),
        "admin exited with {status:?}: {}",
        h.log(Role::Admin)
    );
    assert!(
        std::fs::read_to_string(&journal)
            .unwrap()
            .contains("\"user.created\""),
        "the staged event is journaled after SIGTERM"
    );
    assert!(h.log(Role::Admin).contains("shutting down"));
}

/// Front and signer stop on SIGTERM too: they stop accepting, finish what is in flight and
/// exit 0, well inside `docker stop`'s 10 s (an exit 137 lets dockerd restart them itself).
#[test]
fn sigterm_stops_front_and_signer_with_exit_0() {
    let mut h = Harness::start(support::BIN, &[Role::Signer, Role::Admin, Role::Front]);
    // The signer goes while admin still holds its connection open.
    for role in [Role::Front, Role::Signer] {
        let started = std::time::Instant::now();
        let status = h.terminate(role);
        assert!(
            status.success(),
            "{} exited with {status:?}: {}",
            role.name(),
            h.log(role)
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "{} took {:?} to stop",
            role.name(),
            started.elapsed()
        );
    }
}

/// A stop that arrives while a role is still starting (front and admin wait up to 30 s for the
/// signer socket) ends it at once with exit 0, not a SIGKILL after the stop timeout.
#[test]
fn sigterm_while_waiting_for_the_signer_exits_0() {
    let mut h = Harness::new(support::BIN);
    for role in [Role::Admin, Role::Front] {
        h.spawn_with(role, &[], &[]);
        // `mounts ok` is logged once the stop hook is in place; the signer never starts, so
        // the role is then waiting for its socket.
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !h.log(role).contains("mounts ok") {
            assert!(std::time::Instant::now() < until, "{}", h.log(role));
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
        let started = std::time::Instant::now();
        let status = h.terminate(role);
        assert!(
            status.success(),
            "{} exited with {status:?}: {}",
            role.name(),
            h.log(role)
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{} took {:?} to stop",
            role.name(),
            started.elapsed()
        );
    }
}
