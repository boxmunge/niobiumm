#![allow(
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! Ceremonies under faults and hostile conditions, against the real binary: a crash between
//! the user and its first passkey, a disable with ceremonies in flight, and failure replies
//! that must not tell an unknown member from a disabled one or one from another realm.
mod support;
use nbm_testkit::http::Resp;
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use std::time::Duration;
use support::browser::{invite, up, Browser, SLUG};
use support::*;

fn members(h: &Harness, realm: &str) -> Vec<Value> {
    h.admin("member.list", json!({"realm": realm}))["members"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn r03_fault_between_user_and_credential_leaves_no_user() {
    let (mut h, _) = up();
    let url = invite(&h, SLUG);
    h.kill(Role::Front);
    h.spawn_armed(Role::Front, "front.enrol.after_user");
    let mut auth = TestAuthenticator::new();
    let mut b = Browser::new(&h, "192.0.2.31");
    let pending = b.start_enrol(&url, &mut auth, "Ann").expect("invite start");
    let reply = b.finish_expecting_abort(&pending);
    assert!(
        reply.is_empty(),
        "front replied: {}",
        String::from_utf8_lossy(&reply)
    );
    let status = h.wait_exit(Role::Front, Duration::from_secs(10));
    assert!(!status.success(), "front exited cleanly: {status}");
    h.restart(Role::Front);
    assert!(members(&h, SLUG).is_empty(), "the user outlived the crash");
    // The invite was not consumed: the same URL still enrols, once.
    let mut again = Browser::new(&h, "192.0.2.32");
    let (status, v) = again.enrol(&url, &mut TestAuthenticator::new(), "Ann");
    assert_eq!(status, 200, "{v}");
    assert_eq!(members(&h, SLUG).len(), 1);
    assert!(h.scan_all().is_empty());
}

/// Enrols a member and returns their user id, authenticator and signed-in browser.
fn enrolled<'h>(h: &'h Harness, ip: &str) -> (String, TestAuthenticator, Browser<'h>) {
    let known: Vec<Value> = members(h, SLUG)
        .iter()
        .map(|m| m["user_id"].clone())
        .collect();
    let mut auth = TestAuthenticator::new();
    let mut b = Browser::new(h, ip);
    let (status, v) = b.enrol(&invite(h, SLUG), &mut auth, "Ann");
    assert_eq!(status, 200, "{v}");
    let new: Vec<Value> = members(h, SLUG)
        .iter()
        .map(|m| m["user_id"].clone())
        .filter(|id| !known.contains(id))
        .collect();
    assert_eq!(new.len(), 1, "{new:?}");
    (new[0].as_str().unwrap().to_owned(), auth, b)
}

/// A member's add-passkey and sign-in ceremonies, and a second member's reinvite ceremony
/// (a reinvite deletes the member's passkeys and ceremonies, so it can't share a member
/// with the other two), all in flight when their members are disabled.
#[test]
fn r31_disable_kills_in_flight_ceremonies() {
    let (h, _) = up();
    let (uid, mut auth, mut adding) = enrolled(&h, "192.0.2.41");
    let add = adding
        .start_add(SLUG, &mut TestAuthenticator::new())
        .expect("add start");
    let mut signing_in = Browser::new(&h, "192.0.2.43");
    let sign_in = signing_in
        .start_sign_in(SLUG, &mut auth)
        .expect("sign-in start");

    let (vid, _, _) = enrolled(&h, "192.0.2.44");
    let user = |id: &str| json!({"realm": SLUG, "user_id": id});
    let reinvite_url = h.admin("member.reinvite", user(&vid))["url"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut reinviting = Browser::new(&h, "192.0.2.42");
    let reinvite = reinviting
        .start_enrol(&reinvite_url, &mut TestAuthenticator::new(), "Ann")
        .expect("reinvite start");

    h.admin("member.disable", user(&uid));
    h.admin("member.disable", user(&vid));

    let a = reinviting.finish(&reinvite);
    let b = adding.finish(&add);
    let c = signing_in.finish(&sign_in);
    for (status, v) in [&a, &b, &c] {
        assert_ne!(*status, 200, "{v}");
        assert!(v["error"]["code"].is_string(), "{v}");
    }
    // Each flow's own uniform failure: invitations say the link is invalid, passkey
    // ceremonies say the passkey did not work.
    assert_eq!(a.1["error"]["code"], "invite_invalid");
    assert_eq!(b, c, "an add and a sign-in fail alike");
    assert_eq!(c.1["error"]["code"], "passkey_failed");
    let passkeys: Vec<i64> = members(&h, SLUG)
        .iter()
        .map(|m| m["passkeys"].as_i64().unwrap())
        .collect();
    assert_eq!(passkeys.iter().sum::<i64>(), 1, "{passkeys:?}");

    // The reinvite can't be redeemed afterwards, not even once the member is enabled again.
    let mut late = Browser::new(&h, "192.0.2.45");
    let refused = late.start_enrol(&reinvite_url, &mut TestAuthenticator::new(), "Ann");
    assert!(refused.is_err(), "a voided reinvite started a ceremony");
    h.admin("member.enable", user(&vid));
    let refused = late.start_enrol(&reinvite_url, &mut TestAuthenticator::new(), "Ann");
    assert!(refused.is_err(), "a voided reinvite started a ceremony");
    assert!(h.scan_all().is_empty());
}

const WARM_UP: usize = 5;
const SAMPLES: usize = 50;

/// One failing sign-in: a fresh browser on its own address, and the timed finish.
fn failing_sign_in(h: &Harness, ip: &str, auth: &mut TestAuthenticator) -> (Resp, Duration) {
    let mut b = Browser::new(h, ip);
    let p = b.start_sign_in(SLUG, auth).expect("sign-in start");
    b.finish_timed(&p)
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

#[test]
fn r30_failure_timing_within_noise() {
    let (h, id) = up();
    let other = h.admin(
        "realm.apply",
        apply_args("other", 0, spec("other", "app2.example.com"), Some("other")),
    );
    h.note_secret(other["secret"]["client_secret"].as_str().unwrap());
    let (gone_id, mut unknown, _) = enrolled(&h, "192.0.2.51");
    let (off_id, mut disabled, _) = enrolled(&h, "192.0.2.52");
    let mut foreign = TestAuthenticator::new();
    let (status, v) =
        Browser::new(&h, "192.0.2.53").enrol(&invite(&h, "other"), &mut foreign, "Ann");
    assert_eq!(status, 200, "{v}");
    // unknown: a passkey the realm once knew; disabled: a member switched off; other realm:
    // a passkey of a member of another realm.
    let store = rusqlite::Connection::open(h.lib(&format!("data/realms/{id}.sqlite"))).unwrap();
    store.busy_timeout(Duration::from_secs(5)).unwrap();
    store
        .execute("DELETE FROM credentials WHERE user_id = ?1", [gone_id])
        .unwrap();
    h.admin("member.disable", json!({"realm": SLUG, "user_id": off_id}));

    // Interleaved, so drift hits every class alike.
    let nets = [("198.51.100", 10), ("198.51.100", 100), ("203.0.113", 10)];
    let mut times: [Vec<Duration>; 3] = Default::default();
    let mut bodies: Vec<(u16, Vec<u8>, bool)> = Vec::new();
    for i in 0..WARM_UP + SAMPLES {
        let auths = [&mut unknown, &mut disabled, &mut foreign];
        for (class, auth) in auths.into_iter().enumerate() {
            let (net, base) = nets[class];
            let (resp, took) = failing_sign_in(&h, &format!("{net}.{}", base + i), auth);
            bodies.push((
                resp.status,
                resp.body.clone(),
                resp.header("set-cookie").is_some(),
            ));
            if i >= WARM_UP {
                times[class].push(took);
            }
        }
    }
    let first = bodies[0].clone();
    assert_ne!(first.0, 200);
    assert!(!first.2, "a failure set a cookie");
    for (i, b) in bodies.iter().enumerate() {
        assert!(
            *b == first,
            "failure reply {i} (class {}) differs: {} {}",
            i % 3,
            b.0,
            String::from_utf8_lossy(&b.1)
        );
    }

    let m: Vec<Duration> = times.into_iter().map(median).collect();
    eprintln!("r30 medians (unknown, disabled, other realm): {m:?}");
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        let diff = m[a].abs_diff(m[b]);
        let bound = Duration::from_millis(5).max(m[a].max(m[b]) / 4);
        assert!(
            diff < bound,
            "medians {m:?}: classes {a} and {b} differ by {diff:?} (bound {bound:?})"
        );
    }
    // A request in the log means every earlier access line is there too.
    let _ = Browser::new(&h, "192.0.2.54").get_resp("/r/acme/sign-in");
    assert!(h.scan_all().is_empty());
}
