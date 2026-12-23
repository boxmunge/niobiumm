#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
use super::*;
use crate::cache::fixtures::realm;
use crate::rate::{Decision, RateKey, VolumeLimiters};
use crate::rate_browser::{BrowserFailures, BrowserKey};

/// A multiple of every window, so tests know where a window starts.
const T0: i64 = 1_700_000_400;

fn realm_n(n: u32) -> RealmId {
    realm(&format!("rlm_01jf{n:0>22}"))
}

fn ip(n: u32) -> RateKey {
    let a = n.to_be_bytes();
    let addr = std::net::IpAddr::from([
        0x20, 0x01, 0x0d, 0xb8, a[0], a[1], a[2], a[3], 0, 0, 0, 0, 0, 0, 0, 1,
    ]);
    RateKey::Ip(crate::mw::client_ip::ClientIp(addr).rate_key())
}

#[test]
fn every_limiter_of_every_realm_shares_one_key_budget() {
    let (log, cap) = Logger::capture();
    let budget = KeyBudget::with_max(4_096, log);
    let volume = VolumeLimiters::new(&budget);
    let browsers = BrowserFailures::new(Arc::clone(&budget));
    let mut n = 0u32;
    for r in 0..64 {
        let id = realm_n(r);
        for _ in 0..64 {
            n += 1;
            for l in [
                &volume.ceremony_start,
                &volume.authorize,
                &volume.userinfo,
                &volume.gate_callback,
            ] {
                assert_eq!(l.allow(&id, &ip(n), T0, 5), Decision::Allowed);
            }
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&n.to_be_bytes());
            assert_eq!(browsers.record(&id, &BrowserKey(k), T0), Decision::Allowed);
        }
    }
    // 64 realms x 64 keys x 5 tables asked for 20,480 keys; the budget held 4,096.
    assert_eq!(budget.used(), 4_096);
    assert!(cap.lines().iter().any(|l| l["event"] == "rate_memory_full"));
    // Keys already held keep counting.
    let first = realm_n(0);
    for _ in 0..4 {
        volume.ceremony_start.allow(&first, &ip(1), T0, 5);
    }
    assert!(matches!(
        volume.ceremony_start.allow(&first, &ip(1), T0, 5),
        Decision::Throttled { .. }
    ));
    // Once the window ends, the sweep gives every key back.
    volume.sweep(T0 + 60);
    browsers.sweep(T0 + 600);
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_full_budget_drops_ended_windows_before_refusing_to_count() {
    let budget = KeyBudget::with_max(8, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let other = CountTable::<u32>::new(60, Arc::clone(&budget));
    let (a, b) = (realm_n(1), realm_n(2));
    // Four realms of two keys each: every realm's share, and the whole budget.
    for k in 0..2 {
        for (table, r) in [
            (&t, &a),
            (&t, &b),
            (&other, &realm_n(3)),
            (&other, &realm_n(4)),
        ] {
            assert_eq!(table.add(r, &k, T0, None), Added::Counted(1));
        }
    }
    assert_eq!(t.add(&realm_n(5), &99, T0, None), Added::Untracked);
    // In the next window this table's own ended keys make room at once.
    assert_eq!(t.add(&realm_n(5), &5, T0 + 60, None), Added::Counted(1));
    assert_eq!(t.len(&a), 0);
    assert_eq!(budget.used(), 5);
}

#[test]
fn one_realm_never_takes_the_room_of_the_others() {
    let budget = KeyBudget::with_max(8, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let other = CountTable::<u32>::new(60, Arc::clone(&budget));
    let (a, b) = (realm_n(1), realm_n(2));
    assert_eq!(t.add(&a, &0, T0, None), Added::Counted(1));
    assert_eq!(other.add(&a, &10, T0, None), Added::Counted(1));
    // A quarter of 8 is 2 keys a realm, across every table.
    assert_eq!(t.add(&a, &99, T0, None), Added::Untracked);
    assert_eq!(other.add(&a, &99, T0, None), Added::Untracked);
    assert_eq!(t.add(&a, &0, T0, None), Added::Counted(2));
    assert_eq!(t.add(&b, &99, T0, None), Added::Counted(1));
    assert_eq!(budget.used(), 3);
    t.sweep(T0 + 60);
    other.sweep(T0 + 60);
    assert_eq!(budget.used(), 0);
    assert_eq!(t.add(&a, &99, T0 + 60, None), Added::Counted(1));
}

#[test]
fn every_realm_keeps_its_reserved_share_when_others_fill_the_rest() {
    // 1,024 keys: 256 a realm at most, 4 reserved a realm, 256 kept as the reserve.
    let budget = KeyBudget::with_max(1_024, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    for r in 1..=4 {
        for k in 0..1_000 {
            t.add(&realm_n(r), &k, T0, None);
        }
    }
    // Four busy realms hold what the reserve leaves them, and the reserved shares are free.
    assert_eq!(budget.used(), 784);
    let quiet = realm_n(5);
    for k in 0..4 {
        assert_eq!(t.add(&quiet, &k, T0, None), Added::Counted(1), "key {k}");
    }
    assert_eq!(t.add(&quiet, &4, T0, None), Added::Untracked);
    // Ended windows give the excess back as well: a busy realm counts again.
    t.sweep(T0 + 60);
    assert_eq!(budget.used(), 0);
    for k in 0..256 {
        assert_eq!(t.add(&realm_n(1), &k, T0 + 60, None), Added::Counted(1));
    }
}

#[test]
fn a_swept_table_gives_its_room_back() {
    let budget = KeyBudget::with_max(100_000, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let a = realm_n(1);
    for k in 0..50_000 {
        t.add(&a, &k, T0, None);
    }
    t.add(&a, &1, T0 + 60, None);
    let held = lock(&t.realms).get(&a).unwrap().keys.capacity();
    assert!(held < 64, "capacity {held} kept after the window ended");
    assert_eq!(budget.used(), 1);
}

#[test]
fn caps_and_counts_follow_the_window() {
    let t = CountTable::<u32>::new(60, KeyBudget::with_max(10, Logger::capture().0));
    let a = realm_n(1);
    assert_eq!(t.add(&a, &1, T0, Some(2)), Added::Counted(1));
    assert_eq!(t.add(&a, &1, T0, Some(2)), Added::Counted(2));
    assert_eq!(t.add(&a, &1, T0, Some(2)), Added::AtCap(2));
    assert_eq!(t.count(&a, &1, T0), 2);
    assert_eq!(t.count(&a, &1, T0 + 60), 0);
    assert_eq!(t.add(&a, &1, T0 + 60, Some(2)), Added::Counted(1));
}

#[test]
fn the_stated_memory_bound_covers_the_key_budget() {
    let entry = std::mem::size_of::<(BrowserKey, (i64, u32))>() + 1;
    // A hash table holds at most about 2.3 slots per entry (7/8 load, power-of-two sizes).
    let worst = MAX_COUNTED_KEYS * 23 / 10 * entry;
    assert!(u64::try_from(worst).unwrap() <= MAX_COUNTS_BYTES, "{worst}");
}
