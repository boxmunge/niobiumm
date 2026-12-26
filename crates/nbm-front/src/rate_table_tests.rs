#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
use super::*;
use crate::cache::fixtures::realm;
use crate::mw::client_ip::ClientIp;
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
fn the_process_budget_has_one_share_per_table() {
    let budget = KeyBudget::new(Logger::capture().0);
    let _volume = VolumeLimiters::new(&budget);
    let _browsers = BrowserFailures::new(Arc::clone(&budget));
    assert_eq!(budget.registered(), TABLES);
}

#[test]
fn every_limiter_of_every_realm_counts_within_one_key_budget() {
    let budget = KeyBudget::with_shape(4_096, TABLES, Logger::capture().0);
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
                l.allow(&id, &ip(n), T0, 5);
            }
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&n.to_be_bytes());
            browsers.record(&id, &BrowserKey(k), T0);
        }
    }
    // 64 realms x 64 keys x 5 tables asked for 20,480 keys; the budget holds at most 4,096.
    assert!(budget.used() <= 4_096, "{}", budget.used());
    // Once the window ends, the sweep gives every key back.
    volume.sweep(T0 + 60);
    browsers.sweep(T0 + 600);
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_new_key_with_no_room_is_refused_not_waved_through() {
    // The whole budget held by other realms, and nothing of this realm's to drop.
    let (log, cap) = Logger::capture();
    let budget = KeyBudget::with_shape(8, 1, log);
    let volume = VolumeLimiters::new(&budget);
    let browsers = BrowserFailures::new(Arc::clone(&budget));
    for r in 1..=4 {
        for k in 0..2 {
            assert_eq!(
                volume.userinfo.allow(&realm_n(r), &ip(k), T0, 5),
                Decision::Allowed
            );
        }
    }
    let quiet = realm_n(5);
    assert!(matches!(
        volume.authorize.allow(&quiet, &ip(1), T0, 5),
        Decision::Throttled { .. }
    ));
    assert!(matches!(
        browsers.record(&quiet, &BrowserKey([1; 32]), T0),
        Decision::Throttled { .. }
    ));
    assert!(cap.lines().iter().any(|l| l["event"] == "rate_memory_full"));
    // A realm holding keys in the table drops its lowest counts instead.
    assert_eq!(
        volume.userinfo.allow(&realm_n(1), &ip(9), T0, 5),
        Decision::Allowed
    );
}

#[test]
fn keys_one_counter_mints_never_take_the_room_of_another() {
    let budget = KeyBudget::new(Logger::capture().0);
    let volume = VolumeLimiters::new(&budget);
    let browsers = BrowserFailures::new(Arc::clone(&budget));
    let a = realm_n(1);
    // Far more fresh browser keys than the realm's whole share.
    for i in 0..20_000u32 {
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&i.to_be_bytes());
        browsers.record(&a, &BrowserKey(k), T0);
    }
    let member = RateKey::User(nbm_types::UserId::parse("01jf0000000000000000000001").unwrap());
    for _ in 0..crate::rate::PASSKEY_RENAMES {
        assert_eq!(
            volume
                .passkey_renames
                .allow(&a, &member, T0, crate::rate::PASSKEY_RENAMES),
            Decision::Allowed
        );
    }
    assert!(matches!(
        volume
            .passkey_renames
            .allow(&a, &member, T0, crate::rate::PASSKEY_RENAMES),
        Decision::Throttled { .. }
    ));
    // Fresh address keys flooding one limiter leave a counted key counted.
    let heavy = ip(0);
    for _ in 0..5 {
        volume.authorize.allow(&a, &heavy, T0, 5);
    }
    for n in 1..20_000 {
        volume.authorize.allow(&a, &ip(n), T0, 5);
    }
    assert!(matches!(
        volume.authorize.allow(&a, &heavy, T0, 5),
        Decision::Throttled { .. }
    ));
}

#[test]
fn a_table_at_its_share_drops_its_lowest_counts() {
    // 64 keys: 16 a realm, 4 a table of the four.
    let budget = KeyBudget::with_shape(64, 4, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let a = realm_n(1);
    for _ in 0..3 {
        t.add(&a, &0, T0, None);
    }
    for k in 1..4 {
        assert_eq!(t.add(&a, &k, T0, None), Added::Counted(1));
    }
    assert_eq!(t.add(&a, &9, T0, None), Added::Counted(1));
    assert_eq!(t.len(&a), 2);
    assert_eq!(t.count(&a, &0, T0), 3);
    assert_eq!(budget.used(), 2);
}

#[test]
fn a_table_at_its_share_never_drops_keys_at_their_cap() {
    // 64 keys: 16 a realm, 4 a table of the four.
    let budget = KeyBudget::with_shape(64, 4, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let a = realm_n(1);
    for k in 0..4 {
        for _ in 0..3 {
            t.add(&a, &k, T0, Some(3));
        }
        assert_eq!(t.add(&a, &k, T0, Some(3)), Added::AtCap(3));
    }
    // A new key finds every held key at the cap: it is not counted, and they stay at it.
    assert_eq!(t.add(&a, &9, T0, Some(3)), Added::Full);
    // So is one counted without a cap, or under a higher one.
    assert_eq!(t.add(&a, &10, T0, None), Added::Full);
    assert_eq!(t.add(&a, &11, T0, Some(10)), Added::Full);
    for k in 0..4 {
        assert_eq!(t.add(&a, &k, T0, Some(3)), Added::AtCap(3));
    }
    assert_eq!(t.len(&a), 4);
    // The next window starts afresh.
    assert_eq!(t.add(&a, &9, T0 + 60, Some(3)), Added::Counted(1));
}

#[test]
fn a_full_budget_drops_ended_windows_before_refusing_to_count() {
    let budget = KeyBudget::with_shape(8, 1, Logger::capture().0);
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
    // A quarter of 64 is 16 keys a realm: 8 for each of the two tables.
    let budget = KeyBudget::with_shape(64, 2, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let other = CountTable::<u32>::new(60, Arc::clone(&budget));
    let (a, b) = (realm_n(1), realm_n(2));
    for k in 0..1_000 {
        t.add(&a, &k, T0, None);
        other.add(&a, &k, T0, None);
    }
    assert!(t.len(&a) <= 8 && other.len(&a) <= 8);
    for k in 0..8 {
        assert_eq!(t.add(&b, &k, T0, None), Added::Counted(1));
    }
    t.sweep(T0 + 60);
    other.sweep(T0 + 60);
    assert_eq!(budget.used(), 0);
}

#[test]
fn every_realm_keeps_its_reserved_share_when_others_fill_the_rest() {
    // 1,024 keys: 256 a realm at most, 4 reserved a realm, 256 kept as the reserve.
    let budget = KeyBudget::with_shape(1_024, 1, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    for r in 1..=4 {
        for k in 0..1_000 {
            assert!(matches!(
                t.add(&realm_n(r), &k, T0, None),
                Added::Counted(1)
            ));
        }
    }
    // Four busy realms hold what the reserve leaves them, and the reserved shares are free.
    assert!(budget.used() <= 1_024 - 256 + 16, "{}", budget.used());
    let quiet = realm_n(5);
    for k in 0..4 {
        assert_eq!(t.add(&quiet, &k, T0, None), Added::Counted(1), "key {k}");
    }
    // Beyond its reserved share it still counts, replacing its own lowest counts.
    assert_eq!(t.add(&quiet, &4, T0, None), Added::Counted(1));
    // Ended windows give the excess back as well.
    t.sweep(T0 + 60);
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_swept_table_gives_its_room_back() {
    let budget = KeyBudget::with_shape(100_000, 1, Logger::capture().0);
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
    let t = CountTable::<u32>::new(60, KeyBudget::with_shape(10, 1, Logger::capture().0));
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
    let entry = std::mem::size_of::<(BrowserKey, (i64, u32, Origin))>() + 1;
    // A hash table holds at most about 2.3 slots per entry (7/8 load, power-of-two sizes).
    let worst = MAX_COUNTED_KEYS * 23 / 10 * entry;
    assert!(u64::try_from(worst).unwrap() <= MAX_COUNTS_BYTES, "{worst}");
}

#[test]
fn a_realm_table_full_of_addresses_at_their_limit_still_lets_new_addresses_through() {
    let (log, cap) = Logger::capture();
    let budget = KeyBudget::new(log);
    let volume = VolumeLimiters::new(&budget);
    let (a, b) = (realm_n(1), realm_n(2));
    let gate = &volume.userinfo;
    let limit = 30;
    // Every key the realm's table can hold, each at its limit.
    let mut n = 0;
    while gate.keys(&a) < MAX_COUNTED_KEYS.div_ceil(4) / TABLES {
        for _ in 0..limit {
            assert_eq!(gate.allow(&a, &ip(n), T0, limit), Decision::Allowed);
        }
        n += 1;
    }
    let full = gate.keys(&a);
    // A new address is let through, and not counted.
    for _ in 0..(limit + 5) {
        assert_eq!(gate.allow(&a, &ip(100_000), T0, limit), Decision::Allowed);
    }
    assert_eq!(gate.keys(&a), full);
    // Addresses at their limit stay refused until the window ends.
    for held in [0, n - 1] {
        assert!(matches!(
            gate.allow(&a, &ip(held), T0, limit),
            Decision::Throttled { .. }
        ));
    }
    // The owner is told which realm and limiter, once a minute.
    let lines = cap.lines();
    let capped: Vec<_> = lines
        .iter()
        .filter(|l| l["event"] == "rate_table_capped")
        .collect();
    assert_eq!(capped.len(), 1);
    let msg = capped[0]["msg"].as_str().unwrap();
    assert!(
        msg.contains(&a.to_string()) && msg.contains("userinfo"),
        "{msg}"
    );
    assert!(!lines.iter().any(|l| l["event"] == "rate_memory_full"));
    // Another realm, and the next window, count as usual.
    assert_eq!(gate.allow(&b, &ip(0), T0, limit), Decision::Allowed);
    assert_eq!(gate.allow(&a, &ip(0), T0 + 60, limit), Decision::Allowed);
}

/// Fills `realm`'s table of `l` with keys at `limit`, counting from key `from`; returns the
/// next unused key.
fn fill_capped(l: &crate::rate::VolumeLimiter, realm: &RealmId, limit: u32, from: u32) -> u32 {
    let mut n = from;
    while l.keys(realm) < MAX_COUNTED_KEYS.div_ceil(4) / TABLES {
        for _ in 0..limit {
            assert_eq!(l.allow(realm, &ip(n), T0, limit), Decision::Allowed);
        }
        n += 1;
    }
    n
}

/// An IPv4 address of network `net` (its `/24`), host `host`.
fn v4(net: u32, host: u8) -> ClientIp {
    let n = (0x0a00_0000 + net * 256 + u32::from(host)).to_be_bytes();
    ClientIp(std::net::IpAddr::from(n))
}

/// An IPv6 address in `/48` number `net`, `/64` number `sub`.
fn v6(net: u16, sub: u16) -> ClientIp {
    let mut a = [0u8; 16];
    a[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    a[4..6].copy_from_slice(&net.to_be_bytes());
    a[6..8].copy_from_slice(&sub.to_be_bytes());
    a[15] = 1;
    ClientIp(std::net::IpAddr::from(a))
}

/// A network from `from` on whose shared count in `l` differs from `taken`'s.
fn other_network(l: &crate::rate::VolumeLimiter, taken: &ClientIp, from: u32) -> ClientIp {
    (from..from + 1_000)
        .map(|n| v4(n, 1))
        .find(|c| l.slot(c) != l.slot(taken))
        .unwrap()
}

#[test]
fn a_full_table_of_a_writing_limiter_counts_new_addresses_per_network() {
    let (log, cap) = Logger::capture();
    let budget = KeyBudget::new(log);
    let volume = VolumeLimiters::new(&budget);
    let (a, b) = (realm_n(1), realm_n(2));
    let limit = 3;
    for l in [
        &volume.ceremony_start,
        &volume.authorize,
        &volume.gate_callback,
    ] {
        fill_capped(l, &a, limit, 0);
        let full = l.keys(&a);
        // New addresses of one network, each a first request, share its count, then are
        // refused until the window ends; none of them takes a place in the table.
        let busy = 50_000;
        for host in 0..shared_cap(limit) {
            let ip = v4(busy, u8::try_from(host).unwrap());
            assert_eq!(l.allow_from(&a, &ip, T0, limit), Decision::Allowed);
        }
        for host in 100..120 {
            assert_eq!(
                l.allow_from(&a, &v4(busy, host), T0 + 15, limit),
                Decision::Throttled { retry_after: 45 }
            );
        }
        assert_eq!(l.keys(&a), full);
        // A new address of a network counted elsewhere is still let through.
        let other = other_network(l, &v4(busy, 0), busy + 1);
        assert_eq!(l.allow_from(&a, &other, T0 + 15, limit), Decision::Allowed);
        // Another realm, and the next window, count as usual.
        let again = v4(busy, 100);
        assert_eq!(l.allow_from(&b, &again, T0, limit), Decision::Allowed);
        assert_eq!(l.allow_from(&a, &again, T0 + 60, limit), Decision::Allowed);
    }
    let lines = cap.lines();
    let capped: Vec<_> = lines
        .iter()
        .filter(|l| l["event"] == "rate_table_capped")
        .collect();
    assert_eq!(capped.len(), 3);
    let msg = capped[0]["msg"].as_str().unwrap();
    assert!(msg.contains("one of 256 shared counts"), "{msg}");
    assert!(msg.contains("of 1 a window each"), "{msg}");
}

#[test]
fn one_ipv6_allocation_cannot_lock_new_addresses_out_of_a_writing_limiter() {
    let budget = KeyBudget::new(Logger::capture().0);
    let volume = VolumeLimiters::new(&budget);
    let a = realm_n(1);
    let share = MAX_COUNTED_KEYS.div_ceil(4) / TABLES;
    for (l, limit) in [
        (&volume.authorize, 10),
        (&volume.gate_callback, crate::rate::GATE_CALLBACK),
        (&volume.ceremony_start, 10),
    ] {
        // Every request a whole table's worth of `/64`s of one `/48` may send, then more from
        // fresh `/64`s of it.
        for sub in 0..u16::try_from(share + 120).unwrap() {
            for _ in 0..limit {
                l.allow_from(&a, &v6(7, sub), T0, limit);
            }
        }
        assert!(l.keys(&a) < share, "{}", l.keys(&a));
        // New addresses elsewhere are let through, from the same and from other networks.
        assert_eq!(l.allow_from(&a, &v6(8, 0), T0, limit), Decision::Allowed);
        assert_eq!(l.allow_from(&a, &v4(1, 1), T0, limit), Decision::Allowed);
    }
}

#[test]
fn a_member_key_new_in_the_window_is_counted_by_a_full_table() {
    let budget = KeyBudget::new(Logger::capture().0);
    let volume = VolumeLimiters::new(&budget);
    let a = realm_n(1);
    let l = &volume.authorize;
    let limit = 3;
    fill_capped(l, &a, limit, 0);
    // Spend every network's shared count.
    for net in 0..2_000 {
        l.allow_from(&a, &v4(60_000 + net, 1), T0, limit);
    }
    let full = l.keys(&a);
    let members: Vec<_> = (0..200u32)
        .map(|m| RateKey::User(nbm_types::UserId::parse(&format!("01jf{m:0>22}")).unwrap()))
        .collect();
    // Each member is let through up to its limit and refused past it, its key held past the
    // realm's share.
    for member in &members {
        for _ in 0..limit {
            assert_eq!(l.allow(&a, member, T0, limit), Decision::Allowed);
        }
        assert!(matches!(
            l.allow(&a, member, T0, limit),
            Decision::Throttled { .. }
        ));
    }
    assert_eq!(l.keys(&a), full + members.len());
    assert_eq!(budget.used(), l.keys(&a));
}

#[test]
fn a_request_refused_by_one_key_is_counted_under_none() {
    let budget = KeyBudget::new(Logger::capture().0);
    let volume = VolumeLimiters::new(&budget);
    let a = realm_n(1);
    let l = &volume.ceremony_start;
    let wide = ip(1_000_000);
    for _ in 0..4 {
        assert_eq!(l.allow(&a, &wide, T0, 4), Decision::Allowed);
    }
    for n in 0..10 {
        assert!(matches!(
            l.allow_all(&a, &[(ip(n), 1), (wide.clone(), 4)], T0, None),
            Decision::Throttled { .. }
        ));
    }
    assert_eq!(l.keys(&a), 1);
    // In a full table, a request whose shared count is used up counts under none of its keys:
    // its held key, under a higher limit, keeps its count.
    let next = fill_capped(l, &a, 1, 10);
    let full = l.keys(&a);
    let src = v4(70_000, 1);
    assert_eq!(
        l.allow_all(&a, &[(ip(next), 1)], T0, Some(&src)),
        Decision::Allowed
    );
    for _ in 0..3 {
        assert!(matches!(
            l.allow_all(&a, &[(ip(10), 2), (ip(next + 9), 1)], T0, Some(&src)),
            Decision::Throttled { .. }
        ));
    }
    assert_eq!(l.keys(&a), full);
    assert_eq!(l.allow(&a, &ip(10), T0, 2), Decision::Allowed);
    assert!(matches!(
        l.allow(&a, &ip(10), T0, 2),
        Decision::Throttled { .. }
    ));
}

/// The writing limiters with the limits the routes give them.
fn writing(volume: &VolumeLimiters) -> [(&crate::rate::VolumeLimiter, u32); 3] {
    [
        (&volume.authorize, 10),
        (&volume.gate_callback, crate::rate::GATE_CALLBACK),
        (&volume.ceremony_start, 10),
    ]
}

/// One new address from each of `nets` networks from `from` on, one network per shared count;
/// returns how many were refused and how many were tried.
fn probe(l: &crate::rate::VolumeLimiter, a: &RealmId, limit: u32, from: u32) -> (usize, usize) {
    let mut seen = std::collections::HashSet::new();
    let (mut refused, mut tried) = (0, 0);
    for net in from..from + 20_000 {
        let ip = v4(net, 1);
        if !seen.insert(l.slot(&ip)) {
            continue;
        }
        tried += 1;
        if l.allow_from(a, &ip, T0 + 30, limit) != Decision::Allowed {
            refused += 1;
        }
    }
    (refused, tried)
}

#[test]
fn hundreds_of_ipv4_addresses_in_a_few_networks_leave_other_networks_counted_as_usual() {
    // 819 addresses in 4 `/24`s, then 819 spread over 80 `/24`s, each sending its limit, then
    // as much again from unused addresses of the same networks.
    for spread in [4u32, 80] {
        let budget = KeyBudget::new(Logger::capture().0);
        let volume = VolumeLimiters::new(&budget);
        let a = realm_n(1);
        for (l, limit) in writing(&volume) {
            for n in 0..819u32 {
                let ip = v4(1_000 + n % spread, u8::try_from(n / spread).unwrap());
                for _ in 0..limit {
                    l.allow_from(&a, &ip, T0, limit);
                }
            }
            for net in 0..spread {
                for _ in 0..limit {
                    l.allow_from(&a, &v4(1_000 + net, 255), T0 + 15, limit);
                }
            }
            let (refused, tried) = probe(l, &a, limit, 30_000);
            assert_eq!(refused, 0, "spread {spread}: {refused} of {tried} refused");
        }
    }
}

#[test]
fn one_ipv4_slash_22_spends_only_a_sliver_of_a_full_tables_shared_counts() {
    let budget = KeyBudget::new(Logger::capture().0);
    let volume = VolumeLimiters::new(&budget);
    let a = realm_n(1);
    for (l, limit) in writing(&volume) {
        fill_capped(l, &a, limit, 0);
        // Every address of a `/22` sends its limit.
        for net in 0..4 {
            for host in 0..=255u8 {
                for _ in 0..limit {
                    l.allow_from(&a, &v4(2_000 + net, host), T0 + 15, limit);
                }
            }
        }
        let (refused, tried) = probe(l, &a, limit, 30_000);
        assert!(refused * 20 <= tried, "{refused} of {tried} refused");
    }
}

#[test]
fn an_ipv4_mapped_address_counts_under_the_same_network_as_ipv4() {
    let budget = KeyBudget::new(Logger::capture().0);
    let volume = VolumeLimiters::new(&budget);
    let a = realm_n(1);
    let mapped = |host: u8| {
        let mut h = axum::http::HeaderMap::new();
        let v = format!("::ffff:10.0.7.{host}");
        h.insert("x-forwarded-for", v.parse().unwrap());
        ClientIp(crate::mw::client_ip::parse_forwarded_for(&h).unwrap())
    };
    let plain = |host: u8| ClientIp(std::net::IpAddr::from([10, 0, 7, host]));
    for (l, limit) in writing(&volume) {
        // Two addresses written each way use up the network's count together.
        for ip in [mapped(1), plain(2), mapped(3), plain(4)] {
            for _ in 0..limit {
                assert_eq!(l.allow_from(&a, &ip, T0, limit), Decision::Allowed);
            }
        }
        assert_eq!(l.slot(&mapped(5)), l.slot(&plain(5)));
        for ip in [mapped(5), plain(6)] {
            assert!(matches!(
                l.allow_from(&a, &ip, T0, limit),
                Decision::Throttled { .. }
            ));
        }
    }
}
