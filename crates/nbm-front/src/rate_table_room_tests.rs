//! How a realm's table makes room for a request's keys when it is at its share.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
use super::*;
use crate::cache::fixtures::realm;
use crate::mw::client_ip::ClientIp;
use crate::rate::{Decision, RateKey, VolumeLimiter, VolumeLimiters};

/// A multiple of every window, so tests know where a window starts.
const T0: i64 = 1_700_000_400;

fn realm_a() -> RealmId {
    realm("rlm_01jf0000000000000000000001")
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

fn share() -> usize {
    MAX_COUNTED_KEYS.div_ceil(4) / TABLES
}

/// Fills `realm`'s table of `l` to one key short of its share with addresses (and their
/// networks) each counted at least twice, within every limit. Returns the next unused network.
fn fill_one_short(l: &VolumeLimiter, realm: &RealmId, limit: u32) -> u16 {
    let per_net = usize::try_from(2 * limit - 1).unwrap();
    let mut left = share() - 1;
    let mut net = 100u16;
    while left > 0 {
        // A network adds its own key and one per address; never leave a single key over.
        let mut subs = per_net.min(left - 1);
        if left - (subs + 1) == 1 {
            subs -= 1;
        }
        for sub in 0..u16::try_from(subs).unwrap() {
            for _ in 0..2 {
                assert_eq!(
                    l.allow_from(realm, &v6(net, sub), T0, limit),
                    Decision::Allowed
                );
            }
        }
        left -= subs + 1;
        net += 1;
    }
    assert_eq!(l.keys(realm), share() - 1);
    net
}

/// How many of `n` requests from `ip` are let through.
fn allowed(l: &VolumeLimiter, realm: &RealmId, ip: &ClientIp, limit: u32, n: u32) -> u32 {
    let ok = (0..n).filter(|_| l.allow_from(realm, ip, T0 + 1, limit) == Decision::Allowed);
    u32::try_from(ok.count()).unwrap()
}

#[test]
fn a_table_one_key_short_of_its_share_still_limits_each_address() {
    let budget = KeyBudget::new(Logger::capture().0);
    let volume = VolumeLimiters::new(&budget);
    let a = realm_a();
    for (l, limit) in [
        (&volume.ceremony_start, 300),
        (&volume.authorize, 600),
        (&volume.gate_callback, crate::rate::GATE_CALLBACK),
        (&volume.ceremony_start, 10),
    ] {
        let next = fill_one_short(l, &a, limit);
        let got = allowed(l, &a, &v6(next, 0), limit, limit * 4);
        assert!(
            got <= limit + shared_cap(limit),
            "{got} of {} let through at limit {limit}",
            limit * 4
        );
        // The next window starts afresh.
        assert_eq!(
            l.allow_from(&a, &v6(next, 0), T0 + 60, limit),
            Decision::Allowed
        );
    }
}

#[test]
fn a_member_key_in_a_table_one_key_short_of_its_share_is_still_limited() {
    let budget = KeyBudget::new(Logger::capture().0);
    let volume = VolumeLimiters::new(&budget);
    let a = realm_a();
    let l = &volume.authorize;
    let limit = 600;
    let next = fill_one_short(l, &a, limit);
    let member = RateKey::User(nbm_types::UserId::parse(&format!("01jf{:0>22}", 7)).unwrap());
    let mut members = 0;
    for _ in 0..limit * 3 {
        // As an authorize request does: its address first, then its member.
        if l.allow_from(&a, &v6(next, 0), T0 + 1, limit) != Decision::Allowed {
            break;
        }
        if l.allow(&a, &member, T0 + 1, limit) == Decision::Allowed {
            members += 1;
        }
    }
    assert!(members <= limit, "{members} member requests let through");
}

#[test]
fn two_addresses_taking_turns_in_a_full_table_reach_their_shared_counts() {
    // 64 keys: 16 a realm, 4 a table of the four.
    let budget = KeyBudget::with_shape(64, 4, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let a = realm_a();
    for k in [0, 1] {
        for _ in 0..3 {
            assert_eq!(
                t.add_all(&a, &[(k, 10)], T0, None, false),
                AddedAll::Counted
            );
        }
    }
    // Two requests of two keys each, never at their limit: each takes the room the other's
    // keys left. Their drops are free until the window's dropped counts reach the floor (10)
    // times the keys held (4); past that each drop is charged to the shared counts, so both
    // are refused for the rest of the window.
    let (x, y) = ([(10, 10), (11, 40)], [(20, 10), (21, 40)]);
    let mut through = [0, 0];
    for _ in 0..300 {
        for (i, keys) in [&x, &y].into_iter().enumerate() {
            match t.add_all(&a, keys, T0, Some((u8::try_from(i + 1).unwrap(), 2)), false) {
                AddedAll::Counted | AddedAll::Shared => through[i] += 1,
                AddedAll::SharedFull | AddedAll::AtCap => {}
                other => panic!("{other:?}"),
            }
        }
    }
    assert!(
        through.iter().all(|n| *n <= 40 / 2 + 2),
        "{through:?} let through"
    );
    for (keys, slot) in [(&x, 1), (&y, 2)] {
        let late = t.add_all(&a, keys, T0, Some((slot, 2)), false);
        assert!(
            matches!(late, AddedAll::SharedFull | AddedAll::AtCap),
            "{late:?}"
        );
    }
    // The keys counted up before stay counted.
    assert_eq!(t.count(&a, &0, T0), 3);
    assert_eq!(t.count(&a, &1, T0), 3);
}

#[test]
fn a_requests_later_key_never_drops_its_earlier_key() {
    // 64 keys: 16 a realm, 4 a table of the four.
    let budget = KeyBudget::with_shape(64, 4, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let a = realm_a();
    for k in [0, 1, 2] {
        for _ in 0..2 {
            t.add_all(&a, &[(k, 10)], T0, None, false);
        }
    }
    // One place left for two new keys: the others make room, never key 10.
    assert_eq!(
        t.add_all(&a, &[(10, 10), (11, 40)], T0, None, false),
        AddedAll::Counted
    );
    assert_eq!(t.count(&a, &10, T0), 1);
    assert_eq!(t.count(&a, &11, T0), 1);
    assert_eq!(budget.used(), t.len(&a));
}

#[test]
fn a_new_key_finds_no_room_when_only_the_requests_own_keys_could_be_dropped() {
    // 64 keys: 16 a realm, 4 a table of the four.
    let budget = KeyBudget::with_shape(64, 4, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let a = realm_a();
    for k in [0, 1] {
        for _ in 0..10 {
            t.add_all(&a, &[(k, 10)], T0, None, false);
        }
    }
    assert_eq!(
        t.add_all(&a, &[(10, 10), (11, 40)], T0, None, false),
        AddedAll::Counted
    );
    for _ in 0..9 {
        t.add_all(&a, &[(10, 10)], T0, None, false);
    }
    // Every key but the request's own key 11 is at the floor: key 12 is not counted, and the
    // request is counted in its shared count instead.
    let only_own = t.add_all(&a, &[(11, 40), (12, 10)], T0, Some((3, 1)), false);
    assert_eq!(only_own, AddedAll::Shared);
    assert_eq!(t.count(&a, &11, T0), 2);
    assert_eq!(t.count(&a, &12, T0), 0);
    assert_eq!(t.len(&a), 4);
    assert_eq!(
        t.add_all(&a, &[(11, 40), (12, 10)], T0, Some((3, 1)), false),
        AddedAll::SharedFull
    );
    assert_eq!(t.count(&a, &11, T0), 2);
    assert_eq!(budget.used(), t.len(&a));
}

#[test]
fn newcomers_of_one_network_dropping_each_other_reach_their_shared_count_after_the_floor() {
    // 64 keys: 16 a realm, 4 a table of the four.
    let budget = KeyBudget::with_shape(64, 4, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let a = realm_a();
    // Three keys at two and one at one: each newcomer drops the one key at one, then is it.
    for k in [0, 1, 2] {
        for _ in 0..2 {
            t.add_all(&a, &[(k, 10)], T0, None, false);
        }
    }
    t.add_all(&a, &[(3, 10)], T0, None, false);
    // Each newcomer of shared count 1 drops the one before it, adding its count (1) to that
    // shared count's dropped tally: the drops are free until the tally reaches the floor (10).
    for k in 100..111 {
        assert_eq!(
            t.add_all(&a, &[(k, 10)], T0, Some((1, 1)), false),
            AddedAll::Counted,
            "newcomer {k}"
        );
    }
    // Past them, a drop is charged: the shared count admits one, then refuses.
    assert_eq!(
        t.add_all(&a, &[(200, 10)], T0, Some((1, 1)), false),
        AddedAll::Shared
    );
    assert_eq!(
        t.add_all(&a, &[(201, 10)], T0, Some((1, 1)), false),
        AddedAll::SharedFull
    );
    // Another shared count's drops are still free.
    assert_eq!(
        t.add_all(&a, &[(300, 10)], T0, Some((2, 1)), false),
        AddedAll::Counted
    );
    assert_eq!(budget.used(), t.len(&a));
    // The next window starts afresh.
    assert_eq!(
        t.add_all(&a, &[(202, 10)], T0 + 60, Some((1, 1)), false),
        AddedAll::Counted
    );
}

#[test]
fn room_one_drop_freed_is_no_way_round_a_charged_shared_count() {
    // 64 keys: 16 a realm, 4 a table of the four.
    let budget = KeyBudget::with_shape(64, 4, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let a = realm_a();
    for (k, slot) in [(0, 1), (1, 1), (2, 2), (3, 2)] {
        t.add_all(&a, &[(k, 2)], T0, Some((slot, 1)), false);
    }
    // One newcomer drops all four keys at one: shared counts 1 and 2 reach the floor (2).
    assert_eq!(
        t.add_all(&a, &[(10, 2)], T0, Some((3, 1)), false),
        AddedAll::Counted
    );
    assert_eq!(t.len(&a), 1);
    // The room is free, but a new key of shared count 1 is charged to it, then refused.
    assert_eq!(
        t.add_all(&a, &[(4, 2)], T0, Some((1, 1)), false),
        AddedAll::Shared
    );
    assert_eq!(
        t.add_all(&a, &[(5, 2)], T0, Some((1, 1)), false),
        AddedAll::SharedFull
    );
    // A key it already holds is counted as usual, and other shared counts are untouched.
    assert_eq!(
        t.add_all(&a, &[(4, 2)], T0, Some((1, 1)), false),
        AddedAll::Counted
    );
    assert_eq!(
        t.add_all(&a, &[(11, 2)], T0, Some((3, 1)), false),
        AddedAll::Counted
    );
    assert_eq!(budget.used(), t.len(&a));
}

/// Fills `realm`'s table of `l` with 817 keys counted twice, within every limit, as two IPv6
/// `/48`s can: 600 and 215 `/64`s, counted twice each, and their two networks.
fn fill_817(l: &VolumeLimiter, realm: &RealmId, limit: u32) {
    for (net, subs) in [(7, 600), (8, 215)] {
        for sub in 0..subs {
            for _ in 0..2 {
                assert_eq!(
                    l.allow_from(realm, &v6(net, sub), T0, limit),
                    Decision::Allowed
                );
            }
        }
    }
    assert_eq!(l.keys(realm), 817);
}

#[test]
fn two_networks_dropping_each_others_keys_in_turn_stay_limited_at_the_real_share() {
    let budget = KeyBudget::new(Logger::capture().0);
    let volume = VolumeLimiters::new(&budget);
    let a = realm_a();
    for (l, limit) in [(&volume.ceremony_start, 300), (&volume.authorize, 600)] {
        assert_eq!(share(), 819);
        fill_817(l, &a, limit);
        let senders = [v6(9, 0), v6(10, 0)];
        let mut through = [0u32; 2];
        for _ in 0..5_000 {
            for (n, ip) in through.iter_mut().zip(&senders) {
                if l.allow_from(&a, ip, T0 + 1, limit) == Decision::Allowed {
                    *n += 1;
                }
            }
        }
        // A sender's keys are dropped and admitted again for free about its limit a window
        // (half of it here: two keys counted once each per drop), then charged to its shared
        // count; once refused there, the other's keys stay and count up to its limit.
        for n in through {
            assert!(
                n <= 2 * limit + shared_cap(limit),
                "{through:?} let through at limit {limit}"
            );
        }
        for ip in &senders {
            assert!(matches!(
                l.allow_from(&a, ip, T0 + 2, limit),
                Decision::Throttled { .. }
            ));
        }
        // The next window starts afresh.
        assert_eq!(
            l.allow_from(&a, &senders[0], T0 + 60, limit),
            Decision::Allowed
        );
    }
}

#[test]
fn members_dropping_each_others_keys_in_turn_stay_limited_at_the_real_share() {
    let budget = KeyBudget::new(Logger::capture().0);
    let volume = VolumeLimiters::new(&budget);
    let a = realm_a();
    let l = &volume.ceremony_start;
    let limit = 300;
    fill_817(l, &a, limit);
    let members: Vec<_> = (1..=3)
        .map(|m| RateKey::User(nbm_types::UserId::parse(&format!("01jf{m:0>22}")).unwrap()))
        .collect();
    let mut through = [0u32; 3];
    for _ in 0..2_000 {
        for (n, member) in through.iter_mut().zip(&members) {
            if l.allow(&a, member, T0 + 1, limit) == Decision::Allowed {
                *n += 1;
            }
        }
    }
    assert_eq!(through, [limit; 3]);
    // Addresses are still counted as usual beside them.
    assert_eq!(allowed(l, &a, &v6(11, 0), limit, limit * 2), limit);
}

#[test]
fn members_past_the_share_leave_the_realms_address_keys_their_room() {
    let budget = KeyBudget::new(Logger::capture().0);
    let volume = VolumeLimiters::new(&budget);
    let a = realm_a();
    let l = &volume.authorize;
    let limit = 600;
    for sub in 0..10 {
        for _ in 0..2 {
            assert_eq!(l.allow_from(&a, &v6(1, sub), T0, limit), Decision::Allowed);
        }
    }
    // More members than the share, each counted once.
    for m in 0..share() + 100 {
        let member = RateKey::User(nbm_types::UserId::parse(&format!("01jf{m:0>22}")).unwrap());
        assert_eq!(l.allow(&a, &member, T0, limit), Decision::Allowed);
    }
    assert_eq!(l.keys(&a), 11 + share() + 100);
    // The addresses held before keep their counts, and a new one is counted to its limit in
    // the table, not in a shared count.
    assert_eq!(allowed(l, &a, &v6(1, 0), limit, limit), limit - 2);
    assert_eq!(allowed(l, &a, &v6(2, 0), limit, limit * 2), limit);
    assert_eq!(budget.used(), l.keys(&a));
}
