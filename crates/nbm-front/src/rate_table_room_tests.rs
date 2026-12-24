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
            assert_eq!(t.add_all(&a, &[(k, 10)], T0, None), AddedAll::Counted);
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
            match t.add_all(&a, keys, T0, Some((i + 1, 2))) {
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
        let late = t.add_all(&a, keys, T0, Some((slot, 2)));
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
            t.add_all(&a, &[(k, 10)], T0, None);
        }
    }
    // One place left for two new keys: the others make room, never key 10.
    assert_eq!(
        t.add_all(&a, &[(10, 10), (11, 40)], T0, None),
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
            t.add_all(&a, &[(k, 10)], T0, None);
        }
    }
    assert_eq!(
        t.add_all(&a, &[(10, 10), (11, 40)], T0, None),
        AddedAll::Counted
    );
    for _ in 0..9 {
        t.add_all(&a, &[(10, 10)], T0, None);
    }
    // Every key but the request's own key 11 is at the floor: key 12 is not counted, and the
    // request is counted in its shared count instead.
    let only_own = t.add_all(&a, &[(11, 40), (12, 10)], T0, Some((3, 1)));
    assert_eq!(only_own, AddedAll::Shared);
    assert_eq!(t.count(&a, &11, T0), 2);
    assert_eq!(t.count(&a, &12, T0), 0);
    assert_eq!(t.len(&a), 4);
    assert_eq!(
        t.add_all(&a, &[(11, 40), (12, 10)], T0, Some((3, 1))),
        AddedAll::SharedFull
    );
    assert_eq!(t.count(&a, &11, T0), 2);
    assert_eq!(budget.used(), t.len(&a));
}

#[test]
fn newcomers_dropping_one_low_key_each_are_counted_until_the_free_drops_are_spent() {
    // 64 keys: 16 a realm, 4 a table of the four.
    let budget = KeyBudget::with_shape(64, 4, Logger::capture().0);
    let t = CountTable::<u32>::new(60, Arc::clone(&budget));
    let a = realm_a();
    // Three keys at two and one at one: each newcomer drops the one key at one, then is it.
    for k in [0, 1, 2] {
        for _ in 0..2 {
            t.add_all(&a, &[(k, 10)], T0, None);
        }
    }
    t.add_all(&a, &[(3, 10)], T0, None);
    // The free drops are the floor (10) times the keys held (4): 40 newcomers are counted
    // as usual and none of them spends the shared count.
    for k in 100..140 {
        assert_eq!(
            t.add_all(&a, &[(k, 10)], T0, Some((1, 1))),
            AddedAll::Counted,
            "newcomer {k}"
        );
    }
    // Past them, a drop is charged: the shared count admits one, then refuses.
    assert_eq!(
        t.add_all(&a, &[(200, 10)], T0, Some((1, 1))),
        AddedAll::Shared
    );
    assert_eq!(
        t.add_all(&a, &[(201, 10)], T0, Some((1, 1))),
        AddedAll::SharedFull
    );
    assert_eq!(budget.used(), t.len(&a));
    // The next window starts afresh.
    assert_eq!(
        t.add_all(&a, &[(202, 10)], T0 + 60, Some((1, 1))),
        AddedAll::Counted
    );
}
