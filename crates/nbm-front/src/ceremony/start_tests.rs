#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Starts at the open-ceremony caps: the address cap replaces the address's oldest ceremony,
//! and a start the realm cap refuses is answered from reads.
use super::tests::{count, ip};
use super::*;
use crate::ceremony::harness::Front;
use std::time::Duration;

/// Inserts `n` live rows on the test address.
fn fill_address(front: &Front, realm: &RealmCtx, n: u32) {
    let hash: String = ip_hash(realm, &ip())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let expires = realm.clock.now().saturating_add(300);
    front.sql(&format!(
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < {n}) \
         INSERT INTO ceremonies SELECT randomblob(32), 'authenticate', randomblob(32), \
         X'{hash}', NULL, NULL, X'', {expires} FROM n"
    ));
}

/// Fills the realm's open-ceremony cap (20,000), the test address holding its fair share.
fn fill_realm_cap(front: &Front, realm: &RealmCtx) {
    let share = u32::try_from(nbm_store::ceremonies::FAIR_SHARE).unwrap();
    let expires = realm.clock.now().saturating_add(300);
    front.sql(&format!(
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < {}) \
         INSERT INTO ceremonies SELECT randomblob(32), 'authenticate', randomblob(32), \
         randomblob(32), NULL, NULL, X'', {expires} FROM n",
        20_000u32.saturating_sub(share)
    ));
    // Inserted last, so the realm's oldest are others'.
    fill_address(front, realm, share);
}

async fn try_start(front: &Front, realm: &RealmCtx, from: &ClientIp) -> Result<String, StartError> {
    start(
        &front.state,
        realm,
        from,
        CeremonyKind::Authenticate,
        [1; 32],
        None,
        None,
        vec![],
    )
    .await
}

#[tokio::test]
async fn a_capped_start_is_refused_while_another_writer_holds_the_store() {
    let front = Front::new();
    let realm = front.realm().await;
    fill_realm_cap(&front, &realm);
    // Warm the realm's connection, then hold the write lock from outside.
    let other = ClientIp("192.0.2.77".parse().unwrap());
    try_start(&front, &realm, &other).await.unwrap();
    let holder = rusqlite::Connection::open(front.store_path()).unwrap();
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    let r = tokio::time::timeout(Duration::from_secs(3), try_start(&front, &realm, &ip()))
        .await
        .expect("a capped start does not wait for the write lock");
    assert!(matches!(r, Err(StartError::Throttled(_))), "{r:?}");
    holder.execute_batch("ROLLBACK").unwrap();
}

#[tokio::test]
async fn a_start_at_the_address_cap_replaces_the_oldest_and_never_waits_out_the_minute() {
    let front = Front::new();
    let realm = front.realm().await;
    fill_address(&front, &realm, 200);
    for n in 0..3 {
        let mut cookie = [9u8; 32];
        cookie[0] = n;
        let r = start(
            &front.state,
            &realm,
            &ip(),
            CeremonyKind::Authenticate,
            cookie,
            None,
            None,
            vec![],
        )
        .await;
        assert!(r.is_ok(), "start {n}: {r:?}");
        assert_eq!(count(&front, "ceremonies"), 200);
    }
}

#[tokio::test]
async fn a_members_reauthentication_and_passkey_add_do_not_spend_the_address_start_limit() {
    let front = Front::new();
    let realm = front.realm().await;
    let now = realm.clock.now();
    let per_min = realm
        .config
        .realm
        .effective_limits()
        .ceremony_starts_per_ip_per_min;
    // Anonymous starts from the shared address have used up its minute.
    let key = RateKey::Ip(ip().rate_key());
    let starts = &front.state.volume().ceremony_start;
    while starts.allow(&realm.realm_id, &key, now, per_min) == Decision::Allowed {}
    assert!(matches!(
        try_start(&front, &realm, &ip()).await,
        Err(StartError::Throttled(_))
    ));
    // A signed-in member behind it still starts both.
    let user = UserId::parse("01jf0000000000000000000001").unwrap();
    for kind in [CeremonyKind::Reauthenticate, CeremonyKind::RegisterAdd] {
        let r = start(
            &front.state,
            &realm,
            &ip(),
            kind,
            [2; 32],
            Some(user),
            None,
            vec![],
        )
        .await;
        assert!(r.is_ok(), "{kind:?}: {r:?}");
    }
}

/// A start its `/48` count refuses is counted under neither key, so one allocation's starts
/// past its wide limit never fill the realm's start counts with its many `/64` keys.
#[tokio::test]
async fn a_start_its_wide_prefix_refuses_counts_under_no_key() {
    let front = Front::new();
    let realm = front.realm().await;
    let now = realm.clock.now();
    let per_min = realm
        .config
        .realm
        .effective_limits()
        .ceremony_starts_per_ip_per_min;
    let starts = &front.state.volume().ceremony_start;
    let narrow = |n: u16| ClientIp(std::net::IpAddr::from([0x2001, 0xdb8, 7, n, 0, 0, 0, 1]));
    let wide = RateKey::Ip(narrow(0).wide_rate_key().unwrap());
    let wide_limit = per_min.saturating_mul(4);
    while starts.allow(&realm.realm_id, &wide, now, wide_limit) == Decision::Allowed {}
    let held = starts.keys(&realm.realm_id);
    for n in 1..=50 {
        assert!(matches!(
            try_start(&front, &realm, &narrow(n)).await,
            Err(StartError::Throttled(_))
        ));
    }
    assert_eq!(starts.keys(&realm.realm_id), held);
    assert_eq!(count(&front, "ceremonies"), 0);
}
