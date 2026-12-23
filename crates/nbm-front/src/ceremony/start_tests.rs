#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A start the open-ceremony caps refuse: answered from reads, and throttled in memory after.
use super::tests::{count, ip};
use super::*;
use crate::ceremony::harness::Front;
use std::time::Duration;

/// Fills the address's open-ceremony cap (200) with live rows.
fn fill_address_cap(front: &Front, realm: &RealmCtx) {
    let hash: String = ip_hash(realm, &ip())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let expires = realm.clock.now().saturating_add(300);
    front.sql(&format!(
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 200) \
         INSERT INTO ceremonies SELECT randomblob(32), 'authenticate', randomblob(32), \
         X'{hash}', NULL, NULL, X'', {expires} FROM n"
    ));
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
    fill_address_cap(&front, &realm);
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
async fn a_capped_start_uses_up_the_address_starts_for_the_minute() {
    let front = Front::new();
    let realm = front.realm().await;
    fill_address_cap(&front, &realm);
    let r = try_start(&front, &realm, &ip()).await;
    assert!(
        matches!(r, Err(StartError::Throttled(n)) if (1..=300).contains(&n)),
        "{r:?}"
    );
    // Room again in the store, but the address waits for the window to end.
    front.sql("DELETE FROM ceremonies");
    let r = try_start(&front, &realm, &ip()).await;
    assert!(
        matches!(r, Err(StartError::Throttled(n)) if (1..=60).contains(&n)),
        "{r:?}"
    );
    assert_eq!(count(&front, "ceremonies"), 0);
    let other = ClientIp("192.0.2.11".parse().unwrap());
    try_start(&front, &realm, &other).await.unwrap();
    assert_eq!(count(&front, "ceremonies"), 1);
}
