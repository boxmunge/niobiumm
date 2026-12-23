//! Shared-address behaviour of the two-level failure counters: a few browsers failing never
//! block the others behind the same address, many never block a live ceremony or a valid
//! invite, and a full limiter never refuses everyone.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::engine::tests::{begin, count, end, Effects};
use crate::ceremony::engine::{ceremony_id, Done, FailReason};
use crate::ceremony::harness::Front;
use crate::ceremony::invite::tests::{load, new_invite, seed, start, token};
use crate::rate::MAX_BUCKET_ROWS;
use crate::rate_browser::BrowserKey;
use crate::rate_table::MAX_COUNTED_KEYS;
use crate::realm_ctx::RealmCtx;
use axum::http::StatusCode;
use axum::response::Response;
use nbm_types::Clock;

/// One failed finish against a ceremony that does not exist.
async fn fail_once(realm: &RealmCtx, bound: [u8; 32]) -> Result<Result<i64, FailReason>, Response> {
    let (unknown, _) = ceremony_id().unwrap();
    end(realm, &unknown, bound, Box::new(|_, _| panic!("ran"))).await
}

#[tokio::test]
async fn shared_ip_failures_do_not_block_other_browsers() {
    let front = Front::new();
    let realm = front.realm().await;
    for _ in 0..10 {
        assert_eq!(
            fail_once(&realm, [8; 32]).await.unwrap(),
            Err(FailReason::Missing)
        );
    }
    // Cookie A is blocked, even for a live ceremony.
    let a = begin(&front, &realm, [8; 32]).await;
    let blocked = end(&realm, &a, [8; 32], Box::new(|_, _| panic!("ran")))
        .await
        .unwrap_err();
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    // Cookie B on the same address still finishes.
    let b = begin(&front, &realm, [7; 32]).await;
    let done = end(&realm, &b, [7; 32], ok_effects()).await.unwrap();
    assert_eq!(done, Ok(5));
    // 300 failures in all, spread over 30 browsers (10 already counted), block the address.
    for c in 10..39u8 {
        for _ in 0..10 {
            assert_eq!(
                fail_once(&realm, [c; 32]).await.unwrap(),
                Err(FailReason::Missing)
            );
        }
    }
    let resp = fail_once(&realm, [99; 32]).await.unwrap_err();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().contains_key("retry-after"));
    // A browser finishing its own live ceremony is never refused for the others' failures.
    let d = begin(&front, &realm, [98; 32]).await;
    let done = end(&realm, &d, [98; 32], ok_effects()).await.unwrap();
    assert_eq!(done, Ok(5));
}

#[tokio::test]
async fn shared_ip_invalid_tokens_do_not_block_other_browsers() {
    let front = Front::new();
    let tok = token('a');
    seed(&front, new_invite(1, &tok, front.clock.now())).await;
    let mut a = front.browser();
    let pa = load(&mut a).await;
    for _ in 0..10 {
        let (status, _, _) = start(&mut a, &pa, &token('z')).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, _, _) = start(&mut a, &pa, &tok).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "browser A is blocked"
    );
    // Browser B on the same address still redeems.
    let mut b = front.browser();
    let pb = load(&mut b).await;
    let (status, v, _) = start(&mut b, &pb, &tok).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // 300 failures in all, over 30 browsers (10 already counted), block the address.
    for _ in 0..29 {
        let mut c = front.browser();
        let pc = load(&mut c).await;
        for _ in 0..10 {
            let (status, _, _) = start(&mut c, &pc, &token('z')).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
    }
    let mut d = front.browser();
    let pd = load(&mut d).await;
    let (status, _, headers) = start(&mut d, &pd, &token('z')).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key("retry-after"));
    // A valid invite is never refused for the others' failures.
    let (status, v, _) = start(&mut d, &pd, &tok).await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

fn ok_effects() -> Effects {
    Box::new(|_, _| {
        Ok(Ok(Done {
            value: 5,
            events: vec![],
            audit: vec![],
        }))
    })
}

/// Fills the store's bucket table and the browser map with keys of no one in the test.
async fn fill_limiters(front: &Front, realm: &RealmCtx) {
    front.sql(&format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {MAX_BUCKET_ROWS}) \
         INSERT INTO rate_buckets SELECT randomblob(32), {}, 1 FROM n",
        realm.clock.now()
    ));
    for i in 0..u32::try_from(MAX_COUNTED_KEYS).unwrap() {
        let mut k = [0u8; 32];
        k[..4].copy_from_slice(&i.to_be_bytes());
        realm
            .browser_failures
            .record(&realm.realm_id, &BrowserKey(k), realm.clock.now());
    }
}

#[tokio::test]
async fn full_limiters_never_refuse_a_legitimate_finish() {
    let front = Front::new();
    let realm = front.realm().await;
    fill_limiters(&front, &realm).await;
    assert_eq!(count(&front, "rate_buckets"), i64::from(MAX_BUCKET_ROWS));
    // A first failure is answered as a failure, not a 429.
    assert_eq!(
        fail_once(&realm, [3; 32]).await.unwrap(),
        Err(FailReason::Missing)
    );
    // And a real finish goes through.
    let id = begin(&front, &realm, [3; 32]).await;
    assert_eq!(
        end(&realm, &id, [3; 32], ok_effects()).await.unwrap(),
        Ok(5)
    );
}

#[tokio::test]
async fn full_limiters_never_refuse_an_invalid_invite_answer() {
    let front = Front::new();
    let realm = front.realm().await;
    fill_limiters(&front, &realm).await;
    let mut b = front.browser();
    let p = load(&mut b).await;
    let (status, _, _) = start(&mut b, &p, &token('z')).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
