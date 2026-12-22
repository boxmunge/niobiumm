//! The realm's limits settings reach the abuse controls (spec §13).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use crate::ceremony::engine::tests::{begin, count, ip, KIND};
use crate::ceremony::engine::{start, StartError};
use crate::ceremony::harness::Front;
use crate::ceremony::invite::tests::{load, start as invite_start, token};
use crate::realm_ctx::RealmCtx;
use axum::http::StatusCode;
use nbm_store::limits::Limits;
use nbm_store::write_config;

/// Stores `limits` as the realm's settings, as `realm.apply` would, and returns a context.
async fn realm_with(front: &Front, limits: Limits) -> RealmCtx {
    set_limits(front, limits);
    front.realm().await
}

fn set_limits(front: &Front, limits: Limits) {
    let mut cfg = front.env.config.clone();
    cfg.realm.limits = Some(limits);
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
}

async fn start_from(front: &Front, realm: &RealmCtx, cookie: u8) -> Result<String, StartError> {
    start(
        &front.state,
        realm,
        &ip(),
        KIND,
        [cookie; 32],
        None,
        None,
        vec![1],
    )
    .await
}

/// `n` starts from the one IP, each on its own cookie.
async fn starts(front: &Front, realm: &RealmCtx, n: u32) {
    for i in 0..n {
        let mut cookie = [0u8; 32];
        cookie[..4].copy_from_slice(&i.to_be_bytes());
        start(
            &front.state,
            realm,
            &ip(),
            KIND,
            cookie,
            None,
            None,
            vec![1],
        )
        .await
        .unwrap_or_else(|e| panic!("start {i}: {e:?}"));
    }
}

#[tokio::test]
async fn defaults_throttle_the_301st_start() {
    let front = Front::new();
    let realm = front.realm().await;
    for _ in 0..300 {
        begin(&front, &realm, [1; 32]).await;
        front.sql("DELETE FROM ceremonies");
    }
    let r = start_from(&front, &realm, 1).await;
    assert!(matches!(r, Err(StartError::Throttled(_))), "{r:?}");
}

#[tokio::test]
async fn limits_raise_lets_event_spike_through() {
    let front = Front::new();
    let realm = front.realm().await;
    for _ in 0..300 {
        begin(&front, &realm, [1; 32]).await;
        front.sql("DELETE FROM ceremonies");
    }
    assert!(matches!(
        start_from(&front, &realm, 1).await,
        Err(StartError::Throttled(_))
    ));
    // The owner raises both limits: the same address, in the same minute, now passes 400.
    front.sql("DELETE FROM ceremonies");
    let realm = realm_with(
        &front,
        Limits {
            ceremony_starts_per_ip_per_min: Some(1000),
            ceremonies_per_ip: Some(1000),
            ..Limits::default()
        },
    )
    .await;
    starts(&front, &realm, 400).await;
    assert_eq!(count(&front, "ceremonies"), 400);
}

#[tokio::test]
async fn raised_start_rate_alone_still_meets_the_open_ceremony_cap() {
    let front = Front::new();
    let realm = realm_with(
        &front,
        Limits {
            ceremony_starts_per_ip_per_min: Some(1000),
            ..Limits::default()
        },
    )
    .await;
    starts(&front, &realm, 200).await;
    let r = start_from(&front, &realm, 250).await;
    assert!(matches!(r, Err(StartError::Throttled(_))), "{r:?}");
    let lines = front.cap.lines();
    assert!(
        lines
            .iter()
            .any(|l| l["event"] == "throttled" && l["limit"] == "ceremonies_per_ip"),
        "{lines:?}"
    );
}

#[tokio::test]
async fn lowered_start_rate_throttles_sooner_and_names_the_key() {
    let front = Front::new();
    let realm = realm_with(
        &front,
        Limits {
            ceremony_starts_per_ip_per_min: Some(10),
            ..Limits::default()
        },
    )
    .await;
    starts(&front, &realm, 10).await;
    assert!(matches!(
        start_from(&front, &realm, 99).await,
        Err(StartError::Throttled(_))
    ));
    let lines = front.cap.lines();
    assert!(lines
        .iter()
        .any(|l| l["event"] == "throttled" && l["limit"] == "ceremony_starts_per_ip_per_min"));
}

#[tokio::test]
async fn per_cookie_cap_stays_3() {
    let front = Front::new();
    let realm = realm_with(
        &front,
        Limits {
            ceremonies_per_ip: Some(10_000),
            ceremony_starts_per_ip_per_min: Some(10_000),
            ..Limits::default()
        },
    )
    .await;
    for _ in 0..5 {
        begin(&front, &realm, [4; 32]).await;
    }
    assert_eq!(count(&front, "ceremonies"), 3);
}

#[tokio::test]
async fn limits_lowered_throttle_sooner() {
    // failures_per_ip_per_10min: 10 -> the 11th invalid invite from one address is 429.
    // Each attempt comes from its own browser so the per-browser counter (10) never fires.
    let front = Front::new();
    let low = Limits {
        failures_per_ip_per_10min: Some(10),
        ..Limits::default()
    };
    set_limits(&front, low);
    for i in 0..11 {
        let mut b = front.browser();
        let p = load(&mut b).await;
        let (status, _, _) = invite_start(&mut b, &p, &token('z')).await;
        let want = if i < 10 {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        assert_eq!(status, want, "attempt {i}");
    }
    assert!(front
        .cap
        .lines()
        .iter()
        .any(|l| l["event"] == "throttled" && l["limit"] == "failures_per_ip_per_10min"));
}

#[tokio::test]
async fn lowered_authorize_limit_throttles_the_11th() {
    let front = Front::new();
    set_limits(
        &front,
        Limits {
            authorize_per_ip_per_min: Some(10),
            ..Limits::default()
        },
    );
    let mut b = front.browser();
    for i in 0..11 {
        let (status, _, _) = b.get("/r/shop/authorize").await;
        assert_eq!(
            status == StatusCode::TOO_MANY_REQUESTS,
            i == 10,
            "request {i}: {status}"
        );
    }
    assert!(front
        .cap
        .lines()
        .iter()
        .any(|l| l["event"] == "throttled" && l["limit"] == "authorize_per_ip_per_min"));
}

#[tokio::test]
async fn throttled_line_coalesces_per_realm() {
    let front = Front::new();
    let shop = front.realm().await;
    let mut other = shop.clone();
    other.slug = nbm_types::RealmSlug::parse("other").unwrap();
    for r in [&shop, &other, &shop] {
        crate::rate::throttled_by(r, Some("authorize_per_ip_per_min"));
    }
    let realms: Vec<_> = front
        .cap
        .lines()
        .into_iter()
        .filter(|l| l["event"] == "throttled")
        .map(|l| l["realm"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(realms, ["shop", "other"]);
}
