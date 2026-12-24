//! What adds up across sources: an IPv6 `/48`'s shares, a realm's largest answers, the part of
//! an answer front still holds, and the body places a holder gives up when it ends.
#![allow(clippy::unwrap_used)]
use super::holds::{held_route, with_body};
use super::*;
use crate::mw::body_limit;
use std::sync::Mutex as StdMutex;

#[test]
fn an_ipv6_source_also_counts_under_its_48() {
    let narrow = Source::of("2001:db8:0:1ff::1".parse().unwrap());
    let sibling = Source::of("2001:db8:0:200::1".parse().unwrap());
    let elsewhere = Source::of("2001:db8:1:100::1".parse().unwrap());
    assert_ne!(narrow, sibling);
    assert_eq!(Key::Body(narrow).wide(), Key::Body(sibling).wide());
    assert_ne!(Key::Body(narrow).wide(), Key::Body(elsewhere).wide());
    assert!(matches!(
        Key::Light(narrow).wide(),
        Some(Key::Light(Source::V6Wide(_)))
    ));
    let v4 = Source::of("192.0.2.1".parse().unwrap());
    assert_eq!(Key::Ordinary(v4).wide(), None);
}

#[test]
fn one_48_holds_well_under_the_connections_and_body_places() {
    use crate::http::serve::{BODY_PLACES, MAX_CONNECTIONS};
    let l = ShareLimits::PRODUCTION;
    let all = |p: Places| p.share + p.queue;
    let wide = all(l.wide_body) + all(l.wide_ordinary) + all(l.wide_light);
    assert!(wide * 4 <= MAX_CONNECTIONS * 3, "{wide}");
    assert!(
        l.wide_body.share * 4 <= BODY_PLACES,
        "{}",
        l.wide_body.share
    );
    // One `/56` alone never meets its `/48`'s limits.
    assert!(l.wide_body.share >= l.body.share);
    assert!(l.wide_ordinary.share >= l.ordinary.share);
    assert!(l.wide_light.share >= l.light.share);
}

#[tokio::test(start_paused = true)]
async fn the_56s_of_one_48_hold_only_its_body_share() {
    let (log, _) = Logger::capture();
    let release = Arc::new(Release::new());
    let app = Router::new()
        .route("/slow", held_route(&release))
        .layer(layer_with(log, LIMITS));
    // Two `/56`s of one `/48` take its two body places.
    let held: Vec<_> = ["2001:db8:0:100::1", "2001:db8:0:200::1"]
        .iter()
        .map(|ip| tokio::spawn(app.clone().oneshot(with_body("/slow", ip))))
        .collect();
    tokio::task::yield_now().await;
    // A third `/56` of it is refused at once; another `/48` is not.
    let over = tokio::time::timeout(
        Duration::from_millis(10),
        app.clone().oneshot(with_body("/slow", "2001:db8:0:300::1")),
    )
    .await
    .expect("refused at once")
    .unwrap();
    assert_eq!(over.status(), StatusCode::SERVICE_UNAVAILABLE);
    let other = tokio::spawn(app.clone().oneshot(with_body("/slow", "2001:db8:1:100::1")));
    tokio::task::yield_now().await;
    release.notify_waiters();
    for h in held.into_iter().chain([other]) {
        assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
    }
}

#[tokio::test(start_paused = true)]
async fn the_56s_of_one_48_hold_only_its_ordinary_share() {
    let (log, _) = Logger::capture();
    let release = Arc::new(Release::new());
    let app = Router::new()
        .route("/slow", held_route(&release))
        .layer(layer_with(log, LIMITS));
    // Three `/56`s: four hold the `/48`'s places, two wait, the rest are refused at once.
    let mut held = Vec::new();
    for ip in [
        "2001:db8:0:100::1",
        "2001:db8:0:200::1",
        "2001:db8:0:300::1",
    ] {
        for _ in 0..2 {
            held.push(tokio::spawn(app.clone().oneshot(from("/slow", ip))));
            tokio::task::yield_now().await;
        }
    }
    let over = tokio::time::timeout(
        Duration::from_millis(10),
        app.clone().oneshot(from("/slow", "2001:db8:0:400::1")),
    )
    .await
    .expect("refused at once")
    .unwrap();
    assert_eq!(over.status(), StatusCode::SERVICE_UNAVAILABLE);
    release.notify_waiters();
    for h in held {
        assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
    }
}

/// An admin page of realm `shop` that reserves the largest answer and answers 30 bytes.
fn admin_page() -> axum::routing::MethodRouter {
    get(|Extension(t): Extension<ShareTicket>| async move {
        if t.reserve_largest_answer(realm()).is_err() {
            return "refused".into_response();
        }
        vec![b'p'; 30].into_response()
    })
}

#[tokio::test]
async fn one_realms_admin_pages_from_many_sources_leave_the_total_to_others() {
    let (log, cap) = Logger::capture();
    let limits = ShareLimits {
        max_response: 40,
        realm_bytes: 50,
        ..LIMITS
    };
    let app = Router::new()
        .route("/r/shop/admin", admin_page())
        .route("/n/{n}", get(sized))
        .layer(layer_with(log, limits));
    // Pages from five sources, none read: the first is counted, the rest would pass the
    // realm's cap and are refused before they are built.
    let mut unread = Vec::new();
    for i in 1..=5 {
        let r = app
            .clone()
            .oneshot(from("/r/shop/admin", &format!("192.0.2.{i}")))
            .await
            .unwrap();
        let want = if i == 1 {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        assert_eq!(r.status(), want, "page {i}");
        unread.push(r);
    }
    assert!(cap
        .lines()
        .iter()
        .any(|l| l["event"] == "realm_answers_full"));
    // Every other request is still admitted.
    let r = app
        .clone()
        .oneshot(from("/n/20", "192.0.2.9"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // Once the first page is written, the realm's room is back.
    drop(unread);
    let again = app
        .oneshot(from("/r/shop/admin", "192.0.2.2"))
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::OK);
}

/// An admin page of `realm` that reserves the largest answer and answers 25 bytes.
fn admin_page_of(realm: RealmId) -> axum::routing::MethodRouter {
    get(move |Extension(t): Extension<ShareTicket>| async move {
        if t.reserve_largest_answer(realm).is_err() {
            return "refused".into_response();
        }
        vec![b'p'; 25].into_response()
    })
}

#[tokio::test]
async fn admin_pages_of_every_realm_together_leave_room_for_other_requests() {
    let (log, cap) = Logger::capture();
    let limits = ShareLimits {
        max_response: 25,
        realm_bytes: 25,
        admin_bytes: 75,
        ..LIMITS
    };
    let other = RealmId::parse("rlm_01jf0000000000000000000001").unwrap();
    let third = RealmId::parse("rlm_01jf0000000000000000000002").unwrap();
    let fourth = RealmId::parse("rlm_01jf0000000000000000000003").unwrap();
    let app = Router::new()
        .route("/r/shop/admin", admin_page_of(realm()))
        .route("/r/other/admin", admin_page_of(other))
        .route("/r/third/admin", admin_page_of(third))
        .route("/r/fourth/admin", admin_page_of(fourth))
        .route("/n/{n}", get(sized))
        .layer(layer_with(log, limits));
    // Pages none read: each realm holds one page at a time, so two realms leave room for a
    // third realm's page; a fourth realm finds every admin byte taken.
    let mut unread = Vec::new();
    for (i, (path, want)) in [
        ("/r/shop/admin", StatusCode::OK),
        ("/r/shop/admin", StatusCode::SERVICE_UNAVAILABLE),
        ("/r/other/admin", StatusCode::OK),
        ("/r/other/admin", StatusCode::SERVICE_UNAVAILABLE),
        ("/r/third/admin", StatusCode::OK),
        ("/r/fourth/admin", StatusCode::SERVICE_UNAVAILABLE),
    ]
    .into_iter()
    .enumerate()
    {
        let r = app
            .clone()
            .oneshot(from(path, &format!("192.0.2.{}", i + 1)))
            .await
            .unwrap();
        assert_eq!(r.status(), want, "page {i}");
        unread.push(r);
    }
    assert!(cap
        .lines()
        .iter()
        .any(|l| l["event"] == "admin_answers_full"));
    // Requests that reserve nothing are still admitted.
    let r = app
        .clone()
        .oneshot(from("/n/20", "192.0.2.9"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    drop(unread);
}

#[tokio::test]
async fn only_the_part_of_an_answer_front_still_holds_is_counted() {
    let (log, _) = Logger::capture();
    let size = 200_000;
    let limits = ShareLimits {
        response_bytes: 150_000,
        source_bytes: 1 << 20,
        wide_bytes: 1 << 20,
        max_response: 1 << 20,
        ..LIMITS
    };
    let app = Router::new()
        .route(
            "/big",
            get(move || async move { vec![b'z'; size].into_response() }),
        )
        .route("/n/{n}", get(sized))
        .layer(layer_with(log, limits));
    let resp = app
        .clone()
        .oneshot(from("/big", "192.0.2.1"))
        .await
        .unwrap();
    let r = app
        .clone()
        .oneshot(from("/n/1", "192.0.2.2"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    // The connection takes a little over half; what is left is all that counts now.
    let mut body = resp.into_body();
    let mut taken = 0;
    while taken <= size / 2 {
        taken += body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap()
            .len();
    }
    let r = app
        .clone()
        .oneshot(from("/n/1", "192.0.2.2"))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // The rest still arrives whole.
    let rest = axum::body::to_bytes(body, size).await.unwrap();
    assert_eq!(taken + rest.len(), size);
    assert!(rest.iter().all(|b| *b == b'z'));
}

#[tokio::test]
async fn a_back_channel_post_leaves_the_body_share_once_its_body_is_read() {
    let (log, _) = Logger::capture();
    let release = Arc::new(Release::new());
    let app = Router::new()
        .route("/r/shop/token", held_route(&release))
        .route("/slow", held_route(&release))
        .layer(body_limit::layer_with(16, Duration::from_secs(5)))
        .layer(layer_with(log, LIMITS));
    let ip = "192.0.2.1";
    // Two token calls with their bodies read are held in the ordinary share (two places), not
    // the body share (one place, one waiting): a third waits rather than being refused.
    let mut calls = Vec::new();
    for _ in 0..3 {
        calls.push(tokio::spawn(
            app.clone().oneshot(with_body("/r/shop/token", ip)),
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The body share is free again for the source's other requests with a body.
    let other = tokio::spawn(app.clone().oneshot(with_body("/slow", ip)));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!other.is_finished());
    release.notify_waiters();
    for h in calls.into_iter().chain([other]) {
        assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
    }
}

/// A body request's global body place goes when its handler returns, before its source's
/// place (which stays until the answer is written), and the oldest waiter gets it: so the
/// sources holding the body places can never keep another source's waiting request out.
#[tokio::test]
async fn a_body_place_goes_to_the_oldest_waiter_before_the_holder_answer_is_written() {
    let (log, _) = Logger::capture();
    let order = Arc::new(StdMutex::new(Vec::new()));
    let gate = Arc::new(Release::new());
    let route = |name: &'static str, wait: bool| {
        let (order, gate) = (Arc::clone(&order), Arc::clone(&gate));
        post(move || {
            let (order, gate) = (Arc::clone(&order), Arc::clone(&gate));
            async move {
                order.lock().unwrap().push(name);
                if wait {
                    gate.notified().await;
                }
                vec![b'a'; 10].into_response()
            }
        })
    };
    let app = Router::new()
        .route("/a1", route("a1", true))
        .route("/b1", route("b1", false))
        .route("/c1", route("c1", false))
        .route("/a2", route("a2", false))
        .layer(body_limit::layer_with(1, Duration::from_secs(5)))
        .layer(layer_with(log, LIMITS));
    let send = |path: &'static str, ip: &'static str| {
        tokio::spawn(app.clone().oneshot(with_body(path, ip)))
    };
    let a1 = send("/a1", "192.0.2.1");
    tokio::time::sleep(Duration::from_millis(20)).await;
    // Two other sources wait for the body place, in this order; a1's source queues another.
    let b1 = send("/b1", "192.0.2.2");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let c1 = send("/c1", "192.0.2.3");
    tokio::time::sleep(Duration::from_millis(20)).await;
    let a2 = send("/a2", "192.0.2.1");
    tokio::time::sleep(Duration::from_millis(20)).await;
    gate.notify_waiters();
    // a1's answer is not read: its source place is still held, its body place is not.
    let a1 = a1.await.unwrap().unwrap();
    for h in [b1, c1] {
        assert_eq!(h.await.unwrap().unwrap().status(), StatusCode::OK);
    }
    assert_eq!(*order.lock().unwrap(), ["a1", "b1", "c1"]);
    drop(a1);
    assert_eq!(a2.await.unwrap().unwrap().status(), StatusCode::OK);
    assert_eq!(*order.lock().unwrap(), ["a1", "b1", "c1", "a2"]);
}

#[tokio::test(start_paused = true)]
async fn an_admin_page_its_connection_stops_taking_is_let_go_after_the_write_idle() {
    let (log, cap) = Logger::capture();
    let limits = ShareLimits {
        max_response: 40,
        realm_bytes: 50,
        ..LIMITS
    };
    let app = Router::new()
        .route("/r/shop/admin", admin_page())
        .layer(layer_with(log, limits));
    let page = |ip: &str| app.clone().oneshot(from("/r/shop/admin", ip));
    let stalled = page("192.0.2.1").await.unwrap();
    assert_eq!(stalled.status(), StatusCode::OK);
    // Unread, it holds the realm's room for one page.
    let r = page("192.0.2.2").await.unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    tokio::time::sleep(paced::WRITE_IDLE - std::time::Duration::from_secs(1)).await;
    let r = page("192.0.2.2").await.unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    // Taking nothing for the write idle, it is let go: the room is back, and the connection
    // that stalled is ended rather than sent the rest.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let r = page("192.0.2.3").await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(cap
        .lines()
        .iter()
        .any(|l| l["event"] == "answer_write_stalled"));
    assert!(axum::body::to_bytes(stalled.into_body(), 100)
        .await
        .is_err());
}
