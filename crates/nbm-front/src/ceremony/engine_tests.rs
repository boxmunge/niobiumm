#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::*;
use crate::ceremony::api::{self, JsonBody};
use crate::ceremony::harness::{seed_member, Front};
use crate::cookies::FormPurpose;
use crate::http::api_error::{ApiError, PageCode};
use crate::session::cookie;
use crate::stage::{ClaimedActor, FrontEvent};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use nbm_types::{Clock, Ulid};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub fn ip() -> ClientIp {
    ClientIp("192.0.2.10".parse().unwrap())
}

pub(crate) fn rid() -> RequestId {
    RequestId(Ulid::from_bytes([7; 16]))
}

pub(crate) const KIND: CeremonyKind = CeremonyKind::Authenticate;
const ROUTE: &str = "/r/{realm}/sign-in/finish";

pub(crate) async fn begin(front: &Front, realm: &RealmCtx, bound: [u8; 32]) -> String {
    start(
        &front.state,
        realm,
        &ip(),
        KIND,
        bound,
        None,
        None,
        vec![1, 2, 3],
    )
    .await
    .unwrap()
}

fn audit_events(front: &Front) -> Vec<String> {
    let c = rusqlite::Connection::open(front.store_path()).unwrap();
    let mut s = c.prepare("SELECT event FROM audit ORDER BY seq").unwrap();
    s.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

pub(crate) fn count(front: &Front, table: &str) -> i64 {
    front.query_i64(&format!("SELECT COUNT(*) FROM {table}"))
}

pub(crate) type Effects = Box<
    dyn FnOnce(&Transaction, TakenRow) -> Result<Result<Done<i64>, Failure>, StoreError> + Send,
>;

pub(crate) async fn end(
    realm: &RealmCtx,
    id: &str,
    bound: [u8; 32],
    effects: Effects,
) -> Result<Result<i64, FailReason>, Response> {
    finish(realm, &ip(), &rid(), ROUTE, KIND, id, bound, effects).await
}

#[tokio::test]
async fn ceremony_id_is_random_and_hashed() {
    let (a, ha) = ceremony_id().unwrap();
    let (b, _) = ceremony_id().unwrap();
    assert_eq!(a.len(), 43);
    assert_ne!(a, b);
    assert_eq!(ha, ceremony_hash(&a));
}

#[tokio::test]
async fn start_volume_limit_300_per_minute() {
    let front = Front::new();
    let realm = front.realm().await;
    for _ in 0..300 {
        begin(&front, &realm, [1; 32]).await;
        front.sql("DELETE FROM ceremonies");
    }
    let r = start(
        &front.state,
        &realm,
        &ip(),
        KIND,
        [1; 32],
        None,
        None,
        vec![],
    )
    .await;
    assert!(
        matches!(r, Err(StartError::Throttled(n)) if (1..=60).contains(&n)),
        "{r:?}"
    );
    assert_eq!(count(&front, "ceremonies"), 0);
    let other = ClientIp("192.0.2.11".parse().unwrap());
    start(
        &front.state,
        &realm,
        &other,
        KIND,
        [1; 32],
        None,
        None,
        vec![],
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn start_refuses_oversized_state() {
    let front = Front::new();
    let realm = front.realm().await;
    let r = start(
        &front.state,
        &realm,
        &ip(),
        KIND,
        [1; 32],
        None,
        None,
        vec![0; nbm_store::ceremonies::STATE_MAX + 1],
    )
    .await;
    assert!(matches!(r, Err(StartError::TooLarge)), "{r:?}");
    assert_eq!(count(&front, "ceremonies"), 0);
}

#[tokio::test]
async fn start_caps_answer_429_with_retry_after() {
    let front = Front::new();
    let mut b = front.browser();
    for i in 0..=200 {
        let pre = cookie::new_secret().unwrap();
        b.set_cookie(cookie::PRE, &pre);
        let token = crate::ceremony::harness::form_token(&front, FormPurpose::CeremonyStart, &pre);
        let (status, v, h) = b
            .post_json("/r/shop/probe/start", json!({"token": token, "state": "s"}))
            .await;
        if i < 200 {
            assert_eq!(status, StatusCode::OK, "{v}");
        } else {
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            let wait: u64 = h["retry-after"].to_str().unwrap().parse().unwrap();
            assert!((1..=300).contains(&wait), "{wait}");
            assert_eq!(v["error"]["code"], "throttled");
        }
    }
    assert_eq!(count(&front, "ceremonies"), 200);
}

#[tokio::test]
async fn finish_consumes_row_even_on_failure() {
    let front = Front::new();
    let realm = front.realm().await;
    let user = Ulid::from_bytes([1; 16]);
    seed_member(&front, &user);
    let id = begin(&front, &realm, [2; 32]).await;
    let r = end(
        &realm,
        &id,
        [2; 32],
        Box::new(move |tx, row| {
            assert_eq!(row.state, vec![1, 2, 3]);
            tx.execute("UPDATE credentials SET name = 'changed'", [])
                .unwrap();
            Ok(Err(Failure {
                reason: FailReason::Verify("signature"),
                user_id: Some(user),
            }))
        }),
    )
    .await
    .unwrap();
    assert_eq!(r, Err(FailReason::Verify("signature")));
    assert_eq!(count(&front, "ceremonies"), 0);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM credentials WHERE name = 'changed'"),
        0
    );
    assert_eq!(audit_events(&front), ["signin.failed"]);
    assert_eq!(
        count(&front, "rate_buckets"),
        2,
        "the address's and the member's"
    );
    let failed: Vec<_> = front
        .cap
        .lines()
        .into_iter()
        .filter(|l| l["event"] == "ceremony_failed")
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["route"], "/r/{realm}/sign-in/finish");
    assert!(failed[0]["msg"].as_str().unwrap().contains("signature"));
}

#[tokio::test]
async fn finish_missing_writes_no_audit() {
    let front = Front::new();
    let realm = front.realm().await;
    let ran = Arc::new(AtomicBool::new(false));
    let flag = ran.clone();
    let (unknown, _) = ceremony_id().unwrap();
    let r = end(
        &realm,
        &unknown,
        [3; 32],
        Box::new(move |_, _| {
            flag.store(true, Ordering::SeqCst);
            Ok(Err(Failure {
                reason: FailReason::Duplicate,
                user_id: None,
            }))
        }),
    )
    .await
    .unwrap();
    assert_eq!(r, Err(FailReason::Missing));
    assert!(!ran.load(Ordering::SeqCst));
    assert_eq!(count(&front, "audit"), 0);
    assert_eq!(count(&front, "rate_buckets"), 1);
    // The wrong bound cookie finds nothing either, and consumes nothing.
    let id = begin(&front, &realm, [4; 32]).await;
    let r = end(&realm, &id, [5; 32], Box::new(|_, _| panic!("ran")))
        .await
        .unwrap();
    assert_eq!(r, Err(FailReason::Missing));
    assert_eq!(count(&front, "ceremonies"), 1);
    // An expired row is consumed and still writes no audit.
    front.clock.advance(301);
    let r = end(&realm, &id, [4; 32], Box::new(|_, _| panic!("ran")))
        .await
        .unwrap();
    assert_eq!(r, Err(FailReason::Expired));
    assert_eq!(count(&front, "ceremonies"), 0);
    assert_eq!(count(&front, "audit"), 0);
}

#[tokio::test]
async fn finish_counter_regression_flags_and_audits() {
    let front = Front::new();
    let realm = front.realm().await;
    let user = Ulid::from_bytes([1; 16]);
    let row = seed_member(&front, &user);
    let id = begin(&front, &realm, [6; 32]).await;
    let r = end(
        &realm,
        &id,
        [6; 32],
        Box::new(move |_, _| {
            Ok(Err(Failure {
                reason: FailReason::CounterRegression { row },
                user_id: Some(user),
            }))
        }),
    )
    .await
    .unwrap();
    assert_eq!(r, Err(FailReason::CounterRegression { row }));
    assert_eq!(
        front.query_i64(&format!(
            "SELECT flagged_counter_regression FROM credentials WHERE id = {row}"
        )),
        1
    );
    assert_eq!(
        audit_events(&front),
        ["signin.failed", "credential.counter_regression"]
    );
    let c = rusqlite::Connection::open(front.store_path()).unwrap();
    let (actor, target, details, ip_text): (Option<String>, Option<String>, String, String) = c
        .query_row(
            "SELECT actor_id, target, details, source_ip FROM audit WHERE seq = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    // An anonymous sign-in only claims to be the user: the user is the target, not the actor.
    assert_eq!(actor, None);
    assert_eq!(target.as_deref(), Some(user.to_string().as_str()));
    assert_eq!(
        serde_json::from_str::<Value>(&details).unwrap(),
        json!({"reason": "counter_regression"})
    );
    assert_eq!(ip_text, "192.0.2.10");
}

#[tokio::test]
async fn finish_success_stages_events_and_touches_marker() {
    let front = Front::new();
    let realm = front.realm().await;
    let user = Ulid::from_bytes([1; 16]);
    seed_member(&front, &user);
    let marker = realm.store.outbox_marker();
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    assert!(!marker.exists());
    let id = begin(&front, &realm, [7; 32]).await;
    let at = front.clock.now();
    let r = end(
        &realm,
        &id,
        [7; 32],
        Box::new(move |tx, _| {
            tx.execute("UPDATE credentials SET name = 'kept'", [])
                .unwrap();
            Ok(Ok(Done {
                value: 42,
                events: vec![Staged {
                    event: FrontEvent::UserEnabled { user_id: user },
                    actor: ClaimedActor::User(user),
                }],
                audit: vec![AuditEntry {
                    at,
                    actor_kind: "user".into(),
                    actor_id: Some(user.to_string()),
                    event: "signin.succeeded".into(),
                    target: None,
                    source_ip: None,
                    request_id: None,
                    details: json!({}),
                }],
            }))
        }),
    )
    .await
    .unwrap();
    assert_eq!(r, Ok(42));
    assert_eq!(count(&front, "ceremonies"), 0);
    assert_eq!(count(&front, "journal_outbox"), 1);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM credentials WHERE name = 'kept'"),
        1
    );
    assert_eq!(audit_events(&front), ["signin.succeeded"]);
    assert_eq!(count(&front, "rate_buckets"), 0);
    assert!(marker.exists());
}

#[tokio::test]
async fn finish_blocked_after_10_failures() {
    let front = Front::new();
    let realm = front.realm().await;
    for _ in 0..10 {
        let (unknown, _) = ceremony_id().unwrap();
        let r = end(&realm, &unknown, [8; 32], Box::new(|_, _| panic!("ran")))
            .await
            .unwrap();
        assert_eq!(r, Err(FailReason::Missing));
    }
    let ran = Arc::new(AtomicBool::new(false));
    let flag = ran.clone();
    let id = begin(&front, &realm, [8; 32]).await;
    let resp = end(
        &realm,
        &id,
        [8; 32],
        Box::new(move |_, _| {
            flag.store(true, Ordering::SeqCst);
            Ok(Ok(Done {
                value: 1,
                events: vec![],
                audit: vec![],
            }))
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().contains_key("retry-after"));
    assert!(!ran.load(Ordering::SeqCst));
    // Throttled before the take: the ceremony is still there.
    assert_eq!(count(&front, "ceremonies"), 1);
}

#[tokio::test]
async fn finish_store_error_is_503_json() {
    let front = Front::new();
    let realm = front.realm().await;
    let id = begin(&front, &realm, [9; 32]).await;
    let resp = end(
        &realm,
        &id,
        [9; 32],
        Box::new(|_, _| Err(StoreError::Tampered("stub".into()))),
    )
    .await
    .unwrap_err();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let v: Value = serde_json::from_str(&crate::http::test_env::body(resp).await).unwrap();
    assert_eq!(v["error"]["code"], "unavailable");
    // The ceremony stays consumed and the failure is counted.
    assert_eq!(count(&front, "ceremonies"), 0);
    assert_eq!(count(&front, "rate_buckets"), 1);
    assert_eq!(unavailable_lines(&front), 1);
}

fn unavailable_lines(front: &Front) -> usize {
    front
        .cap
        .lines()
        .iter()
        .filter(|l| l["event"] == "ceremony_unavailable")
        .count()
}

#[tokio::test]
async fn finish_store_error_while_recording_failure_keeps_deletion() {
    let front = Front::new();
    let realm = front.realm().await;
    let user = Ulid::from_bytes([1; 16]);
    seed_member(&front, &user);
    let id = begin(&front, &realm, [10; 32]).await;
    // Flagging a credential row that does not exist is a store error inside the failure path,
    // after its `signin.failed` row was appended.
    let resp = end(
        &realm,
        &id,
        [10; 32],
        Box::new(move |tx, _| {
            tx.execute("UPDATE credentials SET name = 'changed'", [])
                .unwrap();
            Ok(Err(Failure {
                reason: FailReason::CounterRegression { row: 999_999 },
                user_id: Some(user),
            }))
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(count(&front, "ceremonies"), 0);
    assert_eq!(count(&front, "rate_buckets"), 1);
    assert_eq!(count(&front, "audit"), 0);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM credentials WHERE name = 'changed'"),
        0
    );
    assert_eq!(unavailable_lines(&front), 1);
}

/// SQLite ended the transaction (seen on a read-only container root) or `ROLLBACK TO` failed: the cause is logged.
#[tokio::test]
async fn finish_store_error_that_defeats_the_rollback_logs_the_cause() {
    for (sql, rollback_failed) in [("ROLLBACK", false), ("RELEASE effects", true)] {
        let front = Front::new();
        let realm = front.realm().await;
        let id = begin(&front, &realm, [11; 32]).await;
        let effects: Effects = Box::new(move |tx, _| {
            tx.execute_batch(sql).unwrap();
            Err(StoreError::Tampered("the underlying cause".into()))
        });
        let resp = end(&realm, &id, [11; 32], effects).await.unwrap_err();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let text = serde_json::to_string(&front.cap.lines()).unwrap();
        assert!(text.contains("the underlying cause"), "{sql}: {text}");
        assert_eq!(text.contains("savepoint"), rollback_failed, "{sql}: {text}");
        assert_eq!(count(&front, "ceremonies"), 1, "{sql}");
        assert_eq!(unavailable_lines(&front), 1, "{sql}");
    }
}

fn ok_json(v: &Value) -> Response {
    (
        StatusCode::OK,
        [("content-type", "application/json")],
        v.to_string(),
    )
        .into_response()
}

// A test-only pair of endpoints driving `start` and `finish`, mounted in the realm tree so the
// whole middleware stack runs in front of them.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeStart {
    token: String,
    state: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeFinish {
    token: String,
    ceremony: String,
    ok: bool,
}

async fn probe_start(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ip: ClientIp,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: ProbeStart = match api::parse(&body.0) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let pre = cookie::pre_value(&headers);
    let pre = match api::guard(
        state.mac(),
        &realm,
        &headers,
        FormPurpose::CeremonyStart,
        pre,
        &req.token,
    ) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let bound = cookie::hash(pre);
    match start(
        &state,
        &realm,
        &ip,
        KIND,
        bound,
        None,
        None,
        req.state.into_bytes(),
    )
    .await
    {
        Ok(id) => ok_json(&json!({"ceremony": id})),
        Err(StartError::Throttled(n)) => api::throttled(n),
        Err(StartError::TooLarge) => {
            ApiError::of(PageCode::TooManyPasskeys).into_response(StatusCode::BAD_REQUEST)
        }
        Err(StartError::Failed(_)) => api::unavailable(),
    }
}

async fn probe_finish(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: ProbeFinish = match api::parse(&body.0) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let pre = cookie::pre_value(&headers);
    let pre = match api::guard(
        state.mac(),
        &realm,
        &headers,
        FormPurpose::CeremonyFinish,
        pre,
        &req.token,
    ) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let bound = cookie::hash(pre);
    let ok = req.ok;
    let r = finish(
        &realm,
        &ip,
        &rid,
        "/r/{realm}/probe/finish",
        KIND,
        &req.ceremony,
        bound,
        move |_, _| {
            Ok(if ok {
                Ok(Done {
                    value: (),
                    events: vec![],
                    audit: vec![],
                })
            } else {
                Err(Failure {
                    reason: FailReason::Verify("probe"),
                    user_id: None,
                })
            })
        },
    )
    .await;
    match r {
        Ok(Ok(())) => ok_json(&json!({"ok": true})),
        Ok(Err(_)) => ApiError::new(
            PageCode::PasskeyFailed,
            &[("realm", &realm.config.realm.display_name)],
        )
        .into_response(StatusCode::BAD_REQUEST),
        Err(r) => r,
    }
}

pub(crate) fn probe_routes() -> Router<AppState> {
    Router::new()
        .route("/probe/start", post(probe_start))
        .route("/probe/finish", post(probe_finish))
}

#[tokio::test]
async fn probe_round_trip_over_http() {
    let front = Front::new();
    let mut b = front.browser();
    let pre = cookie::new_secret().unwrap();
    b.set_cookie(cookie::PRE, &pre);
    let start_token =
        crate::ceremony::harness::form_token(&front, FormPurpose::CeremonyStart, &pre);
    let finish_token =
        crate::ceremony::harness::form_token(&front, FormPurpose::CeremonyFinish, &pre);
    let (status, v, _) = b
        .post_json(
            "/r/shop/probe/start",
            json!({"token": start_token, "state": "s"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let id = v["ceremony"].as_str().unwrap().to_owned();
    let (status, v, _) = b
        .post_json(
            "/r/shop/probe/finish",
            json!({"token": finish_token, "ceremony": id, "ok": false}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], "passkey_failed");
    // Consumed by the failure: the same id now finds nothing.
    let (status, v, _) = b
        .post_json(
            "/r/shop/probe/finish",
            json!({"token": finish_token, "ceremony": id, "ok": true}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert!(front.cap.lines().iter().all(|l| l["event"] != "wiring_bug"));
}
