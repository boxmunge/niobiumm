#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::ceremony::engine::tests::{begin, count, end};
use crate::ceremony::engine::{FailReason, Failure};
use crate::ceremony::harness::{seed_member, Front};
use nbm_types::{Clock, Ulid};

/// One failed sign-in finish that names `user` (or nobody), on its own browser.
async fn fail(front: &Front, user: Option<UserId>, browser: u8) {
    let realm = front.realm().await;
    let id = begin(front, &realm, [browser; 32]).await;
    let r = end(
        &realm,
        &id,
        [browser; 32],
        Box::new(move |_, _| {
            Ok(Err(Failure {
                reason: FailReason::Verify("signature"),
                user_id: user,
            }))
        }),
    )
    .await
    .unwrap();
    assert_eq!(r, Err(FailReason::Verify("signature")));
}

fn recorded(front: &Front) -> i64 {
    front.query_i64("SELECT COUNT(*) FROM audit WHERE event = 'signin.failed'")
}

#[tokio::test]
async fn sign_in_failure_naming_no_member_is_logged_not_recorded() {
    let front = Front::new();
    for b in 1..=8 {
        fail(&front, None, b).await;
    }
    assert_eq!(recorded(&front), 0);
    let lines = front.cap.lines();
    let logged = lines
        .iter()
        .filter(|l| l["event"] == "ceremony_failed")
        .filter(|l| {
            l["msg"]
                .as_str()
                .unwrap()
                .ends_with("(no audit record: no_member)")
        })
        .count();
    assert_eq!(logged, 8);
    // Only the address's failure counter was written.
    assert_eq!(count(&front, "rate_buckets"), 1);
}

#[tokio::test]
async fn sign_in_failures_are_recorded_at_most_five_per_member_per_window() {
    let front = Front::new();
    let (una, vic) = (Ulid::from_bytes([1; 16]), Ulid::from_bytes([2; 16]));
    seed_member(&front, &una);
    seed_member(&front, &vic);
    for b in 1..=8 {
        fail(&front, Some(una), b).await;
    }
    assert_eq!(recorded(&front), 5);
    let spent = front
        .cap
        .lines()
        .iter()
        .filter(|l| {
            l["msg"]
                .as_str()
                .is_some_and(|m| m.ends_with("(no audit record: member_budget_spent)"))
        })
        .count();
    assert_eq!(spent, 3);
    // Another member's budget is their own.
    fail(&front, Some(vic), 9).await;
    assert_eq!(recorded(&front), 6);
    // The next window starts a fresh budget.
    let now = front.clock.now();
    front
        .clock
        .advance(WINDOW_SECS - now.rem_euclid(WINDOW_SECS));
    fail(&front, Some(una), 10).await;
    assert_eq!(recorded(&front), 7);
}
