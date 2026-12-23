//! Each request's deadline: [`REQUEST_DEADLINE`] from when it reaches the source share.
//!
//! The proxy gives `front` [`PROXY_WAIT`] to start answering. Every wait a request makes
//! before it commits a change (its share's queue, a body place, a request place, the realm's
//! store connection and write lock, a running admin op, a signer connection and its calls)
//! takes its time from what is left of the deadline, so a request that would run out is
//! refused with a retryable `503` before it writes anything, never answered by the proxy's
//! `502` after it did. Once a change has committed, only the answer is left to send, within
//! [`ANSWER_GRACE`]; the handler cap (`HANDLER_TIMEOUT`) is the two together, a backstop that
//! a request bounded this way never reaches.
//!
//! The deadline is a task-local value set by the source-share layer around the rest of the
//! stack; work a request hands to a task of its own carries it there ([`carry`]). Work
//! outside any request (start-up, background ticks) has no deadline and keeps its own fixed
//! bounds.
use std::future::Future;
use std::time::{Duration, Instant};

/// How long a request may take to reach its commit point.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(8);
/// What a request may take after its commit point to hand over its answer.
pub const ANSWER_GRACE: Duration = Duration::from_secs(1);
/// How long the control plane's proxy waits for `front` to start answering
/// (`response_header_timeout`).
pub const PROXY_WAIT: Duration = Duration::from_secs(10);
/// What a wait in front of a store write leaves of the deadline for the write itself.
pub const WRITE_RESERVE: Duration = Duration::from_secs(1);

// The worst case before the commit point plus the answer stays under 9 seconds, a second
// short of the proxy's wait.
const _: () = assert!(
    REQUEST_DEADLINE.as_millis() + ANSWER_GRACE.as_millis() <= 9_000
        && 9_000 < PROXY_WAIT.as_millis()
        && WRITE_RESERVE.as_millis() < REQUEST_DEADLINE.as_millis()
);

tokio::task_local! {
    static DEADLINE: Instant;
}

/// Runs `f` as a request whose deadline is [`REQUEST_DEADLINE`] from now.
pub async fn within<F: Future>(f: F) -> F::Output {
    let now = Instant::now();
    at(now.checked_add(REQUEST_DEADLINE).unwrap_or(now), f).await
}

/// Runs `f` with the deadline `deadline`.
pub async fn at<F: Future>(deadline: Instant, f: F) -> F::Output {
    DEADLINE.scope(deadline, f).await
}

/// Runs `f`, in a task of its own, with the current request's deadline, if any.
pub async fn carry<F: Future>(deadline: Option<Instant>, f: F) -> F::Output {
    match deadline {
        Some(d) => at(d, f).await,
        None => f.await,
    }
}

/// The current request's deadline; `None` outside a request.
#[must_use]
pub fn current() -> Option<Instant> {
    DEADLINE.try_with(|d| *d).ok()
}

/// `wait`, or what is left of the request's deadline when that is less.
#[must_use]
pub fn bounded(wait: Duration) -> Duration {
    match current() {
        Some(d) => wait.min(d.saturating_duration_since(Instant::now())),
        None => wait,
    }
}

/// When a wait that comes before a store write must end: `wait` from now, or the request's
/// deadline less [`WRITE_RESERVE`], whichever is sooner.
#[must_use]
pub fn before_write(wait: Duration) -> Instant {
    let now = Instant::now();
    let own = now.checked_add(wait).unwrap_or(now);
    match current() {
        Some(d) => own.min(d.checked_sub(WRITE_RESERVE).unwrap_or(d)),
        None => own,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn waits_take_their_time_from_what_is_left() {
        assert_eq!(current(), None);
        assert_eq!(bounded(Duration::from_secs(5)), Duration::from_secs(5));
        within(async {
            let left = bounded(Duration::from_secs(60));
            assert!(left <= REQUEST_DEADLINE && left > REQUEST_DEADLINE - Duration::from_secs(1));
            assert_eq!(bounded(Duration::from_secs(2)), Duration::from_secs(2));
            let end = before_write(Duration::from_secs(60));
            let d = current().unwrap();
            assert_eq!(end, d - WRITE_RESERVE);
            let carried = tokio::spawn(carry(current(), async { current() }));
            assert_eq!(carried.await.unwrap(), Some(d));
        })
        .await;
        at(Instant::now(), async {
            assert_eq!(bounded(Duration::from_secs(5)), Duration::ZERO);
        })
        .await;
    }
}
