//! Whether the signer answers. A watcher pings it every [`PROBE_EVERY`]; the signer counts as
//! down once the last good ping is more than [`STALE_AFTER`] old. All times come from tokio's
//! clock, so a test can pause it.
use crate::http::state::{AppState, SignerLink};
use crate::log::{Level, Line, Logger};
use nbm_proto::{SignerClient, SignerRequest};
use nbm_types::{ErrorCode, NbmError};
#[cfg(any(test, feature = "test-hooks"))]
use std::sync::atomic::AtomicU8;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::{interval, Instant, MissedTickBehavior};

/// Time between probes.
pub const PROBE_EVERY: Duration = Duration::from_secs(2);
/// How long a probe retries the connection.
pub const PROBE_WINDOW: Duration = Duration::from_millis(500);
/// How long a probe waits for the ping's answer.
pub const PROBE_CALL: Duration = Duration::from_secs(1);
/// The signer is down once the last good ping is older than this.
pub const STALE_AFTER: Duration = Duration::from_secs(6);

struct Inner {
    base: Instant,
    /// Milliseconds after `base` of the last good ping.
    last_ok_ms: AtomicU64,
    /// 0 = no override, 1 = forced up, 2 = forced down.
    #[cfg(any(test, feature = "test-hooks"))]
    forced: AtomicU8,
}

/// Cheap to clone; every clone shares one verdict.
#[derive(Clone)]
pub struct SignerHealth(Arc<Inner>);

impl SignerHealth {
    /// Up as of now: `bind` has just connected to the signer.
    #[must_use]
    pub fn up_now() -> Self {
        Self(Arc::new(Inner {
            base: Instant::now(),
            last_ok_ms: AtomicU64::new(0),
            #[cfg(any(test, feature = "test-hooks"))]
            forced: AtomicU8::new(0),
        }))
    }

    /// Whether the last good ping is under [`STALE_AFTER`] old.
    ///
    /// Only the check's row 6 sign-in redirect and the callback may call this. A
    /// check on an existing gate session never depends on signer health.
    #[must_use]
    pub fn is_up(&self) -> bool {
        #[cfg(any(test, feature = "test-hooks"))]
        match self.0.forced.load(Ordering::Relaxed) {
            1 => return true,
            2 => return false,
            _ => {}
        }
        let last = Duration::from_millis(self.0.last_ok_ms.load(Ordering::Relaxed));
        self.0.base.elapsed().saturating_sub(last) < STALE_AFTER
    }

    /// Records a good ping now.
    ///
    /// # Errors
    /// The time since start does not fit the counter; the verdict is left as it was.
    fn mark_up(&self) -> Result<(), NbmError> {
        let ms = u64::try_from(self.0.base.elapsed().as_millis()).map_err(|_| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                "the time since start exceeds the signer-health counter",
                "restart front",
            )
        })?;
        self.0.last_ok_ms.fetch_max(ms, Ordering::Relaxed);
        Ok(())
    }

    /// Test hook: `Some(up)` overrides the verdict, `None` restores the real one.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn force(&self, up: Option<bool>) {
        let v = match up {
            None => 0,
            Some(true) => 1,
            Some(false) => 2,
        };
        self.0.forced.store(v, Ordering::Relaxed);
    }
}

async fn probe(link: &SignerLink) -> Result<(), NbmError> {
    let mut client =
        SignerClient::connect_with_timeouts(&link.sock, link.uid, PROBE_WINDOW, PROBE_CALL).await?;
    client.call(SignerRequest::Ping {}).await?;
    Ok(())
}

/// Runs `probe` every [`PROBE_EVERY`] forever, recording each success in `health`. A failure
/// logs `signer_unreachable`, at most once a minute.
async fn run_watcher<F, Fut>(health: SignerHealth, logger: Logger, mut probe: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), NbmError>>,
{
    let mut tick = interval(PROBE_EVERY);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let outcome = match probe().await {
            Ok(()) => health.mark_up(),
            Err(e) => Err(e),
        };
        if let Err(e) = outcome {
            logger.emit_coalesced(
                "signer_unreachable",
                Line::new(
                    Level::Error,
                    "signer_unreachable",
                    format!("the signer did not answer a ping: {}", e.message),
                ),
            );
        }
    }
}

/// Probes the real signer until aborted.
pub fn spawn_watcher(state: AppState) -> JoinHandle<()> {
    tokio::spawn(async move {
        let link = state.signer().clone();
        run_watcher(
            state.signer_health().clone(),
            state.logger().clone(),
            || probe(&link),
        )
        .await;
    })
}

#[cfg(test)]
#[path = "signer_health_tests.rs"]
mod tests;
