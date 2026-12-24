//! What admin keeps, in memory only, about running and recent `export.snapshot` copies: a
//! stop that ends them, how many are running (a stop waits for them to remove their partial
//! files), and each realm's last slow export for `health`'s `store_export_slow`. A restart
//! of admin starts with nothing: the next slow export raises the warning again.
use nbm_types::RealmId;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// How long a stop waits for running exports to end before the final flush.
pub const STOP_WAIT: Duration = Duration::from_secs(5);

/// How many exports may copy at once, each on one store thread.
const COPIES: usize = 2;

/// A realm's last export that ran out of time or used more than half of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Slow {
    bytes: u64,
    took: Duration,
    deadline: Duration,
    /// It ran out of time (`export_too_slow`) rather than finishing late.
    ran_out: bool,
}

#[derive(Clone)]
pub struct Exports {
    stopping: Arc<tokio::sync::watch::Sender<bool>>,
    running: Arc<AtomicUsize>,
    slow: Arc<Mutex<BTreeMap<RealmId, Slow>>>,
    turns: Arc<tokio::sync::Semaphore>,
}

impl Default for Exports {
    fn default() -> Self {
        Self {
            stopping: Arc::new(tokio::sync::watch::Sender::new(false)),
            running: Arc::default(),
            slow: Arc::default(),
            turns: Arc::new(tokio::sync::Semaphore::new(COPIES)),
        }
    }
}

/// Counts one running export while held.
pub struct Running(Arc<AtomicUsize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Bytes per second as MB/s with one decimal.
fn rate(bytes: u64, took: Duration) -> String {
    let ms = took.as_millis().max(1);
    let tenths = u128::from(bytes)
        .checked_div(ms.saturating_mul(100))
        .unwrap_or(0);
    format!("{}.{}", tenths / 10, tenths % 10)
}

impl Exports {
    /// Admin is stopping: copies stop at their next step and new exports are refused.
    pub fn stop(&self) {
        self.stopping.send_replace(true);
    }

    #[must_use]
    pub fn stopping(&self) -> bool {
        *self.stopping.borrow()
    }

    /// Returns once admin is stopping.
    pub async fn until_stopped(&self) {
        let mut rx = self.stopping.subscribe();
        // The sender lives as long as `self`, so the wait ends only with a stop.
        let _ = rx.wait_for(|s| *s).await;
    }

    /// Waits for one of the [`COPIES`] turns; the export holds it until it ends.
    pub async fn turn(&self) -> tokio::sync::OwnedSemaphorePermit {
        let Ok(t) = Arc::clone(&self.turns).acquire_owned().await else {
            std::panic::resume_unwind(Box::new("export semaphore closed"));
        };
        t
    }

    /// A copy turn, if one is free now.
    #[must_use]
    pub fn try_turn(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        Arc::clone(&self.turns).try_acquire_owned().ok()
    }

    #[must_use]
    pub fn running(&self) -> Running {
        self.running.fetch_add(1, Ordering::SeqCst);
        Running(Arc::clone(&self.running))
    }

    /// Waits up to `limit` for every running export to end; `false` if some still run.
    pub async fn wait_idle(&self, limit: Duration) -> bool {
        let idle = async {
            while self.running.load(Ordering::SeqCst) > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(limit, idle).await.is_ok()
    }

    fn map(&self) -> std::sync::MutexGuard<'_, BTreeMap<RealmId, Slow>> {
        self.slow.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// An export of `bytes` ran out of its `deadline` after `took`.
    pub fn ran_out(&self, id: RealmId, bytes: u64, took: Duration, deadline: Duration) {
        self.map().insert(
            id,
            Slow {
                bytes,
                took,
                deadline,
                ran_out: true,
            },
        );
    }

    /// An export of `bytes` finished after `took`: past half its `deadline` it is kept as
    /// slow, otherwise the realm's slow record goes.
    pub fn finished(&self, id: RealmId, bytes: u64, took: Duration, deadline: Duration) {
        let mut map = self.map();
        if took.saturating_mul(2) > deadline {
            map.insert(
                id,
                Slow {
                    bytes,
                    took,
                    deadline,
                    ran_out: false,
                },
            );
        } else {
            map.remove(&id);
        }
    }

    /// The realm warning `store_export_slow` while the realm's last export was slow.
    #[must_use]
    pub fn warning(&self, id: &RealmId) -> Option<Value> {
        let s = *self.map().get(id)?;
        let (bytes, secs, limit) = (s.bytes, s.took.as_secs(), s.deadline.as_secs());
        let r = rate(s.bytes, s.took);
        let what = if s.ran_out {
            format!("ran out of its {limit} seconds after {secs} s copying a store of {bytes} bytes at {r} MB/s, so nothing was kept")
        } else {
            format!(
                "took {secs} s of its {limit} seconds to copy a store of {bytes} bytes ({r} MB/s)"
            )
        };
        Some(json!({
            "code": "store_export_slow",
            "message": format!("The last export.snapshot of this realm {what}. A store that grows, or a disk that slows, ends with export_too_slow; back up the data volume as a whole for this realm, or give admin's data a faster disk. An export that takes under half the time clears this; a restart of admin forgets it."),
        }))
    }
}

/// The `export_too_slow` message parts: the store's size and the rate reached.
#[must_use]
pub fn too_slow_rate(done: u64, took: Duration) -> String {
    rate(done, took)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn id() -> RealmId {
        RealmId::parse("rlm_01jf0000000000000000000000").unwrap()
    }

    #[tokio::test]
    async fn at_most_two_exports_copy_at_once() {
        let e = Exports::default();
        let (first, _second) = (e.turn().await, e.turn().await);
        let third = tokio::time::timeout(Duration::from_millis(50), e.turn()).await;
        assert!(third.is_err(), "a third copy got a turn");
        drop(first);
        let fourth = tokio::time::timeout(Duration::from_secs(5), e.turn()).await;
        drop(fourth.unwrap());
    }

    #[test]
    fn a_slow_export_is_warned_of_until_one_takes_under_half_the_time() {
        let e = Exports::default();
        let limit = Duration::from_secs(100);
        e.finished(id(), 1 << 30, Duration::from_secs(40), limit);
        assert!(e.warning(&id()).is_none());
        e.ran_out(id(), 3 << 30, Duration::from_secs(100), limit);
        let w = e.warning(&id()).unwrap();
        assert_eq!(w["code"], "store_export_slow");
        let m = w["message"].as_str().unwrap();
        assert!(
            m.contains("ran out") && m.contains(&(3u64 << 30).to_string()),
            "{m}"
        );
        e.finished(id(), 1 << 30, Duration::from_secs(60), limit);
        let m = e.warning(&id()).unwrap()["message"].to_string();
        assert!(m.contains("took 60 s") && m.contains("MB/s"), "{m}");
        e.finished(id(), 1 << 30, Duration::from_secs(50), limit);
        assert!(e.warning(&id()).is_none());
    }

    #[test]
    fn rates_are_megabytes_a_second() {
        assert_eq!(rate(250_000_000, Duration::from_secs(10)), "25.0");
        assert_eq!(rate(1_234_567, Duration::from_millis(1000)), "1.2");
    }

    #[tokio::test]
    async fn a_stop_waits_for_running_exports() {
        let e = Exports::default();
        assert!(!e.stopping());
        let waiting = {
            let e = e.clone();
            tokio::spawn(async move { e.until_stopped().await })
        };
        e.stop();
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap();
        assert!(e.stopping());
        let r = e.running();
        assert!(!e.wait_idle(Duration::from_millis(50)).await);
        drop(r);
        assert!(e.wait_idle(Duration::from_millis(50)).await);
    }
}
