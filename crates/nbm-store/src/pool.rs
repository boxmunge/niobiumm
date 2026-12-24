//! The blocking pool: all SQLite work runs here, never on the async runtime (spec §2.2).
use std::sync::Arc;
use tokio::sync::Semaphore;

const MAX_THREADS: usize = 4;
/// [`MAX_THREADS`], as the semaphore counts a batch of permits.
const MAX_THREADS_U32: u32 = 4;
/// The most threads lock-free reads (inspections, listings, exports) may hold at once, so
/// the ops that change a realm always have the rest.
const MAX_READS: usize = 2;

#[derive(Clone)]
pub struct Pool {
    permits: Arc<Semaphore>,
    reads: Arc<Semaphore>,
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

impl Pool {
    #[must_use]
    pub fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(MAX_THREADS)),
            reads: Arc::new(Semaphore::new(MAX_READS)),
        }
    }

    /// As [`Pool::run`], for a read that holds no realm lock: at most two run at once, so
    /// reads never take every thread. The read's slot goes back when `f` ends, even when
    /// the caller stopped waiting for it.
    pub async fn run_read<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> T {
        let Ok(read) = self.reads.clone().acquire_owned().await else {
            std::panic::resume_unwind(Box::new("store pool semaphore closed"));
        };
        self.run(move || {
            let out = f();
            drop(read);
            out
        })
        .await
    }

    /// Returns once every job running when it was called has finished (jobs that start after
    /// it wait behind it).
    pub async fn drain(&self) {
        // The semaphore is never closed; the permits go back at once.
        let Ok(all) = self.permits.acquire_many(MAX_THREADS_U32).await else {
            std::panic::resume_unwind(Box::new("store pool semaphore closed"));
        };
        drop(all);
    }

    /// Runs `f` on a blocking thread, at most four at a time. A panic in `f` is
    /// re-raised here.
    pub async fn run<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> T {
        // The semaphore is never closed, so acquiring cannot fail.
        let Ok(permit) = self.permits.clone().acquire_owned().await else {
            std::panic::resume_unwind(Box::new("store pool semaphore closed"));
        };
        let joined = tokio::task::spawn_blocking(move || {
            let out = f();
            drop(permit);
            out
        })
        .await;
        match joined {
            Ok(v) => v,
            Err(e) => match e.try_into_panic() {
                Ok(p) => std::panic::resume_unwind(p),
                Err(_) => std::panic::resume_unwind(Box::new("store pool task cancelled")),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn the_thread_counts_agree() {
        assert_eq!(usize::try_from(MAX_THREADS_U32).unwrap(), MAX_THREADS);
    }

    #[tokio::test]
    async fn reads_never_take_every_thread() {
        let pool = Pool::new();
        let (busy, gate) = (Arc::new(AtomicUsize::new(0)), Arc::new(Semaphore::new(0)));
        let mut held = Vec::new();
        for _ in 0..MAX_THREADS {
            let (p, b, g) = (pool.clone(), busy.clone(), gate.clone());
            held.push(tokio::spawn(async move {
                p.run_read(move || {
                    b.fetch_add(1, Ordering::SeqCst);
                    while g.try_acquire().is_err() {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                })
                .await;
            }));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(busy.load(Ordering::SeqCst), MAX_READS);
        let op = tokio::time::timeout(Duration::from_secs(5), pool.run(|| 7)).await;
        assert_eq!(op.unwrap(), 7);
        gate.add_permits(MAX_THREADS);
        for h in held {
            h.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_read_given_up_on_keeps_its_slot_until_it_ends() {
        let pool = Pool::new();
        let gate = Arc::new(Semaphore::new(0));
        for _ in 0..MAX_READS {
            let g = gate.clone();
            let read = pool.run_read(move || {
                while g.try_acquire().is_err() {
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
            assert!(tokio::time::timeout(Duration::from_millis(100), read)
                .await
                .is_err());
        }
        let late = tokio::time::timeout(Duration::from_millis(300), pool.run_read(|| 1)).await;
        assert!(late.is_err(), "the abandoned reads still run");
        gate.add_permits(MAX_READS);
        let next = tokio::time::timeout(Duration::from_secs(5), pool.run_read(|| 2)).await;
        assert_eq!(next.unwrap(), 2);
    }
}
