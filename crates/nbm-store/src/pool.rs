//! The blocking pool: all SQLite work runs here, never on the async runtime (spec §2.2).
use std::sync::Arc;
use tokio::sync::Semaphore;

const MAX_THREADS: usize = 4;

#[derive(Clone)]
pub struct Pool {
    permits: Arc<Semaphore>,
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
        }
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
