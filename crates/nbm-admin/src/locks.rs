//! One mutating op at a time per realm, in arrival order (contract §6.1). Reads never take
//! a lock.
use nbm_types::RealmId;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

#[derive(Default)]
pub struct RealmLocks {
    map: Mutex<HashMap<RealmId, Arc<AsyncMutex<()>>>>,
}

impl RealmLocks {
    /// Waits for the realm's turn. tokio's mutex is fair, so waiters run in arrival order.
    pub async fn lock(&self, realm: &RealmId) -> OwnedMutexGuard<()> {
        let lock = {
            // The map is only inserted into, so a poisoned guard is still consistent.
            let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(map.entry(*realm).or_default())
        };
        lock.lock_owned().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn rid(n: u8) -> RealmId {
        RealmId::parse(&format!("rlm_01jf000000000000000000000{n}")).unwrap()
    }

    #[tokio::test]
    async fn waiters_run_in_arrival_order() {
        let locks = Arc::new(RealmLocks::default());
        let first = locks.lock(&rid(0)).await;
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for i in 0..5u8 {
            let (locks, order) = (Arc::clone(&locks), Arc::clone(&order));
            tasks.push(tokio::spawn(async move {
                let _g = locks.lock(&rid(0)).await;
                order.lock().unwrap().push(i);
            }));
            // Let task i queue before task i+1 is spawned.
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(first);
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn realms_do_not_block_each_other() {
        let locks = RealmLocks::default();
        let _a = locks.lock(&rid(0)).await;
        tokio::time::timeout(Duration::from_secs(1), locks.lock(&rid(1)))
            .await
            .unwrap();
    }
}
