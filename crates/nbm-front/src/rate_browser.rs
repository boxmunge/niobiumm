//! Per-browser failure counters (spec §13). Kept in memory, per realm, in fixed windows,
//! within the process's key budget (`rate_table`): nothing is ever refused for lack of room.
//! Losing a counter only lets that one browser try again; the per-address counter in the
//! store still bounds abuse. Lost on restart.
use crate::rate::{until_window_end, Decision};
use crate::rate_table::{Added, CountTable, KeyBudget};
use nbm_types::RealmId;
use std::sync::Arc;

/// Failures one browser may cause per window.
pub const BROWSER_LIMIT: u32 = 10;
/// The window, in seconds.
pub const BROWSER_WINDOW: i64 = 600;

/// The SHA-256 of a browser's pre-auth or session cookie, never the cookie itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BrowserKey(pub [u8; 32]);

pub struct BrowserFailures {
    table: CountTable<BrowserKey>,
}

impl BrowserFailures {
    /// Counts against `budget`, the key budget the volume limiters share.
    #[must_use]
    pub fn new(budget: Arc<KeyBudget>) -> Self {
        Self {
            table: CountTable::new(BROWSER_WINDOW, budget),
        }
    }

    fn decide(count: u32, now: i64) -> Decision {
        if count >= BROWSER_LIMIT {
            Decision::Throttled {
                retry_after: until_window_end(now, BROWSER_WINDOW),
            }
        } else {
            Decision::Allowed
        }
    }

    /// Whether `key` is over its limit in the current window. Read-only.
    pub fn check(&self, realm: &RealmId, key: &BrowserKey, now: i64) -> Decision {
        Self::decide(self.table.count(realm, key, now), now)
    }

    /// Counts one failure. Throttled once the key has reached its limit (this failure
    /// included). A new key while the key budget is full is not counted, and allowed.
    pub fn record(&self, realm: &RealmId, key: &BrowserKey, now: i64) -> Decision {
        match self.table.add(realm, key, now, None) {
            Added::Counted(n) | Added::AtCap(n) => Self::decide(n, now),
            Added::Untracked => Decision::Allowed,
        }
    }

    /// Drops ended windows.
    pub fn sweep(&self, now: i64) {
        self.table.sweep(now);
    }
}
