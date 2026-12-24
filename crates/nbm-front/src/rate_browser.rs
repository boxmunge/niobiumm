//! Per-browser failure counters (spec §13), and the per-address failure counters while a
//! realm's store table has no room for them. Kept in memory, per realm, in fixed windows,
//! within the process's key budget (`rate_table`), each with its own share of it. A browser
//! counter dropped to make room only lets that one browser try again; the per-address
//! counter in the store still bounds abuse. Lost on restart.
use crate::rate::{lock, until_window_end, window_start, Decision};
use crate::rate_table::{Added, CountTable, KeyBudget};
use nbm_types::RealmId;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Failures one browser may cause per window.
pub const BROWSER_LIMIT: u32 = 10;
/// The window, in seconds.
pub const BROWSER_WINDOW: i64 = 600;

/// The SHA-256 of a browser's pre-auth or session cookie, never the cookie itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BrowserKey(pub [u8; 32]);

pub struct BrowserFailures {
    table: CountTable<BrowserKey>,
    /// The per-address counters the store's table had no room for.
    pub overflow: AddressOverflow,
}

impl BrowserFailures {
    /// Counts against `budget`, the key budget the volume limiters share.
    #[must_use]
    pub fn new(budget: Arc<KeyBudget>) -> Self {
        Self {
            table: CountTable::new(BROWSER_WINDOW, Arc::clone(&budget)),
            overflow: AddressOverflow::new(budget),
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
    /// included), or when the key budget has no room for a new key.
    pub fn record(&self, realm: &RealmId, key: &BrowserKey, now: i64) -> Decision {
        match self.table.add(realm, key, now, None) {
            Added::Counted(n) | Added::AtCap(n) => Self::decide(n, now),
            // `Full` needs a cap, and this table is given none.
            Added::Untracked | Added::Full => Decision::Throttled {
                retry_after: until_window_end(now, BROWSER_WINDOW),
            },
        }
    }

    /// Drops ended windows, here and in the overflow.
    pub fn sweep(&self, now: i64) {
        self.table.sweep(now);
        self.overflow.sweep(now);
    }
}

/// The failure windows the store's buckets use, in seconds.
pub const BUCKET_WINDOWS: [i64; 2] = [60, 600];

/// Per-address failure counters for keys the store's table had no room for, keyed by the
/// bucket's salted key hash, so a full table never stops an address from being counted.
/// While a realm's table is full (until the end of the minute it was found full) new address
/// keys come here without asking the store again.
pub struct AddressOverflow {
    minute: CountTable<[u8; 32]>,
    ten: CountTable<[u8; 32]>,
    full_until: Mutex<HashMap<RealmId, i64>>,
}

impl AddressOverflow {
    fn new(budget: Arc<KeyBudget>) -> Self {
        Self {
            minute: CountTable::new(BUCKET_WINDOWS[0], Arc::clone(&budget)),
            ten: CountTable::new(BUCKET_WINDOWS[1], budget),
            full_until: Mutex::new(HashMap::new()),
        }
    }

    /// The table for `window`. Every bucket's window is one of [`BUCKET_WINDOWS`].
    fn table(&self, window: i64) -> &CountTable<[u8; 32]> {
        if window == BUCKET_WINDOWS[0] {
            &self.minute
        } else {
            &self.ten
        }
    }

    /// `key`'s count in the window holding `now`. Read-only.
    pub fn count(&self, realm: &RealmId, key: &[u8; 32], window: i64, now: i64) -> u32 {
        self.table(window).count(realm, key, now)
    }

    /// Counts one failure for `key`; its count in this window, this one included. `None`
    /// when the key budget had no room either.
    pub fn record(&self, realm: &RealmId, key: &[u8; 32], window: i64, now: i64) -> Option<u32> {
        match self.table(window).add(realm, key, now, None) {
            Added::Counted(n) | Added::AtCap(n) => Some(n),
            // `Full` needs a cap, and this table is given none.
            Added::Untracked | Added::Full => None,
        }
    }

    /// Notes that `realm`'s table was found full at `now`.
    pub fn mark_full(&self, realm: &RealmId, now: i64) {
        let until = window_start(now, BUCKET_WINDOWS[0]).saturating_add(BUCKET_WINDOWS[0]);
        lock(&self.full_until).insert(*realm, until);
    }

    /// Whether `realm`'s table was found full in the minute holding `now`.
    pub fn full(&self, realm: &RealmId, now: i64) -> bool {
        lock(&self.full_until)
            .get(realm)
            .is_some_and(|until| now < *until)
    }

    fn sweep(&self, now: i64) {
        self.minute.sweep(now);
        self.ten.sweep(now);
        lock(&self.full_until).retain(|_, until| now < *until);
    }
}
