//! Per-browser failure counters (spec §13). Kept in memory, per realm, in fixed windows, and
//! bounded: when the map is full the oldest entry goes and nothing is ever refused for lack
//! of room. Losing a counter only lets that one browser try again; the per-address counter in
//! the store still bounds abuse. Lost on restart.
use crate::rate::{lock, until_window_end, window_start, Decision, MAX_VOLUME_KEYS};
use nbm_types::RealmId;
use std::collections::HashMap;
use std::sync::Mutex;

/// Failures one browser may cause per window.
pub const BROWSER_LIMIT: u32 = 10;
/// Most browsers tracked per realm.
pub const MAX_BROWSER_KEYS: usize = MAX_VOLUME_KEYS;
/// The window, in seconds.
pub const BROWSER_WINDOW: i64 = 600;

/// The SHA-256 of a browser's pre-auth or session cookie, never the cookie itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BrowserKey(pub [u8; 32]);

/// `key -> (window start, count)` for one realm.
type RealmCounts = HashMap<BrowserKey, (i64, u32)>;

#[derive(Default)]
pub struct BrowserFailures {
    realms: Mutex<HashMap<RealmId, RealmCounts>>,
}

impl BrowserFailures {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
        let start = window_start(now, BROWSER_WINDOW);
        let realms = lock(&self.realms);
        let count = realms
            .get(realm)
            .and_then(|m| m.get(key))
            .filter(|(w, _)| *w == start)
            .map_or(0, |(_, c)| *c);
        Self::decide(count, now)
    }

    /// Counts one failure. Throttled once the key has reached its limit (this failure
    /// included). When the realm's map is full, ended windows go first, then the oldest entry.
    pub fn record(&self, realm: &RealmId, key: &BrowserKey, now: i64) -> Decision {
        let start = window_start(now, BROWSER_WINDOW);
        let mut realms = lock(&self.realms);
        let keys = realms.entry(*realm).or_default();
        if !keys.contains_key(key) && keys.len() >= MAX_BROWSER_KEYS {
            keys.retain(|_, (w, _)| *w >= start);
            if keys.len() >= MAX_BROWSER_KEYS {
                let oldest = keys.iter().min_by_key(|(_, (w, _))| *w).map(|(k, _)| *k);
                if let Some(k) = oldest {
                    keys.remove(&k);
                }
            }
        }
        let entry = keys.entry(*key).or_insert((start, 0));
        if entry.0 != start {
            *entry = (start, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        Self::decide(entry.1, now)
    }

    #[cfg(test)]
    pub(crate) fn len(&self, realm: &RealmId) -> usize {
        lock(&self.realms).get(realm).map_or(0, HashMap::len)
    }
}
