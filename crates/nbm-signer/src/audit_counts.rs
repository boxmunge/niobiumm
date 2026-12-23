//! Count windows for the signer audit while per-signature detail is paused (spec §2.4): one
//! window per `(realm, kind, kid, caller)`, a set the admin controls (registered realms and
//! their keys), so the count lines stay small whatever `sub` and `aud` values are signed.
use std::collections::HashMap;

use serde_json::{json, Value};

/// How long one count window runs.
pub const COUNT_WINDOW_SECS: i64 = 3_600;

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CountKey {
    pub realm_id: String,
    pub kind: &'static str,
    pub kid: String,
    pub caller_uid: u32,
}

struct Tally {
    first_at: i64,
    last_at: i64,
    count: u64,
}

#[derive(Default)]
pub struct Counts {
    open: HashMap<CountKey, Tally>,
}

impl Counts {
    /// Whether `key` has a window open.
    pub fn is_open(&self, key: &CountKey) -> bool {
        self.open.contains_key(key)
    }

    /// Counts `n` signatures of `key` at `at`, opening its window if none is open. A window
    /// whose time is over but whose line could not be written yet keeps counting.
    pub fn add(&mut self, key: CountKey, at: i64, n: u64) {
        let t = self.open.entry(key).or_insert(Tally {
            first_at: at,
            last_at: at,
            count: 0,
        });
        t.count = t.count.saturating_add(n);
        t.last_at = t.last_at.max(at);
    }

    /// The windows whose time is over at `now` (every window when `now` is `None`).
    pub fn ended(&self, now: Option<i64>) -> Vec<CountKey> {
        self.open
            .iter()
            .filter(|(_, t)| now.is_none_or(|n| n >= t.first_at.saturating_add(COUNT_WINDOW_SECS)))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// `key`'s count line, or `None` when it counted nothing.
    pub fn line(&self, key: &CountKey) -> Option<Value> {
        let t = self.open.get(key).filter(|t| t.count > 0)?;
        Some(
            json!({"at": t.last_at, "realm_id": key.realm_id, "kind": key.kind,
                    "kid": key.kid, "caller_uid": key.caller_uid,
                    "window_start": t.first_at, "repeats": t.count, "detail": "counts_only"}),
        )
    }

    pub fn close(&mut self, key: &CountKey) {
        self.open.remove(key);
    }
}
