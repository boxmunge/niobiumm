//! Count windows for the signer audit while per-signature detail is paused (spec §2.4): one
//! window per `(realm, kind, kid, caller)`, a set the admin controls (registered realms and
//! their keys), so the count lines stay small whatever `sub` and `aud` values are signed.
//! A window's counts are written at least every [`CHECKPOINT_SECS`], so only that much is
//! held in memory while the reserved share has room.
use std::collections::HashMap;

use serde_json::{json, Value};

use crate::audit_held::Held;

/// How long one count window runs; its first signature is written in full.
pub const COUNT_WINDOW_SECS: i64 = 3_600;
/// Longest a count is held in memory before its line is written.
pub const CHECKPOINT_SECS: i64 = 600;

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CountKey {
    pub realm_id: String,
    pub kind: &'static str,
    pub kid: String,
    pub caller_uid: u32,
}

struct Tally {
    opened_at: i64,
    /// The first signature not yet written, while `count > 0` (or the window's start).
    first_at: Option<i64>,
    last_at: i64,
    /// Signatures not yet written.
    count: u64,
}

impl Tally {
    fn ended(&self, now: i64) -> bool {
        now >= self.opened_at.saturating_add(COUNT_WINDOW_SECS)
    }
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
            opened_at: at,
            first_at: Some(at),
            last_at: at,
            count: 0,
        });
        if n > 0 && t.first_at.is_none() {
            t.first_at = Some(at);
        }
        t.count = t.count.saturating_add(n);
        t.last_at = t.last_at.max(at);
    }

    /// The windows whose counts are due to be written at `now`: those whose window is over
    /// or whose oldest unwritten count is [`CHECKPOINT_SECS`] old. Every window with counts
    /// when `now` is `None`.
    pub fn due(&self, now: Option<i64>) -> Vec<CountKey> {
        self.open
            .iter()
            .filter(|(_, t)| {
                t.count > 0
                    && now.is_none_or(|n| {
                        t.ended(n)
                            || t.first_at
                                .is_some_and(|f| n >= f.saturating_add(CHECKPOINT_SECS))
                    })
            })
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// `key`'s count line, or `None` when it has nothing unwritten.
    pub fn line(&self, key: &CountKey) -> Option<Value> {
        let t = self.open.get(key).filter(|t| t.count > 0)?;
        Some(
            json!({"at": t.last_at, "realm_id": key.realm_id, "kind": key.kind,
                    "kid": key.kid, "caller_uid": key.caller_uid,
                    "window_start": t.first_at.unwrap_or(t.opened_at), "repeats": t.count,
                    "detail": "counts_only"}),
        )
    }

    /// Marks `key`'s line written: its counts start again from zero. Returns how many it
    /// covered.
    pub fn written(&mut self, key: &CountKey) -> u64 {
        self.open.get_mut(key).map_or(0, |t| {
            t.first_at = None;
            std::mem::take(&mut t.count)
        })
    }

    /// Takes over counts a previous run left unwritten, as a window that is already over, so
    /// its line is written at the next sweep.
    pub fn restore(&mut self, key: CountKey, h: Held, now: i64) {
        self.open.insert(
            key,
            Tally {
                opened_at: now.saturating_sub(COUNT_WINDOW_SECS),
                first_at: Some(h.first_at),
                last_at: h.last_at,
                count: h.count,
            },
        );
    }

    /// Forgets every window that is over and has nothing unwritten (every such window when
    /// `now` is `None`).
    pub fn drop_ended(&mut self, now: Option<i64>) {
        self.open
            .retain(|_, t| t.count > 0 || now.is_some_and(|n| !t.ended(n)));
    }
}
