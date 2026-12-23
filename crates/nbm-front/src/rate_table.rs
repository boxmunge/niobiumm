//! The in-memory counts behind the success-path limiters and the per-browser failure counter:
//! fixed windows, per realm, and one key budget shared by every table in the process.
//!
//! The budget bounds the memory of all of them together, whatever the number of realms:
//! [`MAX_COUNTED_KEYS`] keys take under [`MAX_COUNTS_BYTES`]. Ended windows are dropped when
//! a realm's table is next touched, when a full budget is met, and by [`spawn_sweeper`] once
//! a minute. One realm holds at most a quarter of the budget, so keys sent to one realm never
//! take the room of the others. Each realm's first keys (its reserved share) come from a
//! reserve the other realms' further keys cannot use, so a realm keeps room to count in
//! however busy the rest are. When the budget, or the realm's share of it, is full a new key
//! is not counted and the request proceeds, as for the store's bucket table: nothing is ever
//! refused for lack of room.
use crate::log::{Level, Line, Logger};
use crate::rate::{lock, window_start};
use nbm_types::RealmId;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Most keys every in-memory count holds together, across all limiters and realms.
pub const MAX_COUNTED_KEYS: usize = 32_768;

/// The most memory the counts take at [`MAX_COUNTED_KEYS`]: entries of at most 49 bytes
/// (a 32-byte key, a 16-byte count and a control byte), at most about 2.3 slots an
/// entry. A test holds the figure.
pub const MAX_COUNTS_BYTES: u64 = 4 * 1024 * 1024;

/// How often [`spawn_sweeper`] drops ended windows.
pub const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// The keys every table holds, against [`MAX_COUNTED_KEYS`], and each realm's share.
///
/// A realm's first `reserved` keys need only room in the whole budget. Its keys beyond those
/// (its excess) also need room among the excess of every realm together, which is capped at
/// `max - reserve`: so at least `reserve` keys stay for reserved shares, enough for
/// `reserve / reserved` realms at once whatever the others do.
pub struct KeyBudget {
    used: Mutex<Used>,
    max: usize,
    per_realm: usize,
    reserved: usize,
    reserve: usize,
    logger: Logger,
}

/// Keys held, in all, beyond reserved shares, and per realm. A realm holding none has no
/// entry.
#[derive(Default)]
struct Used {
    all: usize,
    excess: usize,
    realms: HashMap<RealmId, usize>,
}

impl KeyBudget {
    #[must_use]
    pub fn new(logger: Logger) -> Arc<Self> {
        Self::with_max(MAX_COUNTED_KEYS, logger)
    }

    /// A budget of `max` keys: a quarter at most for one realm, and reserved shares of
    /// `max / 256` keys with a reserve of 64 of them (128 keys each and a quarter of
    /// [`MAX_COUNTED_KEYS`]).
    pub(crate) fn with_max(max: usize, logger: Logger) -> Arc<Self> {
        Arc::new(Self {
            used: Mutex::new(Used::default()),
            max,
            per_realm: max.div_ceil(4),
            reserved: max / 256,
            reserve: (max / 256).saturating_mul(64),
            logger,
        })
    }

    /// One key for `realm`, unless the budget, the realm's share, or (beyond the realm's
    /// reserved share) the room outside the reserve is full.
    fn take(&self, realm: &RealmId) -> bool {
        let mut used = lock(&self.used);
        let mine = used.realms.get(realm).copied().unwrap_or(0);
        let beyond_reserved = mine >= self.reserved;
        let excess_full = used.excess >= self.max.saturating_sub(self.reserve);
        if used.all >= self.max || mine >= self.per_realm || (beyond_reserved && excess_full) {
            return false;
        }
        used.all = used.all.saturating_add(1);
        if beyond_reserved {
            used.excess = used.excess.saturating_add(1);
        }
        used.realms.insert(*realm, mine.saturating_add(1));
        true
    }

    /// Gives back `n` of `realm`'s keys: never more than were taken, as every key given
    /// back was counted in when inserted.
    fn give(&self, realm: &RealmId, n: usize) {
        if n == 0 {
            return;
        }
        let mut used = lock(&self.used);
        used.all = used.all.saturating_sub(n);
        let old = used.realms.get(realm).copied().unwrap_or(0);
        let new = old.saturating_sub(n);
        let freed = old
            .saturating_sub(self.reserved)
            .saturating_sub(new.saturating_sub(self.reserved));
        used.excess = used.excess.saturating_sub(freed);
        if new == 0 {
            used.realms.remove(realm);
        } else {
            used.realms.insert(*realm, new);
        }
    }

    fn full(&self) {
        self.logger.emit_coalesced(
            "rate_memory_full",
            Line::new(
                Level::Error,
                "rate_memory_full",
                format!(
                    "the in-memory rate counts hold {} keys, or {} for one realm; new keys are \
                     not counted until their windows end",
                    self.max, self.per_realm
                ),
            ),
        );
    }

    /// Keys held now.
    #[must_use]
    pub fn used(&self) -> usize {
        lock(&self.used).all
    }
}

/// One realm's counts: `key -> (window start, count)`, and the window last swept.
struct Counts<K> {
    swept: i64,
    keys: HashMap<K, (i64, u32)>,
}

/// What [`CountTable::add`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Added {
    /// Counted; the key's count in this window is now this.
    Counted(u32),
    /// Already at the cap the caller gave; not counted.
    AtCap(u32),
    /// A new key with the budget full; not counted.
    Untracked,
}

pub(crate) struct CountTable<K> {
    window: i64,
    budget: Arc<KeyBudget>,
    realms: Mutex<HashMap<RealmId, Counts<K>>>,
}

impl<K: Eq + Hash + Clone> CountTable<K> {
    pub(crate) fn new(window: i64, budget: Arc<KeyBudget>) -> Self {
        Self {
            window,
            budget,
            realms: Mutex::new(HashMap::new()),
        }
    }

    /// `key`'s count in the window holding `now`. Read-only.
    pub(crate) fn count(&self, realm: &RealmId, key: &K, now: i64) -> u32 {
        let start = window_start(now, self.window);
        lock(&self.realms)
            .get(realm)
            .and_then(|c| c.keys.get(key))
            .filter(|(w, _)| *w == start)
            .map_or(0, |(_, n)| *n)
    }

    /// Adds one to `key` in the window holding `now`, unless its count has reached `cap`.
    pub(crate) fn add(&self, realm: &RealmId, key: &K, now: i64, cap: Option<u32>) -> Added {
        let start = window_start(now, self.window);
        let mut realms = lock(&self.realms);
        let counts = realms.entry(*realm).or_insert_with(|| Counts {
            swept: start,
            keys: HashMap::new(),
        });
        if counts.swept != start {
            self.budget.give(realm, drop_ended(counts, start));
        }
        if !counts.keys.contains_key(key) && !self.budget.take(realm) {
            // Full: ended windows elsewhere in this table may free room.
            self.drop_all_ended(&mut realms, start);
            if !self.budget.take(realm) {
                self.budget.full();
                return Added::Untracked;
            }
        }
        let counts = realms.entry(*realm).or_insert_with(|| Counts {
            swept: start,
            keys: HashMap::new(),
        });
        let entry = counts.keys.entry(key.clone()).or_insert((start, 0));
        if entry.0 != start {
            *entry = (start, 0);
        }
        if cap.is_some_and(|c| entry.1 >= c) {
            return Added::AtCap(entry.1);
        }
        entry.1 = entry.1.saturating_add(1);
        Added::Counted(entry.1)
    }

    /// Raises `key`'s count in the window holding `now` to at least `to`. A key with no count
    /// in that window (not counted, the budget being full) is left alone.
    pub(crate) fn raise_to(&self, realm: &RealmId, key: &K, now: i64, to: u32) {
        let start = window_start(now, self.window);
        if let Some((w, n)) = lock(&self.realms)
            .get_mut(realm)
            .and_then(|c| c.keys.get_mut(key))
        {
            if *w == start {
                *n = (*n).max(to);
            }
        }
    }

    /// Drops every realm's ended windows and gives their keys back to the budget.
    pub(crate) fn sweep(&self, now: i64) {
        let start = window_start(now, self.window);
        let mut realms = lock(&self.realms);
        self.drop_all_ended(&mut realms, start);
        realms.retain(|_, c| !c.keys.is_empty());
    }

    fn drop_all_ended(&self, realms: &mut HashMap<RealmId, Counts<K>>, start: i64) {
        for (id, c) in realms.iter_mut() {
            self.budget.give(id, drop_ended(c, start));
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self, realm: &RealmId) -> usize {
        lock(&self.realms).get(realm).map_or(0, |c| c.keys.len())
    }
}

/// Removes the keys of windows before `start`, frees the table's spare room, and says how
/// many keys went.
fn drop_ended<K: Eq + Hash>(counts: &mut Counts<K>, start: i64) -> usize {
    let before = counts.keys.len();
    counts.keys.retain(|_, (w, _)| *w >= start);
    counts.swept = start;
    let len = counts.keys.len();
    if counts.keys.capacity() > len.saturating_mul(2).saturating_add(16) {
        counts.keys.shrink_to(len.saturating_mul(2));
    }
    before.saturating_sub(len)
}

/// Once every [`SWEEP_EVERY`], drops ended windows from every in-memory count, so keys of
/// realms or limiters no request touches any more are given back too.
#[must_use]
pub fn spawn_sweeper(state: crate::http::state::AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(SWEEP_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let now = state.clock().now();
            state.volume().sweep(now);
            state.browser_failures().sweep(now);
        }
    })
}

#[cfg(test)]
#[path = "rate_table_tests.rs"]
mod tests;
