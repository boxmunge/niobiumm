//! The in-memory counts behind the success-path limiters and the per-browser failure counter:
//! fixed windows, per realm, and one key budget shared by every table in the process.
//!
//! The budget bounds the memory of all of them together, whatever the number of realms:
//! [`MAX_COUNTED_KEYS`] keys take under [`MAX_COUNTS_BYTES`]. Ended windows are dropped when
//! a realm's table is next touched, when a full budget is met, and by [`spawn_sweeper`] once
//! a minute. One realm holds at most a quarter of the budget, split evenly between the
//! [`TABLES`] tables, so keys sent to one realm never take the room of the others, and keys of
//! one counter never take the room of another counter of the same realm. Each table's first
//! keys for a realm (its reserved slice) come from a reserve the other realms' further keys
//! cannot use, so a realm keeps room to count in however busy the rest are.
//!
//! Every new key is counted. A table at its share for a realm drops that realm's keys with the
//! lowest count in the window (all of them at that count, in one pass) to make room, so a key
//! that has been counted up stays counted, and filling the table with fresh keys only replaces
//! fresh keys. Keys at the lowest cap a caller has given that realm's table in the window are
//! never dropped: a key that has reached its limit stays at it. When the realm's keys in the
//! table are all at that cap, a new key is not counted and the caller lets it through
//! ([`Added::Full`]): keys that are not held are never refused because others filled the table.
//! A caller whose requests write may instead give [`CountTable::add_all`] one of the realm's
//! table's [`SHARED_SLOTS`] shared counts, chosen by the request's network: new keys of such a
//! request are then admitted against that count, and refused once it reaches its cap
//! ([`shared_cap`]), until the window ends ([`AddedAll::SharedFull`]). A network shares its
//! count with the other networks that hash to it, so one source's networks reach only a few of
//! the counts, and once a table is full at most about [`SHARED_SPLIT`] times the limit more
//! requests a window are admitted in all.
//! Only when the whole budget is full and the table holds no key of that realm it may drop is a
//! new key not counted and refused until the window ends ([`Added::Untracked`]).
use crate::log::{Level, Line, Logger};
use crate::rate::{lock, window_start};
use nbm_types::RealmId;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Most keys every in-memory count holds together, across all limiters and realms.
pub const MAX_COUNTED_KEYS: usize = 32_768;

/// The tables sharing the process's budget: the seven volume limiters, the per-browser
/// failure counter and the two per-address overflow counters. A test holds the figure.
pub const TABLES: usize = 10;

/// The most memory the counts take at [`MAX_COUNTED_KEYS`]: entries of at most 49 bytes
/// (a 32-byte key, a 16-byte count and a control byte), at most about 2.3 slots an
/// entry. A test holds the figure.
pub const MAX_COUNTS_BYTES: u64 = 4 * 1024 * 1024;

/// The shared counts of a realm's table that [`CountTable::add_all`] chooses between.
pub const SHARED_SLOTS: usize = 256;

/// The share of a limit each shared count admits: together the counts admit about this many
/// times the limit a window (at least one request each, so `SHARED_SLOTS` for small limits).
pub const SHARED_SPLIT: u32 = 16;

/// What one shared count admits a window for requests whose lowest limit is `limit`.
#[must_use]
pub fn shared_cap(limit: u32) -> u32 {
    (limit / SHARED_SPLIT).max(1)
}

/// How often [`spawn_sweeper`] drops ended windows.
pub const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// The keys every table holds, against [`MAX_COUNTED_KEYS`], and each table's share of a realm.
///
/// A table's first `reserved` keys for a realm need only room in the whole budget. Its keys
/// beyond those (its excess) also need room among the excess of every table and realm together,
/// which is capped at `max - reserve`: so at least `reserve` keys stay for reserved slices,
/// enough for `reserve / (reserved * tables)` realms at once whatever the others do.
pub struct KeyBudget {
    used: Mutex<Used>,
    max: usize,
    share: usize,
    reserved: usize,
    reserve: usize,
    registered: AtomicUsize,
    logger: Logger,
}

/// Keys held, in all, and beyond reserved slices.
#[derive(Default)]
struct Used {
    all: usize,
    excess: usize,
}

/// What [`KeyBudget::take`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    Taken,
    /// The table holds its share of the realm.
    TableFull,
    /// The budget, or the room outside the reserve, is full.
    BudgetFull,
}

impl KeyBudget {
    #[must_use]
    pub fn new(logger: Logger) -> Arc<Self> {
        Self::with_shape(MAX_COUNTED_KEYS, TABLES, logger)
    }

    /// A budget of `max` keys for `tables` tables: a quarter at most for one realm, split
    /// evenly between the tables, and reserved slices of `max / 256` keys a realm, split the
    /// same way, with a reserve of 64 realms' slices (a quarter of the budget).
    pub(crate) fn with_shape(max: usize, tables: usize, logger: Logger) -> Arc<Self> {
        let tables = tables.max(1);
        Arc::new(Self {
            used: Mutex::new(Used::default()),
            max,
            share: max.div_ceil(4).checked_div(tables).unwrap_or(0).max(1),
            reserved: (max / 256).checked_div(tables).unwrap_or(0),
            reserve: (max / 256).saturating_mul(64),
            registered: AtomicUsize::new(0),
            logger,
        })
    }

    fn register(&self) {
        self.registered.fetch_add(1, Ordering::Relaxed);
    }

    /// The tables counting against this budget.
    #[cfg(test)]
    pub(crate) fn registered(&self) -> usize {
        self.registered.load(Ordering::Relaxed)
    }

    /// One key for a table holding `mine` keys of a realm, unless the table holds its share
    /// of the realm, or the budget, or (beyond the table's reserved slice) the room outside the
    /// reserve, is full.
    fn take(&self, mine: usize) -> Room {
        if mine >= self.share {
            return Room::TableFull;
        }
        let mut used = lock(&self.used);
        let beyond_reserved = mine >= self.reserved;
        let excess_full = used.excess >= self.max.saturating_sub(self.reserve);
        if used.all >= self.max || (beyond_reserved && excess_full) {
            return Room::BudgetFull;
        }
        used.all = used.all.saturating_add(1);
        if beyond_reserved {
            used.excess = used.excess.saturating_add(1);
        }
        Room::Taken
    }

    /// Gives back the keys a table dropped for one realm, from `before` keys to `after`: never
    /// more than were taken, as every key held was counted in when inserted.
    fn give(&self, before: usize, after: usize) {
        let n = before.saturating_sub(after);
        if n == 0 {
            return;
        }
        let mut used = lock(&self.used);
        used.all = used.all.saturating_sub(n);
        let freed = before
            .saturating_sub(self.reserved)
            .saturating_sub(after.saturating_sub(self.reserved));
        used.excess = used.excess.saturating_sub(freed);
    }

    fn full(&self) {
        self.logger.emit_coalesced(
            "rate_memory_full",
            Line::new(
                Level::Error,
                "rate_memory_full",
                format!(
                    "the in-memory rate counts hold {} keys; requests with new keys are refused \
                     until their windows end",
                    self.max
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

/// One realm's counts: `key -> (window start, count)`, the window last swept, the lowest
/// cap a caller has given in that window (keys at it are never dropped to make room), and the
/// requests admitted in that window against each shared count of [`CountTable::add_all`]
/// (empty until a shared count is first used), and the counts of the keys dropped to make room
/// in that window, added up.
struct Counts<K> {
    swept: i64,
    floor: Option<u32>,
    shared: Vec<u32>,
    dropped: u64,
    keys: HashMap<K, (i64, u32)>,
}

impl<K> Counts<K> {
    fn new(start: i64) -> Self {
        Self {
            swept: start,
            floor: None,
            shared: Vec::new(),
            dropped: 0,
            keys: HashMap::new(),
        }
    }

    /// Whether dropping keys now costs the request a place in its shared count: once the keys
    /// dropped in the window add up to the count it takes to bring every held key to the cap
    /// floor. Dropping is free below that, as it was when only a table whose keys were all at
    /// the floor turned to the shared counts; above it, taking turns at dropping each other's
    /// keys never gets round the shared counts. Without a floor every drop is charged.
    fn drops_charged(&self) -> bool {
        let held = u64::try_from(self.keys.len()).unwrap_or(u64::MAX);
        self.dropped >= u64::from(self.floor.unwrap_or(0)).saturating_mul(held)
    }
}

/// What [`CountTable::add`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Added {
    /// Counted; the key's count in this window is now this.
    Counted(u32),
    /// Already at the cap the caller gave; not counted.
    AtCap(u32),
    /// A new key with the whole budget full and nothing of the realm's in this table it may
    /// drop; not counted. Callers refuse the request.
    Untracked,
    /// A new key with the realm's keys in this table all at its cap floor; not counted, and
    /// nothing dropped. Callers let the request through: only keys held are ever refused.
    Full,
}

/// What [`CountTable::add_all`] did with a request's keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddedAll {
    /// Every key counted.
    Counted,
    /// A key already at its cap; nothing counted.
    AtCap,
    /// A new key with the whole budget full; nothing counted. Callers refuse the request.
    Untracked,
    /// A new key with the realm's keys all at the cap floor, and no shared count given: that
    /// key is not counted, the others are. Callers let the request through.
    Uncounted,
    /// A new key with the realm's keys all at the cap floor: the request is counted once in its
    /// shared count, and its other keys as usual. Callers let it through.
    Shared,
    /// As [`Self::Shared`], but the shared count is at its cap; nothing counted. Callers
    /// refuse the request.
    SharedFull,
}

/// Why [`CountTable::make_room`] found no room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoRoom {
    /// The process budget is full.
    Budget,
    /// The realm's keys in this table are all at its cap floor, so none may be dropped.
    AllCapped,
}

/// Where [`CountTable::add_all`] found room for a request's keys.
struct Placed<'k, K> {
    /// Keys not held before, now held at count 0.
    added: Vec<&'k K>,
    /// Keys with no room: the realm's keys that may be dropped are all the request's own.
    missing: Vec<&'k K>,
    full: bool,
    /// Room for a key was made by dropping keys counted in the window, past the drops the window
    /// allows for free ([`Counts::drops_charged`]).
    dropped: bool,
}

pub(crate) struct CountTable<K> {
    window: i64,
    budget: Arc<KeyBudget>,
    realms: Mutex<HashMap<RealmId, Counts<K>>>,
}

impl<K: Eq + Hash + Clone> CountTable<K> {
    pub(crate) fn new(window: i64, budget: Arc<KeyBudget>) -> Self {
        budget.register();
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
        self.prepare(&mut realms, realm, start, cap);
        self.add_locked(&mut realms, realm, key, start, cap)
    }

    /// Adds one to each of `keys` (each with its cap) in the window holding `now`, all or
    /// nothing: a key already at its cap refuses the request before any key is counted, and a
    /// request refused for want of room counts none of its keys. Room is made for every new key
    /// of the request before any is counted, and never by dropping another key of the same
    /// request. With `shared` (a slot below [`SHARED_SLOTS`], taken modulo it, and a cap), a new
    /// key the realm's table has no room for (its keys all at the cap floor, or only the
    /// request's own keys below it) is admitted against that shared count of the realm's table,
    /// once a request, up to the cap a window; so is a request whose new key took room by
    /// dropping keys counted in the window once the window's dropped counts add up to the cap
    /// floor times the keys held, so that dropping is never a way around the shared counts and
    /// reaching them costs what filling the table to the floor does.
    pub(crate) fn add_all(
        &self,
        realm: &RealmId,
        keys: &[(K, u32)],
        now: i64,
        shared: Option<(usize, u32)>,
    ) -> AddedAll {
        let shared = shared.map(|(slot, max)| (slot % SHARED_SLOTS, max));
        let start = window_start(now, self.window);
        let mut realms = lock(&self.realms);
        for (_, cap) in keys {
            self.prepare(&mut realms, realm, start, Some(*cap));
        }
        let held = realms.get(realm).map(|c| &c.keys);
        let at_cap = |(k, cap): &(K, u32)| {
            held.and_then(|h| h.get(k))
                .is_some_and(|(w, n)| *w == start && n >= cap)
                || *cap == 0
        };
        if keys.iter().any(at_cap) {
            return AddedAll::AtCap;
        }
        let mine: Vec<&K> = keys.iter().map(|(k, _)| k).collect();
        // A request its shared count would refuse drops nobody's keys past the free drops.
        let may_drop = shared.is_none_or(|(slot, max)| {
            realms
                .get(realm)
                .and_then(|c| c.shared.get(slot))
                .is_none_or(|n| *n < max)
        });
        let room = match self.room_for_all(&mut realms, realm, start, &mine, may_drop) {
            Ok(room) => room,
            Err(()) => return AddedAll::Untracked,
        };
        if !Self::all_held(&realms, realm, &mine, &room) {
            // Room for one key is never made from another key of the same request.
            debug_assert!(
                false,
                "a key of the request was dropped to make room for another"
            );
            self.forget(&mut realms, realm, &room.added);
            self.budget.logger.emit(Line::new(
                Level::Error,
                "rate_table_bug",
                format!("realm {realm}: a request's key was dropped to make room for another; counting the request in its shared count"),
            ));
            return match shared {
                None => AddedAll::Uncounted,
                Some((slot, max)) if spend_shared(&mut realms, realm, slot, max) => {
                    AddedAll::Shared
                }
                Some(_) => AddedAll::SharedFull,
            };
        }
        let mut outcome = AddedAll::Counted;
        if room.full || room.dropped {
            if let Some((slot, max)) = shared {
                if !spend_shared(&mut realms, realm, slot, max) {
                    self.forget(&mut realms, realm, &room.added);
                    return AddedAll::SharedFull;
                }
                outcome = AddedAll::Shared;
            } else if room.full {
                outcome = AddedAll::Uncounted;
            }
        }
        let Some(counts) = realms.get_mut(realm) else {
            return outcome;
        };
        for (key, _) in keys {
            if let Some(entry) = counts.keys.get_mut(key) {
                if entry.0 != start {
                    *entry = (start, 0);
                }
                entry.1 = entry.1.saturating_add(1);
            }
        }
        outcome
    }

    /// Makes room for every key of `mine` the realm's table does not hold, inserting each at
    /// count 0 and never dropping a key of `mine` for another, nor any key past the window's
    /// free drops unless `may_drop`.
    /// `Err` when the budget is full (nothing is left inserted).
    fn room_for_all<'k>(
        &self,
        realms: &mut HashMap<RealmId, Counts<K>>,
        realm: &RealmId,
        start: i64,
        mine: &[&'k K],
        may_drop: bool,
    ) -> Result<Placed<'k, K>, ()> {
        let mut room = Placed {
            added: Vec::new(),
            missing: Vec::new(),
            full: false,
            dropped: false,
        };
        for key in mine {
            if realms.get(realm).is_some_and(|c| c.keys.contains_key(*key)) {
                continue;
            }
            match self.make_room(realms, realm, start, mine, may_drop) {
                Ok(dropped) => {
                    room.dropped |= dropped;
                    realms
                        .entry(*realm)
                        .or_insert_with(|| Counts::new(start))
                        .keys
                        .insert((*key).clone(), (start, 0));
                    room.added.push(*key);
                }
                Err(NoRoom::AllCapped) => {
                    room.full = true;
                    room.missing.push(*key);
                }
                Err(NoRoom::Budget) => {
                    self.budget.full();
                    self.forget(realms, realm, &room.added);
                    return Err(());
                }
            }
        }
        Ok(room)
    }

    /// Whether every key of `mine` that found room is still held.
    fn all_held(
        realms: &HashMap<RealmId, Counts<K>>,
        realm: &RealmId,
        mine: &[&K],
        room: &Placed<'_, K>,
    ) -> bool {
        let placed = |k: &&&K| !room.missing.contains(*k);
        let held = |k: &&K| realms.get(realm).is_some_and(|c| c.keys.contains_key(*k));
        mine.iter().filter(placed).all(held)
    }

    /// Removes `keys`, inserted at count 0 by this request, and gives their room back.
    fn forget(&self, realms: &mut HashMap<RealmId, Counts<K>>, realm: &RealmId, keys: &[&K]) {
        let Some(counts) = realms.get_mut(realm) else {
            return;
        };
        let before = counts.keys.len();
        for key in keys {
            counts.keys.remove(*key);
        }
        self.budget.give(before, counts.keys.len());
    }

    /// Makes sure `realm` has counts for the window starting at `start`, its ended windows
    /// dropped, with `cap` in its cap floor.
    fn prepare(
        &self,
        realms: &mut HashMap<RealmId, Counts<K>>,
        realm: &RealmId,
        start: i64,
        cap: Option<u32>,
    ) {
        let counts = realms.entry(*realm).or_insert_with(|| Counts::new(start));
        if counts.swept != start {
            let (before, after) = drop_ended(counts, start);
            self.budget.give(before, after);
        }
        if let Some(c) = cap {
            counts.floor = Some(counts.floor.map_or(c, |f| f.min(c)));
        }
    }

    fn add_locked(
        &self,
        realms: &mut HashMap<RealmId, Counts<K>>,
        realm: &RealmId,
        key: &K,
        start: i64,
        cap: Option<u32>,
    ) -> Added {
        let held = realms.get(realm).is_some_and(|c| c.keys.contains_key(key));
        if !held {
            match self.make_room(realms, realm, start, &[], true) {
                Ok(_) => {}
                Err(NoRoom::Budget) => {
                    self.budget.full();
                    return Added::Untracked;
                }
                Err(NoRoom::AllCapped) => return Added::Full,
            }
        }
        let counts = realms.entry(*realm).or_insert_with(|| Counts::new(start));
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

    /// Takes room for one more key of `realm`, whose ended windows are already dropped. A full
    /// budget first drops this table's ended windows elsewhere; a table at its share of the
    /// realm, or a budget still full, drops the realm's lowest counts here, unless they are at
    /// the realm's cap floor, and never a key of `keep`; without `may_drop`, a table that would
    /// have to drop keys past the window's free drops has no room (`AllCapped`). `Ok(true)` when
    /// keys counted in the window were dropped for the room past those free drops.
    fn make_room(
        &self,
        realms: &mut HashMap<RealmId, Counts<K>>,
        realm: &RealmId,
        start: i64,
        keep: &[&K],
        may_drop: bool,
    ) -> Result<bool, NoRoom> {
        let held =
            |realms: &HashMap<RealmId, Counts<K>>| realms.get(realm).map_or(0, |c| c.keys.len());
        let table_full = match self.budget.take(held(realms)) {
            Room::Taken => return Ok(false),
            Room::TableFull => true,
            Room::BudgetFull => {
                self.drop_all_ended(realms, start);
                if self.budget.take(held(realms)) == Room::Taken {
                    return Ok(false);
                }
                false
            }
        };
        let Some(counts) = realms.get_mut(realm) else {
            return Err(NoRoom::Budget);
        };
        let charged = counts.drops_charged();
        if charged && !may_drop && counts.keys.keys().any(|k| !keep.contains(&k)) {
            return Err(NoRoom::AllCapped);
        }
        let (before, after) = drop_lowest(counts, keep);
        self.budget.give(before, after);
        if before == after {
            let only_kept = counts.keys.keys().all(|k| keep.contains(&k));
            return Err(if only_kept && !table_full {
                NoRoom::Budget
            } else {
                NoRoom::AllCapped
            });
        }
        if self.budget.take(after) == Room::Taken {
            Ok(charged)
        } else {
            Err(NoRoom::Budget)
        }
    }

    /// Logs, at most once a minute per realm and table, that `realm`'s keys in table `name`
    /// are all at their limit, so new keys are let through uncounted until the window ends,
    /// or, with `shared`, counted in the shared counts of that many a window each.
    pub(crate) fn note_full(&self, realm: &RealmId, name: &'static str, shared: Option<u32>) {
        let then = match shared {
            None => "new keys are let through uncounted until the window ends".to_owned(),
            Some(n) => format!(
                "new addresses are counted in one of {SHARED_SLOTS} shared counts, chosen by \
                 their network prefix, of {n} a window each, and are refused past theirs until \
                 the window ends"
            ),
        };
        self.budget.logger.emit_coalesced(
            &format!("rate_table_capped {realm} {name}"),
            Line::new(
                Level::Warn,
                "rate_table_capped",
                format!("realm {realm}: every key the {name} counts hold is at its limit; {then}"),
            ),
        );
    }

    /// Drops every realm's ended windows and gives their keys back to the budget.
    pub(crate) fn sweep(&self, now: i64) {
        let start = window_start(now, self.window);
        let mut realms = lock(&self.realms);
        self.drop_all_ended(&mut realms, start);
        realms.retain(|_, c| !c.keys.is_empty());
    }

    fn drop_all_ended(&self, realms: &mut HashMap<RealmId, Counts<K>>, start: i64) {
        for c in realms.values_mut() {
            let (before, after) = drop_ended(c, start);
            self.budget.give(before, after);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self, realm: &RealmId) -> usize {
        lock(&self.realms).get(realm).map_or(0, |c| c.keys.len())
    }
}

/// Admits one request against shared count `slot` of `realm`'s table, unless it has reached
/// `max` in the window.
fn spend_shared<K>(
    realms: &mut HashMap<RealmId, Counts<K>>,
    realm: &RealmId,
    slot: usize,
    max: u32,
) -> bool {
    let count = realms.get_mut(realm).and_then(|c| {
        if c.shared.is_empty() {
            c.shared.resize(SHARED_SLOTS, 0);
        }
        c.shared.get_mut(slot)
    });
    match count.filter(|n| **n < max) {
        Some(n) => {
            *n = n.saturating_add(1);
            true
        }
        None => false,
    }
}

/// Removes the keys of windows before `start` and frees the table's spare room. Returns the
/// keys held before and after.
fn drop_ended<K: Eq + Hash>(counts: &mut Counts<K>, start: i64) -> (usize, usize) {
    let before = counts.keys.len();
    counts.keys.retain(|_, (w, _)| *w >= start);
    if counts.swept != start {
        counts.floor = None;
        counts.shared.clear();
        counts.dropped = 0;
    }
    counts.swept = start;
    let len = counts.keys.len();
    if counts.keys.capacity() > len.saturating_mul(2).saturating_add(16) {
        counts.keys.shrink_to(len.saturating_mul(2));
    }
    (before, len)
}

/// Removes every key at the lowest count held, all in the current window, unless that count
/// has reached the realm's cap floor; keys of `keep` are neither counted nor removed. The
/// dropped keys' counts (at least one each) are added to the window's dropped total. Returns
/// the keys held before and after.
fn drop_lowest<K: Eq + Hash>(counts: &mut Counts<K>, keep: &[&K]) -> (usize, usize) {
    let before = counts.keys.len();
    let others = counts.keys.iter().filter(|(k, _)| !keep.contains(k));
    let lowest = others.map(|(_, (_, n))| *n).min();
    if let Some(lowest) = lowest.filter(|l| counts.floor.is_none_or(|f| *l < f)) {
        counts
            .keys
            .retain(|k, (_, n)| *n > lowest || keep.contains(&k));
        let gone = u64::try_from(before.saturating_sub(counts.keys.len())).unwrap_or(u64::MAX);
        let each = u64::from(lowest.max(1));
        counts.dropped = counts.dropped.saturating_add(gone.saturating_mul(each));
    }
    (before, counts.keys.len())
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

#[cfg(test)]
#[path = "rate_table_room_tests.rs"]
mod room_tests;
