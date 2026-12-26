//! The success-path limiters of spec §13: fixed windows, counted in memory per realm within
//! the process's key budget (`rate_table`), never written to the store.
use crate::mw::client_ip::ClientIp;
use crate::rate::{until_window_end, Decision, KeyKind, RateKey};
use crate::rate_table::{shared_cap, AddedAll, CountTable, KeyBudget};
use nbm_types::RealmId;
use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::num::NonZeroU32;
use std::sync::Arc;

/// A volume limiter's key in memory: 16 bytes of `SHA-256(kind || key bytes)`, so every
/// entry has the same small size whatever the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct MemKey([u8; 16]);

impl MemKey {
    fn of(key: &RateKey) -> Self {
        let mut h = Sha256::new();
        h.update(match key.kind() {
            KeyKind::Ip => b"i",
            KeyKind::Client => b"c",
            KeyKind::User => b"u",
        });
        h.update(key.bytes());
        let digest: [u8; 32] = h.finalize().into();
        let mut out = [0u8; 16];
        for (o, d) in out.iter_mut().zip(digest) {
            *o = d;
        }
        Self(out)
    }
}

/// What a limiter's full table does with a new key once every key it holds for the realm is
/// at its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenFull {
    /// Let it through uncounted: for limiters whose requests write nothing.
    Uncounted,
    /// For limiters whose requests write to the store: count a request from an address
    /// ([`VolumeLimiter::allow_from`]) in the shared count its network hashes to (see
    /// `rate_table`), up to [`shared_cap`] of its limit a window, and refuse it past that.
    /// A member's key, bounded by the realm's members, is never dropped and always counted
    /// while the key budget has room.
    Shared,
}

/// A wide key's limit (an IPv4 `/24` or an IPv6 `/48`), in address keys' worth: a few
/// addresses of one site or customer.
pub const WIDE_KEYS: u32 = 4;

/// A success-path limiter: fixed windows, counted in memory, per realm, within the process's
/// key budget (`rate_table`). Lost on restart.
pub struct VolumeLimiter {
    name: &'static str,
    window: i64,
    when_full: WhenFull,
    table: CountTable<MemKey>,
    /// Keys the choice of shared count per network, so it differs per process.
    slots: RandomState,
}

impl VolumeLimiter {
    /// The window is non-zero by type, so the window arithmetic never divides by zero. `name`
    /// is the limiter as the log names it.
    #[must_use]
    pub fn new(
        name: &'static str,
        window_secs: NonZeroU32,
        when_full: WhenFull,
        budget: Arc<KeyBudget>,
    ) -> Self {
        let window = i64::from(window_secs.get());
        Self {
            name,
            window,
            when_full,
            table: CountTable::new(window, budget),
            slots: RandomState::new(),
        }
    }

    /// As [`Self::allow_all`] with one member or client key and no address; an address goes
    /// through [`Self::allow_from`].
    pub fn allow(&self, realm: &RealmId, key: &RateKey, now: i64, limit: u32) -> Decision {
        self.allow_all(realm, &[(key.clone(), limit)], now, None)
    }

    /// As [`Self::allow_all`] for a request from `ip`: `limit` a window for its address key (the
    /// IPv4 address or the IPv6 `/64`), and [`WIDE_KEYS`] times that for its network (the IPv4
    /// `/24` or the IPv6 `/48`), so one allocation cannot present its many addresses as many
    /// sources.
    pub fn allow_from(&self, realm: &RealmId, ip: &ClientIp, now: i64, limit: u32) -> Decision {
        let keys = [
            (RateKey::Ip(ip.rate_key()), limit),
            (
                RateKey::Ip(ip.wide_rate_key()),
                limit.saturating_mul(WIDE_KEYS),
            ),
        ];
        self.allow_all(realm, &keys, now, Some(ip))
    }

    /// Counts one request under each of `keys` (with its limit a window) in `realm` at `now`
    /// and says whether it may proceed. A key at its limit refuses the request, and a refused
    /// request counts under none of its keys. A new key the key budget has no room for (see
    /// `rate_table`) is refused until the window ends. A new key the realm's table has no room
    /// for (every key it holds is at its limit) is handled as [`WhenFull`] says, and logged.
    pub(crate) fn allow_all(
        &self,
        realm: &RealmId,
        keys: &[(RateKey, u32)],
        now: i64,
        from: Option<&ClientIp>,
    ) -> Decision {
        let limit = keys.iter().map(|(_, l)| *l).min();
        let limit = limit.filter(|_| self.when_full == WhenFull::Shared);
        let shared = from
            .zip(limit)
            .map(|(ip, l)| (self.slot(ip), shared_cap(l)));
        let mem: Vec<_> = keys.iter().map(|(k, l)| (MemKey::of(k), *l)).collect();
        let cap = shared.map(|(_, l)| l);
        let pin = limit.is_some() && keys.iter().all(|(k, _)| k.kind() == KeyKind::User);
        let added = self.table.add_all(realm, &mem, now, shared, pin);
        if matches!(
            added,
            AddedAll::Uncounted | AddedAll::Shared | AddedAll::SharedFull
        ) {
            self.table.note_full(realm, self.name, cap);
        }
        match added {
            AddedAll::Counted | AddedAll::Uncounted | AddedAll::Shared => Decision::Allowed,
            AddedAll::SharedFull | AddedAll::AtCap | AddedAll::Untracked => self.throttled(now),
        }
    }

    /// The shared count `ip`'s network prefix is counted in: one byte of a keyed hash, one of
    /// the 256 `rate_table::SHARED_SLOTS`, so the choice is uniform.
    pub(crate) fn slot(&self, ip: &ClientIp) -> u8 {
        let [a, ..] = self
            .slots
            .hash_one(ip.wide_rate_key().as_str())
            .to_le_bytes();
        a
    }

    fn throttled(&self, now: i64) -> Decision {
        Decision::Throttled {
            retry_after: until_window_end(now, self.window),
        }
    }

    /// Counts one request from `key` whatever its count: for changes that are never refused
    /// but still use up what [`Self::allow`] grants.
    pub fn count(&self, realm: &RealmId, key: &RateKey, now: i64) {
        self.table.add(realm, &MemKey::of(key), now, None);
    }

    #[cfg(test)]
    pub(crate) fn keys(&self, realm: &RealmId) -> usize {
        self.table.len(realm)
    }
}

const MINUTE: NonZeroU32 = NonZeroU32::MIN.saturating_add(59);
const TEN_MINUTES: NonZeroU32 = NonZeroU32::MIN.saturating_add(599);

/// The `/token` request limit per client, per minute. Fixed.
pub const TOKEN_PER_CLIENT: u32 = 300;
/// The userinfo limit per IP key, per minute. Fixed.
pub const USERINFO: u32 = 600;
/// The gate callback limit per IP key, per minute. Fixed.
pub const GATE_CALLBACK: u32 = 30;
/// Passkey changes per member, per 10 minutes: adding starts and removals count, and past it
/// adding is refused (removing never is). Fixed.
pub const PASSKEY_CHANGES: u32 = 10;
/// Passkey renames per member, per 10 minutes. Fixed.
pub const PASSKEY_RENAMES: u32 = 20;

/// The success-path limiters of spec §13, per minute but for `passkey_changes` and
/// `passkey_renames` (per 10 minutes). The limit is the caller's: the realm's `ceremony_starts_per_ip_per_min` and
/// `authorize_per_ip_per_min`, or a constant above.
pub struct VolumeLimiters {
    pub ceremony_start: VolumeLimiter,
    pub authorize: VolumeLimiter,
    pub token_per_client: VolumeLimiter,
    pub userinfo: VolumeLimiter,
    pub gate_callback: VolumeLimiter,
    pub passkey_changes: VolumeLimiter,
    pub passkey_renames: VolumeLimiter,
}

impl VolumeLimiters {
    /// All seven count against `budget`. The three whose requests write to the store (a
    /// ceremony, a code, a gate session) count new keys in a shared count when full; the
    /// others are keyed by client or member, or write nothing.
    #[must_use]
    pub fn new(budget: &Arc<KeyBudget>) -> Self {
        let per_min = |name, full| VolumeLimiter::new(name, MINUTE, full, Arc::clone(budget));
        let per_10 =
            |name| VolumeLimiter::new(name, TEN_MINUTES, WhenFull::Uncounted, Arc::clone(budget));
        Self {
            ceremony_start: per_min("ceremony_start", WhenFull::Shared),
            authorize: per_min("authorize", WhenFull::Shared),
            token_per_client: per_min("token_per_client", WhenFull::Uncounted),
            userinfo: per_min("userinfo", WhenFull::Uncounted),
            gate_callback: per_min("gate_callback", WhenFull::Shared),
            passkey_changes: per_10("passkey_changes"),
            passkey_renames: per_10("passkey_renames"),
        }
    }

    /// Drops ended windows from all seven.
    pub fn sweep(&self, now: i64) {
        for l in [
            &self.ceremony_start,
            &self.authorize,
            &self.token_per_client,
            &self.userinfo,
            &self.gate_callback,
            &self.passkey_changes,
            &self.passkey_renames,
        ] {
            l.table.sweep(now);
        }
    }
}
