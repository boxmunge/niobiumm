//! Abuse controls (spec §13). Failure paths are counted in the realm's store, in fixed windows,
//! under salted hashes of the key; success paths are counted in memory and never write. A
//! success is never counted towards a failure bucket, so users behind a shared address are not
//! punished for each other's good requests.
//!
//! [`record_failure`] is, with a ceremony start, the only store write an anonymous request may
//! cause.
use crate::log::{Level, Line};
use crate::mw::client_ip::{ClientIp, IpRateKey};
use crate::rate_browser::{BrowserKey, BUCKET_WINDOWS};
use crate::rate_table::{AddedAll, CountTable, KeyBudget};
use crate::realm_ctx::RealmCtx;
use nbm_store::limits::Effective;
use nbm_store::StoreError;
use nbm_types::{ClientId, ErrorCode, NbmError, RealmId, UserId};
use rusqlite::{params, OptionalExtension, Transaction};
use sha2::{Digest, Sha256};
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Most rows `rate_buckets` may hold per realm.
pub const MAX_BUCKET_ROWS: u32 = 50_000;
/// Most rows address keys may hold together in a realm's `rate_buckets`.
pub const ADDRESS_ROWS: u32 = 40_000;

/// The failure paths counted in the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureBucket {
    CeremonyFinishIp,
    InviteInvalidIp,
    ClientAuthClient,
    ClientAuthIp,
}

impl FailureBucket {
    /// `(limit, window_secs)`; the finish and invite buckets follow the realm's
    /// `failures_per_ip_per_10min`.
    #[must_use]
    pub fn limits(self, eff: &Effective) -> (u32, i64) {
        match self {
            Self::CeremonyFinishIp | Self::InviteInvalidIp => (eff.failures_per_ip_per_10min, 600),
            Self::ClientAuthClient => (5, 60),
            Self::ClientAuthIp => (20, 60),
        }
    }

    /// The realm setting that sets this bucket's limit; `None` when the limit is fixed.
    fn setting(self) -> Option<&'static str> {
        match self {
            Self::CeremonyFinishIp | Self::InviteInvalidIp => Some("failures_per_ip_per_10min"),
            Self::ClientAuthClient | Self::ClientAuthIp => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::CeremonyFinishIp => "ceremony_finish_ip",
            Self::InviteInvalidIp => "invite_invalid_ip",
            Self::ClientAuthClient => "client_auth_client",
            Self::ClientAuthIp => "client_auth_ip",
        }
    }

    fn key_kind(self) -> KeyKind {
        match self {
            Self::ClientAuthClient => KeyKind::Client,
            Self::CeremonyFinishIp | Self::InviteInvalidIp | Self::ClientAuthIp => KeyKind::Ip,
        }
    }
}

/// What a bucket or a volume limiter counts under: always a parsed value, never a raw string
/// from the request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RateKey {
    /// `ClientIp::rate_key`: the IPv4 address, or the IPv6 `/64` prefix.
    Ip(IpRateKey),
    Client(ClientId),
    /// A signed-in member, for limits on what a member does to their own account.
    User(UserId),
}

#[derive(PartialEq, Eq)]
enum KeyKind {
    Ip,
    Client,
    User,
}

impl RateKey {
    fn kind(&self) -> KeyKind {
        match self {
            Self::Ip(_) => KeyKind::Ip,
            Self::Client(_) => KeyKind::Client,
            Self::User(_) => KeyKind::User,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Ip(k) => k.as_str().as_bytes().to_vec(),
            Self::Client(c) => c.to_string().into_bytes(),
            Self::User(u) => u.to_string().into_bytes(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    /// Answer `429` with `Retry-After: retry_after`.
    Throttled {
        retry_after: u64,
    },
}

/// Seconds from `now` to the end of its fixed window of `window` seconds.
pub(crate) fn until_window_end(now: i64, window: i64) -> u64 {
    u64::try_from(window.saturating_sub(now.rem_euclid(window))).unwrap_or(0)
}

pub(crate) fn window_start(now: i64, window: i64) -> i64 {
    now.saturating_sub(now.rem_euclid(window))
}

/// Logs, at most once a minute per setting, that a request was refused by a realm setting, so
/// the owner knows which one to raise. Coalesced per realm and setting, so one realm's
/// throttling never hides another's. Fixed limits (`None`) log nothing.
pub fn throttled_by(realm: &RealmCtx, setting: Option<&'static str>) {
    if let Some(key) = setting {
        realm.logger.emit_coalesced(
            &format!("throttled {} {key}", realm.slug),
            Line::new(
                Level::Warn,
                "throttled",
                "a request was refused by a realm limit; raise it with realm.apply if this is expected",
            )
            .realm(&realm.slug)
            .limit(key),
        );
    }
}

fn wrong_key(bucket: FailureBucket) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!(
            "failure bucket {} was given the wrong kind of key",
            bucket.label()
        ),
        "report this as a bug",
    )
}

/// `SHA-256(rate_salt || bucket label || 0x00 || key bytes)`.
fn key_hash(salt: &[u8; 32], bucket: FailureBucket, key: &RateKey) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(bucket.label().as_bytes());
    h.update([0u8]);
    h.update(key.bytes());
    h.finalize().into()
}

/// The bucket's hash and window for `key` now, or an error when the key is of the wrong kind.
fn locate(
    realm: &RealmCtx,
    bucket: FailureBucket,
    key: &RateKey,
) -> Result<([u8; 32], i64, i64), NbmError> {
    if key.kind() != bucket.key_kind() {
        return Err(wrong_key(bucket));
    }
    let window = bucket.limits(&realm.config.realm.effective_limits()).1;
    let start = window_start(realm.clock.now(), window);
    Ok((key_hash(&realm.rate_salt, bucket, key), start, window))
}

fn sqlite(tx: &Transaction, source: rusqlite::Error) -> StoreError {
    StoreError::Sqlite {
        path: tx.path().map(Into::into).unwrap_or_default(),
        source,
    }
}

fn row_count(tx: &Transaction) -> Result<i64, StoreError> {
    tx.query_row("SELECT COUNT(*) FROM rate_buckets", [], |r| r.get(0))
        .map_err(|e| sqlite(tx, e))
}

/// Whether `rate_buckets` has room for one more row under `cap`. A table at `cap` first drops
/// every row whose window has ended (the tick's purge, run now), so ended windows never hold
/// the room of current ones.
///
/// # Errors
/// `Sqlite` on failure.
pub(crate) fn room(tx: &Transaction, now: i64, cap: u32) -> Result<bool, StoreError> {
    if row_count(tx)? < i64::from(cap) {
        return Ok(true);
    }
    let [a, b] = BUCKET_WINDOWS.map(|w| window_start(now, w));
    tx.execute(
        "DELETE FROM rate_buckets WHERE window_start NOT IN (?1, ?2)",
        params![a, b],
    )
    .map_err(|e| sqlite(tx, e))?;
    Ok(row_count(tx)? < i64::from(cap))
}

/// The rows `key`'s kind may fill: address keys stop short of [`MAX_BUCKET_ROWS`], so the
/// rest stays for keys the realm's configuration bounds (registered clients, members).
fn row_cap(key: &RateKey) -> u32 {
    match key.kind() {
        KeyKind::Ip => ADDRESS_ROWS,
        KeyKind::Client | KeyKind::User => MAX_BUCKET_ROWS,
    }
}

fn decide(
    count: i64,
    limit: u32,
    realm: &RealmCtx,
    bucket: FailureBucket,
    window: i64,
) -> Decision {
    if count >= i64::from(limit) {
        throttled_by(realm, bucket.setting());
        Decision::Throttled {
            retry_after: until_window_end(realm.clock.now(), window),
        }
    } else {
        Decision::Allowed
    }
}

/// Whether `key` may attempt a failure-prone action now. Read-only. An address key counts
/// what the store holds and what was counted in memory while the store had no room.
///
/// # Errors
/// `internal` for a key of the wrong kind for `bucket`; `realm_not_ready`; a store error.
pub async fn check_failure(
    realm: &RealmCtx,
    bucket: FailureBucket,
    key: &RateKey,
) -> Result<Decision, NbmError> {
    let (hash, start, window) = locate(realm, bucket, key)?;
    let (limit, _) = bucket.limits(&realm.config.realm.effective_limits());
    let stored = realm
        .store
        .read(move |tx| {
            let count: Option<i64> = tx
                .query_row(
                    "SELECT count FROM rate_buckets WHERE key_hash = ?1 AND window_start = ?2",
                    params![hash.as_slice(), start],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| sqlite(tx, e))?;
            Ok(count.unwrap_or(0))
        })
        .await?;
    let now = realm.clock.now();
    let held = (realm.browser_failures.overflow).count(&realm.realm_id, &hash, window, now);
    Ok(decide(
        stored.max(i64::from(held)),
        limit,
        realm,
        bucket,
        window,
    ))
}

/// Counts one failure. Returns `Throttled` once the key has reached its limit in this window
/// (the failure that reaches it included). A new address key the table has no room for is
/// counted in memory instead, and logged as `rate_table_full`; a key the configuration bounds
/// has room kept for it. An address key with no room in memory either is refused until the
/// window ends.
///
/// # Errors
/// As [`check_failure`].
pub async fn record_failure(
    realm: &RealmCtx,
    bucket: FailureBucket,
    key: &RateKey,
) -> Result<Decision, NbmError> {
    let (hash, start, window) = locate(realm, bucket, key)?;
    let (limit, _) = bucket.limits(&realm.config.realm.effective_limits());
    let (now, cap, address) = (realm.clock.now(), row_cap(key), key.kind() == KeyKind::Ip);
    let overflow = &realm.browser_failures.overflow;
    // Within the minute a full table was met, new address keys go straight to memory.
    let skip_new = address && overflow.full(&realm.realm_id, now);
    let count = realm
        .store
        .write(move |tx| {
            let updated = tx
                .execute(
                    "UPDATE rate_buckets SET count = count + 1 WHERE key_hash = ?1 AND window_start = ?2",
                    params![hash.as_slice(), start],
                )
                .map_err(|e| sqlite(tx, e))?;
            if updated == 0 {
                if skip_new || !room(tx, now, cap)? {
                    return Ok(None);
                }
                tx.execute(
                    "INSERT INTO rate_buckets (key_hash, window_start, count) VALUES (?1, ?2, 1)",
                    params![hash.as_slice(), start],
                )
                .map_err(|e| sqlite(tx, e))?;
            }
            tx.query_row(
                "SELECT count FROM rate_buckets WHERE key_hash = ?1 AND window_start = ?2",
                params![hash.as_slice(), start],
                |r| r.get::<_, i64>(0),
            )
            .map(Some)
            .map_err(|e| sqlite(tx, e))
        })
        .await?;
    if let Some(c) = count {
        return Ok(decide(c, limit, realm, bucket, window));
    }
    realm.logger.emit_coalesced(
        &format!("rate_table_full {}", realm.realm_id),
        Line::new(
            Level::Error,
            "rate_table_full",
            "the failure counter table is full; new address keys are counted in memory",
        )
        .realm(&realm.slug),
    );
    if !address {
        return Ok(Decision::Allowed);
    }
    overflow.mark_full(&realm.realm_id, now);
    Ok(match overflow.record(&realm.realm_id, &hash, window, now) {
        Some(n) => decide(i64::from(n), limit, realm, bucket, window),
        None => Decision::Throttled {
            retry_after: until_window_end(now, window),
        },
    })
}

/// The two levels of a failure path: a browser's own in-memory counter and its address's
/// counter in the store.
pub struct Levels<'a> {
    pub ip: (FailureBucket, &'a RateKey),
    /// The SHA-256 of the browser's pre-auth or session cookie, never the cookie itself.
    pub browser: &'a BrowserKey,
}

fn worse(a: Decision, b: Decision) -> Decision {
    match (a, b) {
        (Decision::Throttled { retry_after: x }, Decision::Throttled { retry_after: y }) => {
            Decision::Throttled {
                retry_after: x.max(y),
            }
        }
        (t @ Decision::Throttled { .. }, _) | (_, t @ Decision::Throttled { .. }) => t,
        _ => Decision::Allowed,
    }
}

/// As [`check_failure`] at both levels: refused when either counter is over its limit.
///
/// # Errors
/// As [`check_failure`].
pub async fn check_levels(realm: &RealmCtx, l: &Levels<'_>) -> Result<Decision, NbmError> {
    let ip = check_failure(realm, l.ip.0, l.ip.1).await?;
    let browser = realm
        .browser_failures
        .check(&realm.realm_id, l.browser, realm.clock.now());
    Ok(worse(ip, browser))
}

/// As [`check_levels`], but the address level refuses only when `exempt` (a keyed read, run
/// only then) finds nothing: a request naming something live of the caller's own, already
/// bounded when it was made, is never refused because of failures others caused behind the
/// same address. The browser level always applies.
///
/// # Errors
/// As [`check_failure`], or the read's store error.
pub async fn check_levels_unless<F>(
    realm: &RealmCtx,
    l: &Levels<'_>,
    exempt: F,
) -> Result<Decision, NbmError>
where
    F: FnOnce(&Transaction) -> Result<bool, StoreError> + Send + 'static,
{
    let browser = realm
        .browser_failures
        .check(&realm.realm_id, l.browser, realm.clock.now());
    if browser != Decision::Allowed {
        return Ok(browser);
    }
    let ip = check_failure(realm, l.ip.0, l.ip.1).await?;
    if ip == Decision::Allowed || realm.store.read(exempt).await? {
        return Ok(Decision::Allowed);
    }
    Ok(ip)
}

/// As [`record_failure`] at both levels: one failure counts against each.
///
/// # Errors
/// As [`record_failure`].
pub async fn record_levels(realm: &RealmCtx, l: &Levels<'_>) -> Result<Decision, NbmError> {
    let ip = record_failure(realm, l.ip.0, l.ip.1).await?;
    let browser = realm
        .browser_failures
        .record(&realm.realm_id, l.browser, realm.clock.now());
    Ok(worse(ip, browser))
}

/// A failure the caller has found, after the lookup that could have found something live:
/// `Throttled` without a write when either counter is already over its limit; otherwise counted
/// at both levels and `Allowed`, so the failure is answered as one and the next request is
/// refused by the check. Every path that counts a failure for an anonymous request goes through
/// here or checks first itself, so a refused request never writes.
///
/// # Errors
/// As [`record_failure`].
pub async fn fail_levels(realm: &RealmCtx, l: &Levels<'_>) -> Result<Decision, NbmError> {
    match check_levels(realm, l).await? {
        Decision::Allowed => record_levels(realm, l).await.map(|_| Decision::Allowed),
        throttled @ Decision::Throttled { .. } => Ok(throttled),
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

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
    /// ([`VolumeLimiter::allow_from`]) in its network's shared count (see `rate_table`), up to
    /// its limit a window, and refuse it past that, so one network spends only its own count.
    /// A request under a member or client key only, bounded by the realm's configuration, is
    /// let through uncounted.
    Shared,
}

/// An IPv6 `/48` key's limit, in `/64` keys' worth: a few addresses of one site or customer.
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
    /// IPv4 address or the IPv6 `/64`), and [`WIDE_KEYS`] times that for an IPv6 `/48`, so one
    /// allocation cannot present its many `/64` keys as many sources.
    pub fn allow_from(&self, realm: &RealmId, ip: &ClientIp, now: i64, limit: u32) -> Decision {
        let mut keys = vec![(RateKey::Ip(ip.rate_key()), limit)];
        if let Some(wide) = ip.wide_rate_key() {
            keys.push((RateKey::Ip(wide), limit.saturating_mul(WIDE_KEYS)));
        }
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
        let shared = from.zip(limit).map(|(ip, l)| (self.slot(ip), l));
        let mem: Vec<_> = keys.iter().map(|(k, l)| (MemKey::of(k), *l)).collect();
        let cap = shared.map(|(_, l)| l);
        match self.table.add_all(realm, &mem, now, shared) {
            AddedAll::Counted => Decision::Allowed,
            AddedAll::Uncounted | AddedAll::Shared => {
                self.table.note_full(realm, self.name, cap);
                Decision::Allowed
            }
            AddedAll::SharedFull => {
                self.table.note_full(realm, self.name, cap);
                self.throttled(now)
            }
            AddedAll::AtCap | AddedAll::Untracked => self.throttled(now),
        }
    }

    /// The shared count `ip`'s network prefix is counted in.
    pub(crate) fn slot(&self, ip: &ClientIp) -> usize {
        let [low, ..] = self.slots.hash_one(ip.network_key().as_str()).to_le_bytes();
        usize::from(low) % crate::rate_table::SHARED_SLOTS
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

#[cfg(test)]
#[path = "rate_limits_tests.rs"]
mod limits_tests;
#[cfg(test)]
#[path = "rate_tests.rs"]
mod tests;
