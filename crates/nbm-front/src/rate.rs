//! Abuse controls (spec §13). Failure paths are counted in the realm's store, in fixed windows,
//! under salted hashes of the key; success paths are counted in memory and never write. A
//! success is never counted towards a failure bucket, so users behind a shared address are not
//! punished for each other's good requests.
//!
//! [`record_failure`] is, with a ceremony start, the only store write an anonymous request may
//! cause.
use crate::log::{Level, Line};
use crate::mw::client_ip::IpRateKey;
use crate::rate_browser::BrowserKey;
use crate::realm_ctx::RealmCtx;
use nbm_store::limits::Effective;
use nbm_store::StoreError;
use nbm_types::{ClientId, ErrorCode, NbmError, RealmId};
use rusqlite::{params, OptionalExtension, Transaction};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Most rows `rate_buckets` may hold per realm.
pub const MAX_BUCKET_ROWS: u32 = 50_000;
/// Most keys one volume limiter holds per realm.
pub const MAX_VOLUME_KEYS: usize = 65_536;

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
}

#[derive(PartialEq, Eq)]
enum KeyKind {
    Ip,
    Client,
}

impl RateKey {
    fn kind(&self) -> KeyKind {
        match self {
            Self::Ip(_) => KeyKind::Ip,
            Self::Client(_) => KeyKind::Client,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Ip(k) => k.as_str().as_bytes().to_vec(),
            Self::Client(c) => c.to_string().into_bytes(),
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

fn full(rows: i64) -> bool {
    rows >= i64::from(MAX_BUCKET_ROWS)
}

/// Whether `key` may attempt a failure-prone action now. Read-only. A full table never refuses
/// a key whose own counter is fine.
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
    let count = realm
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
    Ok(if count >= i64::from(limit) {
        throttled_by(realm, bucket.setting());
        Decision::Throttled {
            retry_after: until_window_end(realm.clock.now(), window),
        }
    } else {
        Decision::Allowed
    })
}

/// Counts one failure. Returns `Throttled` once the key has reached its limit in this window
/// (the failure that reaches it included). When the table is full a new key is not counted:
/// the request proceeds and a `rate_table_full` line is logged, so the limiter never refuses
/// everyone.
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
                if full(row_count(tx)?) {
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
    Ok(match count {
        None => {
            realm.logger.emit_coalesced(
                "rate_table_full",
                Line::new(
                    Level::Error,
                    "rate_table_full",
                    "the failure counter table is full; new keys are not being counted",
                )
                .realm(&realm.slug),
            );
            Decision::Allowed
        }
        Some(c) if c >= i64::from(limit) => {
            throttled_by(realm, bucket.setting());
            Decision::Throttled {
                retry_after: until_window_end(realm.clock.now(), window),
            }
        }
        Some(_) => Decision::Allowed,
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

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `key -> (window start, count)` for one realm.
type RealmCounts = HashMap<RateKey, (i64, u32)>;

/// A success-path limiter: fixed windows, counted in memory, per realm. Lost on restart.
pub struct VolumeLimiter {
    window: i64,

    realms: Mutex<HashMap<RealmId, RealmCounts>>,
}

impl VolumeLimiter {
    /// The window is non-zero by type, so the window arithmetic never divides by zero.
    #[must_use]
    pub fn new(window_secs: NonZeroU32) -> Self {
        Self {
            window: i64::from(window_secs.get()),
            realms: Mutex::new(HashMap::new()),
        }
    }

    /// Counts one request from `key` in `realm` at `now` and says whether it may proceed
    /// under `limit` requests a window.
    /// A throttled request is not counted. When the realm holds [`MAX_VOLUME_KEYS`] keys, the
    /// windows before the current one go first; if the table is still full, the oldest window
    /// (the current one) is dropped.
    pub fn allow(&self, realm: &RealmId, key: &RateKey, now: i64, limit: u32) -> Decision {
        let start = window_start(now, self.window);
        let mut realms = lock(&self.realms);
        let keys = realms.entry(*realm).or_default();
        if !keys.contains_key(key) && keys.len() >= MAX_VOLUME_KEYS {
            keys.retain(|_, (w, _)| *w >= start);
            if keys.len() >= MAX_VOLUME_KEYS {
                keys.clear();
            }
        }
        let entry = keys.entry(key.clone()).or_insert((start, 0));
        if entry.0 != start {
            *entry = (start, 0);
        }
        if entry.1 >= limit {
            return Decision::Throttled {
                retry_after: until_window_end(now, self.window),
            };
        }
        entry.1 = entry.1.saturating_add(1);
        Decision::Allowed
    }

    #[cfg(test)]
    pub(crate) fn keys(&self, realm: &RealmId) -> usize {
        lock(&self.realms).get(realm).map_or(0, HashMap::len)
    }
}

const MINUTE: NonZeroU32 = NonZeroU32::MIN.saturating_add(59);

/// The `/token` request limit per client, per minute. Fixed.
pub const TOKEN_PER_CLIENT: u32 = 300;
/// The userinfo limit per IP key, per minute. Fixed.
pub const USERINFO: u32 = 600;
/// The gate callback limit per IP key, per minute. Fixed.
pub const GATE_CALLBACK: u32 = 30;

/// The success-path limiters of spec §13, all per minute. The limit is the caller's: the
/// realm's `ceremony_starts_per_ip_per_min` and `authorize_per_ip_per_min`, or a constant above.
pub struct VolumeLimiters {
    pub ceremony_start: VolumeLimiter,
    pub authorize: VolumeLimiter,
    pub token_per_client: VolumeLimiter,
    pub userinfo: VolumeLimiter,
    pub gate_callback: VolumeLimiter,
}

impl VolumeLimiters {
    #[must_use]
    pub fn new() -> Self {
        Self {
            ceremony_start: VolumeLimiter::new(MINUTE),
            authorize: VolumeLimiter::new(MINUTE),
            token_per_client: VolumeLimiter::new(MINUTE),
            userinfo: VolumeLimiter::new(MINUTE),
            gate_callback: VolumeLimiter::new(MINUTE),
        }
    }
}

impl Default for VolumeLimiters {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "rate_limits_tests.rs"]
mod limits_tests;
#[cfg(test)]
#[path = "rate_tests.rs"]
mod tests;
