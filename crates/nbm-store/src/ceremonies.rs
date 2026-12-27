//! WebAuthn ceremony rows: short-lived state bound to a browser cookie, capped per client
//! address, per cookie and per realm.
//!
//! A start that finds its cookie already holding [`CAP_PER_COOKIE`] live ceremonies is not
//! refused: the cookie's oldest unfinished ceremony is deleted in the same transaction and
//! the new one inserted, so a user who abandons a prompt can always begin again. "Oldest" is
//! the soonest `expires_at` (ties go to the lowest rowid); the table has no start time, and
//! `expires_at - TTL` stands in for it.
//!
//! The per-address cap bounds the anonymous ceremonies (sign-in, invite and enrolment
//! redemption) one address holds, and does not refuse either: at the cap the address's oldest
//! anonymous ceremony is replaced, so a start from behind a shared address always goes through,
//! and holding a newcomer out takes starting faster than the start rate allows. A signed-in
//! member's ceremonies (adding a passkey, a recent authentication) are bounded by their session
//! cookie and are neither counted nor replaced by it.
//!
//! The per-realm cap is shared out by address: at the cap, a start from an address holding
//! fewer than [`FAIR_SHARE`] live ceremonies, or by a signed-in member (adding a passkey, a
//! recent authentication), replaces the realm's oldest ceremony instead of being refused. Only
//! an address already holding its fair share is refused, so filling the realm takes many
//! addresses, each starting again before its ceremonies age out, and an address holding few
//! always starts.
use crate::error::StoreError;
use crate::limits::Effective;
use crate::members::{sql, tampered};
use nbm_types::{InviteId, NbmError, UserId};
use rusqlite::{params, OptionalExtension, Transaction};

/// Seconds a ceremony stays live.
pub const TTL: i64 = 300;
/// Largest ceremony state, in bytes.
pub const STATE_MAX: usize = 2048;
/// Live ceremonies one pre-auth cookie may hold. Fixed; not a realm setting.
pub const CAP_PER_COOKIE: i64 = 3;
/// At the realm cap, an address holding fewer live ceremonies than this still starts one.
pub const FAIR_SHARE: i64 = 8;

/// The open-ceremony caps. `per_ip` and `per_realm` come from the realm's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    pub per_ip: i64,
    pub per_cookie: i64,
    pub per_realm: i64,
}

impl Caps {
    /// The limits' defaults.
    pub const DEFAULT: Self = Self {
        per_ip: 200,
        per_cookie: CAP_PER_COOKIE,
        per_realm: 20_000,
    };
}

impl From<&Effective> for Caps {
    fn from(e: &Effective) -> Self {
        Self {
            per_ip: i64::from(e.ceremonies_per_ip),
            per_cookie: CAP_PER_COOKIE,
            per_realm: i64::from(e.ceremonies_per_realm),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyKind {
    RegisterInvite,
    RegisterAdd,
    Authenticate,
    Reauthenticate,
}

impl CeremonyKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RegisterInvite => "register_invite",
            Self::RegisterAdd => "register_add",
            Self::Authenticate => "authenticate",
            Self::Reauthenticate => "reauthenticate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCeremony {
    pub hash: [u8; 32],
    pub kind: CeremonyKind,
    pub bound_cookie_hash: [u8; 32],
    pub ip_key_hash: [u8; 32],
    pub user_id: Option<UserId>,
    pub invite_id: Option<InviteId>,
    pub state: Vec<u8>,
}

/// A start a cap refuses, from [`check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capped {
    pub retry_after: u64,
    pub limit: &'static str,
}

impl From<Capped> for Inserted {
    fn from(c: Capped) -> Self {
        Self::Capped {
            retry_after: c.retry_after,
            limit: c.limit,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inserted {
    Ok,
    /// A cap refused the start; retry after this many seconds (at least 1). `limit` is the
    /// realm setting that was reached.
    Capped {
        retry_after: u64,
        limit: &'static str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakenRow {
    pub user_id: Option<UserId>,
    pub invite_id: Option<InviteId>,
    pub state: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taken {
    Missing,
    Expired,
    Live(TakenRow),
}

/// Rows about to be evicted, which do not count: at most the cookie's oldest and the
/// address's oldest.
type Skip = [Option<i64>; 2];

/// Live rows and the soonest expiry among them, for one query shape.
fn live(
    tx: &Transaction,
    query: &str,
    key: Option<&[u8; 32]>,
    now: i64,
    [a, b]: Skip,
) -> Result<(i64, Option<i64>), StoreError> {
    let map = |r: &rusqlite::Row| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?));
    match key {
        Some(k) => tx.query_row(query, params![k.as_slice(), now, a, b], map),
        None => tx.query_row(query, params![now, a, b], map),
    }
    .map_err(|e| sql(tx, e))
}

/// The address's live anonymous rows (the kinds started without a session).
const IP_ROWS: &str = "SELECT COUNT(*), MIN(expires_at) FROM ceremonies \
    WHERE ip_key_hash = ?1 AND expires_at > ?2 AND rowid IS NOT ?3 AND rowid IS NOT ?4 \
    AND kind IN ('register_invite', 'authenticate')";
const IP_OLDEST: &str = "SELECT rowid FROM ceremonies \
    WHERE ip_key_hash = ?1 AND expires_at > ?2 AND rowid IS NOT ?3 \
    AND kind IN ('register_invite', 'authenticate') ORDER BY expires_at, rowid LIMIT 1";
const COOKIE_ROWS: &str = "SELECT COUNT(*), MIN(expires_at) FROM ceremonies \
    WHERE bound_cookie_hash = ?1 AND expires_at > ?2 AND rowid IS NOT ?3 AND rowid IS NOT ?4";
const REALM_ROWS: &str = "SELECT COUNT(*), MIN(expires_at) FROM ceremonies \
    WHERE expires_at > ?1 AND rowid IS NOT ?2 AND rowid IS NOT ?3";

fn capped(soonest: Option<i64>, now: i64, limit: &'static str) -> Capped {
    let wait = soonest.map_or(1, |s| s.saturating_sub(now).max(1));
    Capped {
        retry_after: u64::try_from(wait).unwrap_or(1),
        limit,
    }
}

/// What the caps decide for a start, from reads alone.
enum Decision {
    Capped(Capped),
    /// Insert, first deleting these rows: the cookie's oldest, at the cookie cap, the
    /// address's oldest anonymous one, at the address cap, and the realm's oldest, at the
    /// realm cap.
    Insert([Option<i64>; 3]),
}

/// Whether a start of `kind` is made by a signed-in member.
fn signed_in(kind: CeremonyKind) -> bool {
    matches!(
        kind,
        CeremonyKind::RegisterAdd | CeremonyKind::Reauthenticate
    )
}

/// At the realm cap: the realm's oldest live row, when a start of `kind` from an address
/// holding `mine` live rows may replace it. `skip` is a row already about to be evicted.
fn realm_eviction(
    tx: &Transaction,
    mine: i64,
    kind: CeremonyKind,
    now: i64,
    [a, b]: Skip,
) -> Result<Option<i64>, StoreError> {
    if !(signed_in(kind) || mine < FAIR_SHARE) {
        return Ok(None);
    }
    tx.query_row(
        "SELECT rowid FROM ceremonies WHERE expires_at > ?1 AND rowid IS NOT ?2 \
         AND rowid IS NOT ?3 ORDER BY expires_at, rowid LIMIT 1",
        params![now, a, b],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .map_err(|e| sql(tx, e))
}

/// At the address cap, for an anonymous start: the address's oldest live anonymous row, which
/// the start replaces. `skip` is the cookie's row already about to be evicted.
fn address_eviction(
    tx: &Transaction,
    ip: &[u8; 32],
    kind: CeremonyKind,
    now: i64,
    skip: Option<i64>,
    per_ip: i64,
) -> Result<(i64, Option<i64>), StoreError> {
    let (n, _) = live(tx, IP_ROWS, Some(ip), now, [skip, None])?;
    if signed_in(kind) || n < per_ip {
        return Ok((n, None));
    }
    let row = tx
        .query_row(IP_OLDEST, params![ip.as_slice(), now, skip], |r| {
            r.get::<_, i64>(0)
        })
        .optional()
        .map_err(|e| sql(tx, e))?;
    Ok((n.saturating_sub(1), row))
}

/// Applies the caps in order: cookie and address (which replace rather than refuse), realm
/// (which replaces for an address under its fair share, see the module docs).
fn decide(
    tx: &Transaction,
    cookie: &[u8; 32],
    ip: &[u8; 32],
    kind: CeremonyKind,
    now: i64,
    caps: &Caps,
) -> Result<Decision, StoreError> {
    let (n_cookie, _) = live(tx, COOKIE_ROWS, Some(cookie), now, [None, None])?;
    // At the cookie cap the oldest live ceremony is replaced; its row counts as freed for
    // the other caps, and is deleted only once they all pass.
    let evicted = if n_cookie >= caps.per_cookie {
        tx.query_row(
            "SELECT rowid FROM ceremonies WHERE bound_cookie_hash = ?1 AND expires_at > ?2 \
             ORDER BY expires_at, rowid LIMIT 1",
            params![cookie.as_slice(), now],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .map_err(|e| sql(tx, e))?
    } else {
        None
    };
    let (n, by_ip) = address_eviction(tx, ip, kind, now, evicted, caps.per_ip)?;
    let skip = [evicted, by_ip];
    let (n_realm, soonest) = live(tx, REALM_ROWS, None, now, skip)?;
    if n_realm < caps.per_realm {
        return Ok(Decision::Insert([evicted, by_ip, None]));
    }
    match realm_eviction(tx, n, kind, now, skip)? {
        Some(row) => Ok(Decision::Insert([evicted, by_ip, Some(row)])),
        None => Ok(Decision::Capped(capped(
            soonest,
            now,
            "ceremonies_per_realm",
        ))),
    }
}

/// The caps' answer for a start of `kind` from `ip` bound to `cookie`, from reads alone, so
/// it can run before the write lock is taken: `Some` is a start the caps refuse now. `insert`
/// decides again under the lock.
///
/// # Errors
/// `Sqlite` on failure.
pub fn check(
    tx: &Transaction,
    cookie: &[u8; 32],
    ip: &[u8; 32],
    kind: CeremonyKind,
    now: i64,
    caps: &Caps,
) -> Result<Option<Capped>, StoreError> {
    Ok(match decide(tx, cookie, ip, kind, now, caps)? {
        Decision::Capped(c) => Some(c),
        Decision::Insert(..) => None,
    })
}

/// Starts a ceremony under the caps (see [`decide`] for their order).
///
/// # Errors
/// `Refused` (`invalid_value` at `state`) if the state is over [`STATE_MAX`]; `Sqlite` on
/// failure.
pub fn insert(
    tx: &Transaction,
    c: &NewCeremony,
    now: i64,
    caps: &Caps,
) -> Result<Inserted, StoreError> {
    if c.state.len() > STATE_MAX {
        return Err(StoreError::Refused(
            NbmError::invalid(
                format!("A ceremony's state is at most {STATE_MAX} bytes."),
                "Report this: the service built an oversized ceremony.",
            )
            .at("state"),
        ));
    }
    let victims = match decide(tx, &c.bound_cookie_hash, &c.ip_key_hash, c.kind, now, caps)? {
        Decision::Capped(capped) => return Ok(capped.into()),
        Decision::Insert(rows) => rows,
    };
    for row in victims.into_iter().flatten() {
        tx.execute("DELETE FROM ceremonies WHERE rowid = ?1", [row])
            .map_err(|e| sql(tx, e))?;
    }
    tx.execute(
        "INSERT INTO ceremonies (ceremony_hash, kind, bound_cookie_hash, ip_key_hash, user_id, \
         invite_id, state_blob, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            c.hash.as_slice(),
            c.kind.as_str(),
            c.bound_cookie_hash.as_slice(),
            c.ip_key_hash.as_slice(),
            c.user_id.map(|u| u.to_string()),
            c.invite_id.map(|i| i.to_string()),
            c.state,
            now.saturating_add(TTL),
        ],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(Inserted::Ok)
}

/// Whether a live ceremony for invite or enrolment `invite` is bound to `bound_cookie_hash`
/// now: the browser holding that cookie has started one for it. One read.
///
/// # Errors
/// `Sqlite` on failure.
pub fn live_for_invite(
    tx: &Transaction,
    bound_cookie_hash: &[u8; 32],
    invite: &InviteId,
    now: i64,
) -> Result<bool, StoreError> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM ceremonies WHERE bound_cookie_hash = ?1 \
         AND invite_id = ?2 AND expires_at > ?3)",
        params![bound_cookie_hash.as_slice(), invite.to_string(), now],
        |r| r.get(0),
    )
    .map_err(|e| sql(tx, e))
}

/// Whether a live ceremony `hash` of `kind`, bound to `bound_cookie_hash`, exists now. One
/// keyed read; nothing is consumed.
///
/// # Errors
/// `Sqlite` on failure.
pub fn is_live(
    tx: &Transaction,
    hash: &[u8; 32],
    bound_cookie_hash: &[u8; 32],
    kind: CeremonyKind,
    now: i64,
) -> Result<bool, StoreError> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM ceremonies WHERE ceremony_hash = ?1 \
         AND bound_cookie_hash = ?2 AND kind = ?3 AND expires_at > ?4)",
        params![
            hash.as_slice(),
            bound_cookie_hash.as_slice(),
            kind.as_str(),
            now
        ],
        |r| r.get(0),
    )
    .map_err(|e| sql(tx, e))
}

/// Consumes a ceremony: it is deleted whether or not it is still usable. A row past its
/// expiry, or started before `restore_epoch`, is `Expired`.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row's ids do not parse.
pub fn take(
    tx: &Transaction,
    hash: &[u8; 32],
    bound_cookie_hash: &[u8; 32],
    kind: CeremonyKind,
    now: i64,
    restore_epoch: Option<i64>,
) -> Result<Taken, StoreError> {
    let raw = tx
        .query_row(
            "DELETE FROM ceremonies WHERE ceremony_hash = ?1 AND bound_cookie_hash = ?2 \
             AND kind = ?3 RETURNING user_id, invite_id, state_blob, expires_at",
            params![hash.as_slice(), bound_cookie_hash.as_slice(), kind.as_str()],
            |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    let Some((user, invite, state, expires_at)) = raw else {
        return Ok(Taken::Missing);
    };
    let started = expires_at.saturating_sub(TTL);
    if expires_at <= now || restore_epoch.is_some_and(|e| started < e) {
        return Ok(Taken::Expired);
    }
    let bad = |what: &str| tampered("ceremonies", &hex(hash), what);
    Ok(Taken::Live(TakenRow {
        user_id: user
            .map(|s| UserId::parse(&s).map_err(|_| bad("a user id does not parse")))
            .transpose()?,
        invite_id: invite
            .map(|s| InviteId::parse(&s).map_err(|_| bad("an invite id does not parse")))
            .transpose()?,
        state,
    }))
}

fn hex(h: &[u8; 32]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{create_store, open_store, OpenMode};
    use nbm_types::RealmId;

    /// The query plan's detail lines for `query`.
    fn plan(query: &str) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(dir.path()).unwrap().join("s.sqlite");
        let realm = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
        create_store(&path, &realm, [7; 32]).unwrap();
        drop(open_store(&path, &realm, OpenMode::Admin).unwrap());
        let store = open_store(&path, &realm, OpenMode::Front).unwrap();
        let n = query.matches('?').count();
        let args = vec![rusqlite::types::Value::Null; n];
        let mut stmt = store
            .conn()
            .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
            .unwrap();
        stmt.query_map(rusqlite::params_from_iter(args), |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn per_key_cap_counts_search_their_own_index() {
        for (query, index) in [
            (IP_ROWS, "ceremonies_by_ip"),
            (IP_OLDEST, "ceremonies_by_ip"),
            (COOKIE_ROWS, "ceremonies_by_cookie"),
            (REALM_ROWS, "ceremonies_by_expiry"),
        ] {
            let p = plan(query);
            assert!(
                p.iter()
                    .all(|l| l.starts_with("SEARCH") && l.contains(index)),
                "{query}: {p:?}"
            );
        }
    }
}
