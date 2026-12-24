//! Refresh-token rotation (contract §4.4): the lookup, the conditional rotation and its undo,
//! and the re-checks a refresh or a bearer token needs (credential, session origin, live
//! family). Only SHA-256 hashes of refresh tokens are stored.
//!
//! A refresh token carries its family's secret id, its generation and random bytes. The
//! store knows a family by the SHA-256 of that id ([`FamilyKey`]) and keeps at most three
//! `refresh_tokens` rows for it, whatever its age:
//! - the current token: `used_at` NULL, `parent_hash` the previous generation's hash;
//! - after a retry, a second token of the current generation beside it (its sibling), with
//!   the same parent; both stay valid until one of them rotates;
//! - after the first rotation, the previous generation's token: `used_at` the time it was
//!   rotated, which starts the retry window.
//!
//! In these rows `created_at` holds the token's generation (the table's shape is unchanged).
//! A token of an older generation than the current one is a reuse whenever it comes back
//! after the retry window, because the generation, not a kept row, tells it apart.
use crate::error::StoreError;
use crate::members::{flag, sql, tampered, user_id};
use nbm_types::{ClientId, NbmError, Ulid, UserId};
use rusqlite::{params, OptionalExtension, Transaction};

/// The store's key for a refresh family: the SHA-256 of the secret id its tokens carry.
pub type FamilyKey = [u8; 32];

/// How long (seconds) after a rotation the previous generation's token is taken as a retry
/// (a lost reply, two refreshes at once) rather than a reuse. A retry gets a fresh token of
/// the current generation beside the current one; only one retry is served per rotation.
pub const RETRY_WINDOW_SECS: i64 = 30;

/// What a presented refresh token says about itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Presented {
    pub family: FamilyKey,
    pub generation: u32,
    /// The SHA-256 of the whole token.
    pub token_hash: [u8; 32],
}

/// Where a presented token stands in its family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The current token.
    Current,
    /// The previous generation's token, within [`RETRY_WINDOW_SECS`] of its rotation, while
    /// the current generation has no sibling yet.
    Retry,
    /// A token of the previous generation within [`RETRY_WINDOW_SECS`] of the rotation that
    /// gets nothing more: the rotated token after its one retry, or the other token of the
    /// rotated generation. Refused with nothing written; the family stays live.
    Contested,
    /// An older generation, outside the retry window when it is the previous one: a reuse.
    Older,
    /// Not a token this family issued as it stands (a newer generation, or the current
    /// generation with another hash).
    Unrecognised,
}

/// A family's stored tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tokens {
    pub generation: u32,
    pub current: [u8; 32],
    /// The second token of the current generation a retry added, if any.
    pub sibling: Option<[u8; 32]>,
    /// The previous generation's hash and when it was rotated.
    pub previous: Option<([u8; 32], i64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshRow {
    pub family: FamilyKey,
    pub public_gid: Ulid,
    pub client_id: ClientId,
    pub user_id: UserId,
    pub session_hash: [u8; 32],
    pub credential_row: Option<i64>,
    pub offline: bool,
    pub scope: String,
    pub idle_expires_at: i64,
    pub absolute_expires_at: i64,
    pub revoked: bool,
    /// The presented token's hash.
    pub token_hash: [u8; 32],
    pub standing: Standing,
    pub tokens: Tokens,
}

impl RefreshRow {
    /// The generation a rotation from the presented token issues: the next one for the
    /// current token, the current one again for a retry. `None` for any other standing, and
    /// when the generation can't grow (the family can't rotate further).
    #[must_use]
    pub fn next_generation(&self) -> Option<u32> {
        match self.standing {
            Standing::Current => self.tokens.generation.checked_add(1),
            Standing::Retry => Some(self.tokens.generation),
            Standing::Contested | Standing::Older | Standing::Unrecognised => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOrigin {
    pub public_sid: Ulid,
    pub auth_time: i64,
    pub amr: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveFamily {
    pub client_id: ClientId,
    pub user_id: UserId,
    pub session_hash: [u8; 32],
    pub offline: bool,
    pub credential_row: Option<i64>,
}

fn ulid(table: &str, id: &str, s: &str) -> Result<Ulid, StoreError> {
    Ulid::parse(s).map_err(|_| tampered(table, id, "an id does not parse"))
}

fn client(id: &str, s: &str) -> Result<ClientId, StoreError> {
    ClientId::parse(s).map_err(|_| tampered("families", id, "a client id does not parse"))
}

fn hash32(table: &str, id: &str, b: &[u8]) -> Result<[u8; 32], StoreError> {
    <[u8; 32]>::try_from(b).map_err(|_| tampered(table, id, "a hash is not 32 bytes"))
}

/// The `family_id` text of `key`: lowercase hex.
#[must_use]
pub fn family_text(key: &FamilyKey) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

/// The family's token rows, checked to be one or two current tokens of one generation and
/// at most one previous generation's (a second current token needs a previous one).
fn tokens(tx: &Transaction, fid: &str) -> Result<Tokens, StoreError> {
    let bad = |what| tampered("refresh_tokens", fid, what);
    let mut st = tx
        .prepare(
            "SELECT token_hash, used_at, created_at FROM refresh_tokens WHERE family_id = ?1 \
             ORDER BY used_at IS NOT NULL, token_hash LIMIT 4",
        )
        .map_err(|e| sql(tx, e))?;
    let rows = st
        .query_map([fid], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(|e| sql(tx, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| sql(tx, e))?;
    let (unused, used): (Vec<_>, Vec<_>) = rows.iter().partition(|r| r.1.is_none());
    let (current, sibling, previous) = match (unused.as_slice(), used.as_slice()) {
        ([c], []) => (c, None, None),
        ([c], [p]) => (c, None, Some(p)),
        ([c, s], [p]) => (c, Some(s), Some(p)),
        ([], _) => return Err(bad("a family has no current token")),
        _ => {
            return Err(bad(
                "a family does not hold one current token, at most one beside it from a \
                 retry, and at most one previous",
            ))
        }
    };
    let generation =
        u32::try_from(current.2).map_err(|_| bad("a token generation is out of range"))?;
    let sibling = match sibling {
        None => None,
        Some((h, _, g)) if *g == current.2 => Some(hash32("refresh_tokens", fid, h)?),
        Some(_) => return Err(bad("two current tokens are of different generations")),
    };
    let previous = match previous {
        None => None,
        Some((h, Some(at), g)) if i64::from(generation) == g.saturating_add(1) => {
            Some((hash32("refresh_tokens", fid, h)?, *at))
        }
        Some(_) => return Err(bad("a previous token is not one generation older")),
    };
    Ok(Tokens {
        generation,
        current: hash32("refresh_tokens", fid, &current.0)?,
        sibling,
        previous,
    })
}

fn standing(t: &Tokens, p: &Presented, now: i64) -> Standing {
    let held = p.token_hash == t.current || t.sibling == Some(p.token_hash);
    if p.generation == t.generation && held {
        return Standing::Current;
    }
    if let Some((hash, rotated_at)) = t.previous {
        // A request whose clock reads earlier than the rotation (it read the time before a
        // concurrent one that reached the store first, or the clock stepped back) is within,
        // by less than the window: a rotation stamped by a clock far ahead keeps no token in
        // the window for as long as that skew lasts.
        let age = now.saturating_sub(rotated_at);
        let within = (1 - RETRY_WINDOW_SECS..RETRY_WINDOW_SECS).contains(&age);
        if within && p.generation.checked_add(1) == Some(t.generation) {
            return if p.token_hash == hash && t.sibling.is_none() {
                Standing::Retry
            } else {
                Standing::Contested
            };
        }
    }
    if p.generation < t.generation {
        Standing::Older
    } else {
        Standing::Unrecognised
    }
}

/// The family `p` names, its tokens and where `p` stands among them, as of `now`. `None` when
/// the family is unknown or was created before the restore epoch.
///
/// Applies no other check: whether the family is revoked or expired, whether its user is
/// active and whether its session is live are the caller's checks (expiry and revocation, the member's state, the session).
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
pub fn find(
    tx: &Transaction,
    p: &Presented,
    now: i64,
    restore_epoch: Option<i64>,
) -> Result<Option<RefreshRow>, StoreError> {
    let fid = family_text(&p.family);
    let raw = tx
        .query_row(
            "SELECT public_gid, client_id, user_id, session_hash, credential_id, offline, scope, \
             idle_expires_at, absolute_expires_at, revoked_at IS NOT NULL FROM families \
             WHERE family_id = ?1 AND (?2 IS NULL OR created_at >= ?2)",
            params![fid, restore_epoch],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?,
                    (r.get::<_, i64>(7)?, r.get::<_, i64>(8)?),
                    r.get::<_, bool>(9)?,
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    let Some((gid, cid, user, session, credential_row, offline, scope, life, revoked)) = raw else {
        return Ok(None);
    };
    let tokens = tokens(tx, &fid)?;
    Ok(Some(RefreshRow {
        family: p.family,
        public_gid: ulid("families", &fid, &gid)?,
        client_id: client(&fid, &cid)?,
        user_id: user_id("families", &fid, &user)?,
        session_hash: hash32("families", &fid, &session)?,
        credential_row,
        offline: flag("families", &fid, offline)?,
        scope,
        idle_expires_at: life.0,
        absolute_expires_at: life.1,
        revoked,
        token_hash: p.token_hash,
        standing: standing(&tokens, p, now),
        tokens,
    }))
}

/// A committed rotation, enough to put the family's tokens back as they were.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    pub family: FamilyKey,
    pub before: Tokens,
    /// The new token's hash.
    pub after: [u8; 32],
    /// Whether the rotation was a retry's (it added a sibling).
    pub retry: bool,
}

/// Rotates `row`'s family to the token `new` of generation [`RefreshRow::next_generation`],
/// conditionally on its tokens being still as `row` read them. From a current token the
/// family moves to the next generation: the presented token becomes the previous one and
/// every other row goes. From a retry `new` joins the current token as its sibling in the
/// same generation. For an offline family it moves the idle expiry to
/// `offline_idle_until`. Returns `None`, having written nothing, when the tokens changed
/// since (a concurrent use won).
///
/// # Errors
/// `Sqlite` on failure; `Refused` (the transaction rolls back) for a standing that can't
/// rotate, or if `offline_idle_until` is given for a family that is not offline.
pub fn rotate(
    tx: &Transaction,
    row: &RefreshRow,
    new: &[u8; 32],
    now: i64,
    offline_idle_until: Option<i64>,
) -> Result<Option<Rotation>, StoreError> {
    let Some(next) = row.next_generation() else {
        return Err(StoreError::Refused(NbmError::invalid(
            "Only a current token, or the previous one as a retry, rotates.",
            "Report this: the service tried to rotate a token that can't rotate.",
        )));
    };
    let fid = family_text(&row.family);
    let t = &row.tokens;
    let g = i64::from(t.generation);
    let retry = row.standing == Standing::Retry;
    let (taken, parent) = if retry {
        (
            unchanged_sole_current(tx, &fid, t)?,
            t.previous.map(|(h, _)| h),
        )
    } else {
        let marked = tx
            .execute(
                "UPDATE refresh_tokens SET used_at = ?1, parent_hash = NULL \
                 WHERE family_id = ?2 AND token_hash = ?3 AND used_at IS NULL AND created_at = ?4",
                params![now, fid, row.token_hash.as_slice(), g],
            )
            .map_err(|e| sql(tx, e))?;
        if marked == 1 {
            tx.execute(
                "DELETE FROM refresh_tokens WHERE family_id = ?1 AND token_hash != ?2",
                params![fid, row.token_hash.as_slice()],
            )
            .map_err(|e| sql(tx, e))?;
        }
        (marked == 1, Some(row.token_hash))
    };
    if !taken {
        return Ok(None);
    }
    insert_token(tx, &fid, new, parent.as_ref(), None, i64::from(next))?;
    if let Some(idle) = offline_idle_until {
        let moved = tx
            .execute(
                "UPDATE families SET idle_expires_at = ?1 WHERE family_id = ?2 AND offline = 1",
                params![idle, fid],
            )
            .map_err(|e| sql(tx, e))?;
        if moved != 1 {
            return Err(StoreError::Refused(NbmError::invalid(
                "Only an offline token family has its own idle expiry.",
                "Report this: the service tried to extend a session-bound token family.",
            )));
        }
    }
    Ok(Some(Rotation {
        family: row.family,
        before: *t,
        after: *new,
        retry,
    }))
}

/// Whether the family still holds `t.current` as its only unused token, at `t`'s generation.
fn unchanged_sole_current(tx: &Transaction, fid: &str, t: &Tokens) -> Result<bool, StoreError> {
    let mut st = tx
        .prepare("SELECT token_hash, created_at FROM refresh_tokens WHERE family_id = ?1 AND used_at IS NULL")
        .map_err(|e| sql(tx, e))?;
    let unused = st
        .query_map([fid], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
        })
        .map_err(|e| sql(tx, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| sql(tx, e))?;
    Ok(unused == [(t.current.to_vec(), i64::from(t.generation))])
}

fn insert_token(
    tx: &Transaction,
    fid: &str,
    hash: &[u8; 32],
    parent: Option<&[u8; 32]>,
    used_at: Option<i64>,
    generation: i64,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO refresh_tokens (token_hash, family_id, parent_hash, used_at, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            hash.as_slice(),
            fid,
            parent.map(<[u8; 32]>::as_slice),
            used_at,
            generation
        ],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

/// The first token of a new family (generation 0, no parent).
pub(crate) fn insert_first(tx: &Transaction, fid: &str, hash: &[u8; 32]) -> Result<(), StoreError> {
    insert_token(tx, fid, hash, None, None, 0)
}

/// What [`undo_rotation`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undo {
    /// The undelivered token is gone and the family's tokens are as before the rotation, or,
    /// when a retry's token was delivered beside it, as that delivery left them.
    Undone,
    /// Nothing to undo: the undelivered token no longer exists (a sibling rotated past it),
    /// or the family is revoked.
    Gone,
    /// The undelivered token was rotated from, or undoing it would drop a token already handed
    /// out (see [`undo_rotation`]), so it can't be undone: the family must end.
    Stuck,
}

/// Undoes a committed rotation whose token was never delivered. When another token of the
/// same generation stands beside it, only the undelivered row goes. Otherwise the family's
/// tokens go back to how they were before the rotation; for a retry's rotation whose
/// sibling was itself undone, that is the presented token as the current one.
///
/// When a rotation and a retry of the same token both go undelivered, the order of their undos
/// matters: the retry's undo first puts back every row the rotation removed; the rotation's
/// undo first leaves the retry's token, and the retry's undo then puts back only the presented
/// token, so the previous token is gone. Each record holds only its own `before`, and a family
/// holds no more rows than [`tokens`] accepts. A rotation whose `before` held the other token
/// of its generation is [`Undo::Stuck`] when a retry's token stands beside its own: that token
/// could not come back, and a family never silently drops a token it handed out.
///
/// # Errors
/// `Sqlite` on failure.
pub fn undo_rotation(tx: &Transaction, r: &Rotation) -> Result<Undo, StoreError> {
    let fid = family_text(&r.family);
    let live: bool = tx
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM families WHERE family_id = ?1 AND revoked_at IS NULL)",
            [&fid],
            |row| row.get(0),
        )
        .map_err(|e| sql(tx, e))?;
    let after: Option<(Option<i64>, i64)> = tx
        .query_row(
            "SELECT used_at, created_at FROM refresh_tokens WHERE token_hash = ?1 AND family_id = ?2",
            params![r.after.as_slice(), fid],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    let generation = match after {
        _ if !live => return Ok(Undo::Gone),
        None => return Ok(Undo::Gone),
        Some((Some(_), _)) => return Ok(Undo::Stuck),
        Some((None, g)) => g,
    };
    let beside: bool = tx
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM refresh_tokens WHERE family_id = ?1 AND token_hash != ?2 \
               AND used_at IS NULL AND created_at = ?3)",
            params![fid, r.after.as_slice(), generation],
            |row| row.get(0),
        )
        .map_err(|e| sql(tx, e))?;
    // A rotation that shed the other token of its generation, with a retry's token beside
    // its own: undoing only its row would leave the retry's undo nothing to restore that
    // token from, so the family ends instead.
    if beside && !r.retry && r.before.sibling.is_some() {
        return Ok(Undo::Stuck);
    }
    if beside {
        tx.execute(
            "DELETE FROM refresh_tokens WHERE family_id = ?1 AND token_hash = ?2",
            params![fid, r.after.as_slice()],
        )
        .map_err(|e| sql(tx, e))?;
        return Ok(Undo::Undone);
    }
    tx.execute("DELETE FROM refresh_tokens WHERE family_id = ?1", [&fid])
        .map_err(|e| sql(tx, e))?;
    let b = &r.before;
    let g = i64::from(b.generation);
    match (r.retry, b.previous) {
        (true, Some((presented, _))) => {
            insert_token(tx, &fid, &presented, None, None, g.saturating_sub(1))?;
        }
        (true, None) => {
            return Err(tampered(
                "refresh_tokens",
                &fid,
                "a retry's rotation has no previous token to undo to",
            ))
        }
        (false, _) => {
            let prev = b.previous.map(|(h, _)| h);
            insert_token(tx, &fid, &b.current, prev.as_ref(), None, g)?;
            if let Some(s) = b.sibling {
                insert_token(tx, &fid, &s, prev.as_ref(), None, g)?;
            }
            if let Some((hash, rotated_at)) = b.previous {
                insert_token(tx, &fid, &hash, None, Some(rotated_at), g.saturating_sub(1))?;
            }
        }
    }
    Ok(Undo::Undone)
}

/// Whether credential row `row` still exists and belongs to `user`.
///
/// # Errors
/// `Sqlite` on failure.
pub fn credential_alive(tx: &Transaction, user: &UserId, row: i64) -> Result<bool, StoreError> {
    tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM credentials WHERE id = ?1 AND user_id = ?2)",
        params![row, user.to_string()],
        |r| r.get(0),
    )
    .map_err(|e| sql(tx, e))
}

/// The public sid, `auth_time` and `amr` of the session behind `session_hash`, whether or not
/// it has ended (a family outlives its session).
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the sid does not parse.
pub fn session_origin(
    tx: &Transaction,
    session_hash: &[u8; 32],
) -> Result<Option<SessionOrigin>, StoreError> {
    let raw = tx
        .query_row(
            "SELECT public_sid, auth_time, amr FROM sessions WHERE session_hash = ?1",
            [session_hash.as_slice()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    raw.map(|(sid, auth_time, amr)| {
        Ok(SessionOrigin {
            public_sid: ulid("sessions", &sid, &sid)?,
            auth_time,
            amr,
        })
    })
    .transpose()
}

/// The family `gid` if it is live: not revoked, created at or after the restore epoch, and,
/// if offline, before both its idle and absolute expiry. A session-bound family's liveness
/// beyond this is its session's (`sessions::live`).
///
/// Checks neither the user's state nor the session: the caller must check that the user is
/// active and, for a session-bound family, that `sessions::live` finds its session.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn live_family(
    tx: &Transaction,
    gid: &Ulid,
    now: i64,
    restore_epoch: Option<i64>,
) -> Result<Option<LiveFamily>, StoreError> {
    let gid = gid.to_string();
    let raw = tx
        .query_row(
            "SELECT client_id, user_id, session_hash, offline, credential_id FROM families \
             WHERE public_gid = ?1 AND revoked_at IS NULL \
             AND (?3 IS NULL OR created_at >= ?3) \
             AND (offline = 0 OR (?2 < idle_expires_at AND ?2 < absolute_expires_at))",
            params![gid, now, restore_epoch],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    raw.map(|(cid, user, session, offline, credential_row)| {
        Ok(LiveFamily {
            client_id: client(&gid, &cid)?,
            user_id: user_id("families", &gid, &user)?,
            session_hash: hash32("families", &gid, &session)?,
            offline: flag("families", &gid, offline)?,
            credential_row,
        })
    })
    .transpose()
}
