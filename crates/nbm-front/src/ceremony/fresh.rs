//! The new session a finished ceremony opens, and the browser's previous session it replaces:
//! everything decided before the finish transaction (the cookie, the lifetimes) and the part
//! that runs inside it.
use crate::ceremony::engine::{self, Origin};
use crate::ceremony::rp;
use crate::log::{Level, Line, Logger};
use crate::realm_ctx::RealmCtx;
use crate::session::{self, cookie};
use crate::stage::{ClaimedActor, FrontEvent, Staged};
use axum::http::HeaderMap;
use nbm_store::audit::AuditEntry;
use nbm_store::sessions::{self, EndReason, EndScope, NewSession};
use nbm_store::StoreError;
use nbm_types::{NbmError, RealmId, RealmSlug, Ulid, UserId};
use rusqlite::Transaction;

/// The most live sessions one member holds. Opening one more ends the oldest (reason
/// `superseded`), so what a member holds, and what ending it all costs, stays bounded
/// however often they sign in.
pub const MAX_LIVE_SESSIONS_PER_MEMBER: usize = 64;

/// The most older sessions one sign-in ends, so its transaction stays small even for a
/// member who held more than the limit before it applied; later sign-ins end the rest.
const MAX_ENDED_PER_OPEN: i64 = 16;

fn seconds(v: u64) -> Result<i64, NbmError> {
    i64::try_from(v).map_err(|_| rp::internal("a session lifetime does not fit a timestamp".into()))
}

/// A session about to be opened.
pub struct Fresh {
    /// The new session's cookie value.
    pub cookie: String,
    /// The new session's absolute lifetime in seconds, also the cookie's `Max-Age`.
    pub absolute: i64,
    hash: [u8; 32],
    public_sid: Ulid,
    idle: i64,
    /// The live session this browser presented: its user and cookie hash.
    superseded: Option<(UserId, [u8; 32])>,
    logger: Logger,
    realm_id: RealmId,
    slug: RealmSlug,
}

impl Fresh {
    /// Draws the cookie and id and looks up the session the browser presents.
    ///
    /// # Errors
    /// No randomness, a lifetime out of range, or a store failure.
    pub async fn gather(realm: &RealmCtx, headers: &HeaderMap) -> Result<Self, NbmError> {
        let cookie_value = cookie::new_secret()?;
        let public_sid = engine::random_ulid()?;
        let idle = seconds(realm.config.realm.idle_seconds)?;
        let absolute = seconds(realm.config.realm.absolute_seconds)?;
        let superseded = session::current(realm, headers)
            .await?
            .map(|s| (s.user_id, s.hash));
        Ok(Self {
            hash: cookie::hash(&cookie_value),
            cookie: cookie_value,
            public_sid,
            idle,
            logger: realm.logger.clone(),
            realm_id: realm.realm_id,
            slug: realm.slug.clone(),
            absolute,
            superseded,
        })
    }

    /// Ends the presented session and, past [`MAX_LIVE_SESSIONS_PER_MEMBER`], `user`'s oldest
    /// live sessions (reason `superseded`), then opens this one for `user`. Returns the
    /// `session.ended` events and audit records of what it ended. Each event is about the
    /// ended session's own user alone, who is also its claimed actor.
    ///
    /// # Errors
    /// A store error.
    pub(crate) fn open(
        &self,
        tx: &Transaction,
        origin: &Origin,
        user: UserId,
        credential_row: i64,
        backup_eligible: bool,
    ) -> Result<(Vec<Staged>, Vec<AuditEntry>), StoreError> {
        let now = origin.at;
        let (mut events, mut audit) = (Vec::new(), Vec::new());
        let mut supersede = |owner: UserId, hash: &[u8; 32]| -> Result<(), StoreError> {
            let reason = EndReason::Superseded;
            let ended = sessions::end(tx, EndScope::Session(hash), reason, now)?;
            for sid in ended.sids {
                audit.push(origin.session_ended(owner, &sid, reason));
                events.push(Staged {
                    event: FrontEvent::SessionEnded {
                        user_id: owner,
                        sid,
                    },
                    actor: ClaimedActor::User(owner),
                });
            }
            Ok(())
        };
        if let Some((previous, hash)) = &self.superseded {
            supersede(*previous, hash)?;
        }
        let past_limit = oldest_past_limit(tx, &user, now)?;
        for hash in &past_limit {
            supersede(user, hash)?;
        }
        if !past_limit.is_empty() {
            // A shared or automated account signing in from many places ends its own oldest
            // sessions; the line says why they stopped working.
            self.logger.emit_coalesced(
                &format!("session_limit_reached {}", self.realm_id),
                Line::new(
                    Level::Info,
                    "session_limit_reached",
                    format!(
                        "member {user} holds {MAX_LIVE_SESSIONS_PER_MEMBER} live sessions; a new sign-in ends their oldest ({} ended)",
                        past_limit.len()
                    ),
                )
                .realm(&self.slug),
            );
        }
        sessions::create(
            tx,
            &NewSession {
                hash: self.hash,
                public_sid: self.public_sid,
                user_id: user,
                now,
                idle_seconds: self.idle,
                absolute_seconds: self.absolute,
                credential_row,
                amr: sessions::amr_for(backup_eligible),
            },
        )?;
        Ok((events, audit))
    }
}

/// The hashes of `user`'s oldest live sessions (not ended, neither expiry passed, passkey
/// still there: the sessions that still work) beyond the newest
/// `MAX_LIVE_SESSIONS_PER_MEMBER - 1`, at most [`MAX_ENDED_PER_OPEN`] of them: the ones to
/// end before one more opens.
fn oldest_past_limit(
    tx: &Transaction,
    user: &UserId,
    now: i64,
) -> Result<Vec<[u8; 32]>, StoreError> {
    let sq = |e| StoreError::Sqlite {
        path: tx.path().map(std::path::PathBuf::from).unwrap_or_default(),
        source: e,
    };
    let keep = i64::try_from(MAX_LIVE_SESSIONS_PER_MEMBER.saturating_sub(1))
        .map_err(|_| StoreError::Tampered("session limit".into()))?;
    let mut stmt = tx
        .prepare(
            "SELECT s.session_hash FROM sessions s WHERE s.user_id = ?1 AND s.ended_at IS NULL \
             AND ?2 < s.idle_expires_at AND ?2 < s.absolute_expires_at \
             AND EXISTS (SELECT 1 FROM credentials c \
                         WHERE c.id = s.credential_id AND c.user_id = s.user_id) \
             ORDER BY s.created_at DESC, s.public_sid DESC LIMIT ?3 OFFSET ?4",
        )
        .map_err(sq)?;
    let rows = stmt
        .query_map(
            rusqlite::params![user.to_string(), now, MAX_ENDED_PER_OPEN, keep],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .map_err(sq)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(sq)?;
    rows.into_iter()
        .map(|h| {
            <[u8; 32]>::try_from(h.as_slice())
                .map_err(|_| StoreError::Tampered("a session hash is not 32 bytes".into()))
        })
        .collect()
}

#[cfg(test)]
#[path = "fresh_tests.rs"]
mod tests;
