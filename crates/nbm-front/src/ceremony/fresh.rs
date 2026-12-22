//! The new session a finished ceremony opens, and the browser's previous session it replaces:
//! everything decided before the finish transaction (the cookie, the lifetimes) and the part
//! that runs inside it.
use crate::ceremony::engine::{self, Origin};
use crate::ceremony::rp;
use crate::realm_ctx::RealmCtx;
use crate::session::{self, cookie};
use crate::stage::{ClaimedActor, FrontEvent, Staged};
use axum::http::HeaderMap;
use nbm_store::audit::AuditEntry;
use nbm_store::sessions::{self, EndReason, EndScope, NewSession};
use nbm_store::StoreError;
use nbm_types::{NbmError, Ulid, UserId};
use rusqlite::Transaction;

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
            absolute,
            superseded,
        })
    }

    /// Ends the presented session (reason `superseded`), then opens this one for `user`.
    /// Returns the `session.ended` events and audit records of what it ended. Each event is
    /// about the ended session's own user alone, who is also its claimed actor.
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
        if let Some((previous, hash)) = &self.superseded {
            let reason = EndReason::Superseded;
            let ended = sessions::end(tx, EndScope::Session(hash), reason, now)?;
            for sid in ended.sids {
                audit.push(origin.session_ended(*previous, &sid, reason));
                events.push(Staged {
                    event: FrontEvent::SessionEnded {
                        user_id: *previous,
                        sid,
                    },
                    actor: ClaimedActor::User(*previous),
                });
            }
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
