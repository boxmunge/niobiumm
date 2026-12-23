//! Staged journal events (spec §4.2, §4.3). `front` never writes a journal: it stages each
//! event in the store transaction that makes the change, and `admin` journals it later.
//! [`staged_write`] is the only way `front` stages one.
use crate::log::{Level, Line};
use crate::realm_ctx::RealmCtx;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nbm_store::witness::{intent_op, journal_full, space_low, FLUSH_INTENT_OP};
use nbm_store::{outbox, StoreError};
use nbm_types::{
    canonical_json, ClientId, ErrorCode, InviteId, NbmError, RealmId, RoleName, Ulid, UserId,
};
use rusqlite::Transaction;
use serde_json::{Map, Value};
use std::path::Path;

/// WebAuthn credential ids are 1-1023 bytes; base64url without padding is at most 1364
/// characters, and a length of 1 mod 4 never occurs.
pub const MAX_CREDENTIAL_ID_CHARS: usize = 1364;

/// A WebAuthn credential id, base64url without padding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CredentialId(String);

impl CredentialId {
    /// # Errors
    /// `invalid_value` unless `s` is the canonical base64url, without padding, of 1 to 1023
    /// bytes.
    pub fn parse(s: &str) -> Result<Self, NbmError> {
        // Canonical only: admin refuses a staged id that doesn't decode back to its bytes.
        let ok = (1..=MAX_CREDENTIAL_ID_CHARS).contains(&s.len())
            && URL_SAFE_NO_PAD
                .decode(s)
                .is_ok_and(|b| (1..=1023).contains(&b.len()));
        if !ok {
            return Err(NbmError::invalid(
                "A credential id must be 1 to 1364 base64url characters without padding",
                "Pass the credential id exactly as the authenticator returned it.",
            ));
        }
        Ok(Self(s.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a refresh-token family was revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevokeReason {
    /// A refresh token was presented again after it was used.
    Reuse,
    /// The client revoked the token.
    Revoked,
    /// The token was presented by a client other than the one it was issued to.
    ClientMismatch,
    /// A member was disabled.
    UserDisabled,
    /// A member was reinvited.
    UserReinvited,
    /// The passkey whose session created the family no longer exists.
    CredentialRemoved,
}

impl RevokeReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RevokeReason::Reuse => "reuse",
            RevokeReason::Revoked => "revoked",
            RevokeReason::ClientMismatch => "client_mismatch",
            RevokeReason::UserDisabled => "user_disabled",
            RevokeReason::UserReinvited => "user_reinvited",
            RevokeReason::CredentialRemoved => "credential_removed",
        }
    }
}

/// Who `front` claims made the change. `admin` keeps the claim only as `details.claimed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimedActor {
    User(UserId),
    Client(ClientId),
    /// `front`'s own housekeeping.
    System,
}

/// Exactly the events `front` may stage, each with its subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontEvent {
    UserCreated {
        user_id: UserId,
    },
    UserDisabled {
        user_id: UserId,
    },
    UserEnabled {
        user_id: UserId,
    },
    UserReinvited {
        user_id: UserId,
    },
    CredentialAdded {
        user_id: UserId,
        credential_id: CredentialId,
    },
    CredentialRemoved {
        user_id: UserId,
        credential_id: CredentialId,
    },
    RoleAssigned {
        user_id: UserId,
        role: RoleName,
    },
    RoleUnassigned {
        user_id: UserId,
        role: RoleName,
    },
    RealmAdminGranted {
        user_id: UserId,
    },
    RealmAdminRevoked {
        user_id: UserId,
    },
    SessionEnded {
        user_id: UserId,
        sid: Ulid,
    },
    SignoutEverywhere {
        user_id: UserId,
    },
    FamilyRevoked {
        gid: Ulid,
        reason: RevokeReason,
    },
    JtiDenied {
        jti: Ulid,
    },
    InviteVoided {
        invite_id: InviteId,
    },
}

fn subject<const N: usize>(fields: [(&str, String); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_owned(), Value::String(v)))
            .collect::<Map<_, _>>(),
    )
}

impl FrontEvent {
    /// The event's journal name.
    #[must_use]
    pub fn name(&self) -> &'static str {
        use FrontEvent::*;
        match self {
            UserCreated { .. } => "user.created",
            UserDisabled { .. } => "user.disabled",
            UserEnabled { .. } => "user.enabled",
            UserReinvited { .. } => "user.reinvited",
            CredentialAdded { .. } => "credential.added",
            CredentialRemoved { .. } => "credential.removed",
            RoleAssigned { .. } => "role.assigned",
            RoleUnassigned { .. } => "role.unassigned",
            RealmAdminGranted { .. } => "realm_admin.granted",
            RealmAdminRevoked { .. } => "realm_admin.revoked",
            SessionEnded { .. } => "session.ended",
            SignoutEverywhere { .. } => "signout.everywhere",
            FamilyRevoked { .. } => "family.revoked",
            JtiDenied { .. } => "jti.denied",
            InviteVoided { .. } => "invite.voided",
        }
    }

    /// Whether the event records a change that grants access (spec §4.2). Only these are
    /// ever refused for the journal's sake; a change that removes access is always staged.
    #[must_use]
    pub fn grants_access(&self) -> bool {
        use FrontEvent::*;
        matches!(
            self,
            UserCreated { .. }
                | UserEnabled { .. }
                | CredentialAdded { .. }
                | RoleAssigned { .. }
                | RealmAdminGranted { .. }
        )
    }

    fn subject(&self) -> Value {
        use FrontEvent::*;
        match self {
            UserCreated { user_id }
            | UserDisabled { user_id }
            | UserEnabled { user_id }
            | UserReinvited { user_id }
            | RealmAdminGranted { user_id }
            | RealmAdminRevoked { user_id }
            | SignoutEverywhere { user_id } => subject([("user_id", user_id.to_string())]),
            CredentialAdded {
                user_id,
                credential_id,
            }
            | CredentialRemoved {
                user_id,
                credential_id,
            } => subject([
                ("user_id", user_id.to_string()),
                ("credential_id", credential_id.as_str().to_owned()),
            ]),
            RoleAssigned { user_id, role } | RoleUnassigned { user_id, role } => subject([
                ("user_id", user_id.to_string()),
                ("role", role.as_str().to_owned()),
            ]),
            SessionEnded { user_id, sid } => {
                subject([("user_id", user_id.to_string()), ("sid", sid.to_string())])
            }
            FamilyRevoked { gid, reason } => subject([
                ("gid", gid.to_string()),
                ("reason", reason.as_str().to_owned()),
            ]),
            JtiDenied { jti } => subject([("jti", jti.to_string())]),
            InviteVoided { invite_id } => subject([("invite_id", invite_id.to_string())]),
        }
    }
}

impl ClaimedActor {
    fn to_value(&self) -> Value {
        let (kind, id) = match self {
            ClaimedActor::User(u) => ("user", Some(u.to_string())),
            ClaimedActor::Client(c) => ("client", Some(c.to_string())),
            ClaimedActor::System => ("system", None),
        };
        let mut m = Map::new();
        m.insert("kind".to_owned(), Value::String(kind.to_owned()));
        if let Some(id) = id {
            m.insert("id".to_owned(), Value::String(id));
        }
        Value::Object(m)
    }
}

/// One event to stage, with the actor `front` claims for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staged {
    pub event: FrontEvent,
    pub actor: ClaimedActor,
}

impl Staged {
    /// The `journal_outbox` row: canonical JSON `{event, subject, claimed_at, claimed_actor}`.
    #[must_use]
    pub fn to_row(&self, claimed_at: i64) -> Vec<u8> {
        let mut m = Map::new();
        m.insert(
            "event".to_owned(),
            Value::String(self.event.name().to_owned()),
        );
        m.insert("subject".to_owned(), self.event.subject());
        m.insert("claimed_at".to_owned(), Value::from(claimed_at));
        m.insert("claimed_actor".to_owned(), self.actor.to_value());
        canonical_json(&Value::Object(m))
    }
}

/// The most rows the outbox may hold before a change that grants access is refused: `admin`
/// journals the backlog first. Far above what any single request stages.
pub const GRANT_BACKLOG_CAP: usize = 2048;

/// Why the realm's journal is not taking growth just now, or `None` when it is: `admin` has
/// marked the journal's filesystem low on space, or the realm's journal over its quota, or the
/// outbox holds [`GRANT_BACKLOG_CAP`] rows or more.
///
/// # Errors
/// A witness or store read that fails.
pub(crate) fn journal_held(
    tx: &Transaction,
    witness_dir: &Path,
    realm_id: &RealmId,
) -> Result<Option<&'static str>, StoreError> {
    Ok(if space_low(witness_dir).map_err(StoreError::Witness)? {
        Some("the journal's filesystem is low on free space")
    } else if journal_full(witness_dir, realm_id).map_err(StoreError::Witness)? {
        Some("the realm's journal is over its quota")
    } else if outbox::at_least(tx, GRANT_BACKLOG_CAP)? {
        Some("too many changes are waiting to be journaled")
    } else {
        None
    })
}

/// Refuses, inside the transaction, a change that grants access while the journal is held
/// ([`journal_held`]). The whole change rolls back.
fn refuse_grant_while_held(
    tx: &Transaction,
    witness_dir: &Path,
    realm_id: &RealmId,
) -> Result<(), StoreError> {
    let Some(why) = journal_held(tx, witness_dir, realm_id)? else {
        return Ok(());
    };
    Err(StoreError::Refused(NbmError::new(
        ErrorCode::RealmNotReady,
        None,
        format!("realm {realm_id}: changes that grant access are paused: {why}"),
        "Retry later. Changes that remove access still go through; health shows the realm's journal warnings.",
    )))
}

/// How long a grant waits, inside its transaction, for an admin operation's record to clear
/// before it is refused. An uninterrupted op removes its record within milliseconds of its
/// store commit (or, for a key change, of making its keys), so only an op that was really
/// interrupted outlasts this.
const ADMIN_BUSY_WAIT: std::time::Duration = std::time::Duration::from_millis(1000);
const ADMIN_BUSY_POLL: std::time::Duration = std::time::Duration::from_millis(20);

/// Refuses, inside the transaction, a change that grants access while an admin operation on
/// the realm is unfinished (its intent record names anything but a plain flush) and stays so
/// for [`ADMIN_BUSY_WAIT`]: until it is finished, the store may not yet show what it removes,
/// such as an invite it voids. `admin` writes an intent while holding the store's write lock
/// and needs no store lock to remove it after its commit, so waiting here can't race or
/// block it. A record that can't be read refuses too. The whole change rolls back.
fn refuse_grant_while_admin_busy(witness_dir: &Path, realm_id: &RealmId) -> Result<(), StoreError> {
    let deadline = std::time::Instant::now().checked_add(ADMIN_BUSY_WAIT);
    loop {
        let why = match intent_op(witness_dir, realm_id) {
            Ok(None) => return Ok(()),
            Ok(Some(op)) if op == FLUSH_INTENT_OP => return Ok(()),
            Ok(Some(op)) => format!("an admin operation ({op}) is unfinished"),
            Err(e) => format!("an admin operation record can't be read ({e})"),
        };
        if deadline.is_none_or(|d| std::time::Instant::now() >= d) {
            return Err(StoreError::Refused(NbmError::new(
                ErrorCode::RealmNotReady,
                None,
                format!("realm {realm_id}: changes that grant access are paused: {why}"),
                "Retry shortly. Admin finishes the operation on its next start or its next tick (within 10 minutes); health shows intent_open.",
            )));
        }
        std::thread::sleep(ADMIN_BUSY_POLL);
    }
}

/// Runs `f` and stages `events` in one `BEGIN IMMEDIATE` transaction on the realm's store,
/// then touches `data/outbox-pending/<realm_id>` so `admin` flushes soon. The touch runs on the
/// store's pool thread right after the commit, so it happens even if the caller stops waiting.
///
/// The change and its events commit together or not at all. A marker that cannot be touched
/// after the commit is logged (`marker_touch_failed`) and the call still succeeds: the rows are
/// committed, and `admin` flushes on every tick anyway.
///
/// # Errors
/// `internal` for an empty `events` (a change with nothing to journal uses
/// `RealmStore::write`); `realm_not_ready`; a store error from `f` or from staging, logged.
pub async fn staged_write<T: Send + 'static>(
    realm: &RealmCtx,
    f: impl FnOnce(&Transaction) -> Result<T, StoreError> + Send + 'static,
    events: Vec<Staged>,
) -> Result<T, NbmError> {
    if events.is_empty() {
        return Err(NbmError::new(
            ErrorCode::Internal,
            None,
            "staged_write was called with no events",
            "use RealmStore::write for a change that journals nothing",
        ));
    }
    staged_write_with(realm, move |tx| Ok((f(tx)?, events))).await
}

/// Like [`staged_write`], but `f` returns the events along with its result, so a change that
/// decides inside the transaction whether anything is journaled can say so. The marker is
/// touched only when the returned events are non-empty.
///
/// # Errors
/// `realm_not_ready`; a store error from `f` or from staging, logged.
pub async fn staged_write_with<T: Send + 'static>(
    realm: &RealmCtx,
    f: impl FnOnce(&Transaction) -> Result<(T, Vec<Staged>), StoreError> + Send + 'static,
) -> Result<T, NbmError> {
    let claimed_at = realm.clock.now();
    let (witness_dir, realm_id) = (realm.store.witness_dir(), realm.realm_id);
    let (logger, slug) = (realm.logger.clone(), realm.slug.clone());
    let revision = realm.config.realm.revision;
    realm
        .store
        .write_staged(
            move |tx| {
                let (out, events) = f(tx)?;
                if events.iter().any(|e| e.event.grants_access()) {
                    // What it grants was decided from the request's configuration.
                    nbm_store::config_copy::require(tx, revision)?;
                    refuse_grant_while_admin_busy(&witness_dir, &realm_id)?;
                    refuse_grant_while_held(tx, &witness_dir, &realm_id)?;
                }
                for event in &events {
                    outbox::stage(tx, &event.to_row(claimed_at))?;
                }
                Ok((out, !events.is_empty()))
            },
            move |marker, e| {
                logger.emit_coalesced(
                    &format!("marker_touch_failed {realm_id}"),
                    Line::new(
                        Level::Error,
                        "marker_touch_failed",
                        format!(
                            "realm {realm_id}: staged events are committed but the marker {} could not be touched: {e}; admin flushes them on its next tick",
                            marker.display()
                        ),
                    )
                    .realm(&slug),
                );
            },
        )
        .await
}

#[cfg(test)]
#[path = "stage_tests.rs"]
mod tests;
