//! Staged journal events (spec §4.2, §4.3). `front` never writes a journal: it stages each
//! event in the store transaction that makes the change, and `admin` journals it later.
//! [`staged_write`] is the only way `front` stages one.
use crate::log::{Level, Line};
use crate::realm_ctx::RealmCtx;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nbm_store::config::RoleState;
use nbm_store::witness::{intent_op, journal_full, space_low, FLUSH_INTENT_OP};
use nbm_store::{outbox, RealmConfig, StoreError};
use nbm_types::{
    canonical_json, ClientId, ErrorCode, InviteId, NbmError, RealmId, RoleName, Ulid, UserId,
};
use rusqlite::Transaction;
use serde_json::{Map, Value};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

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
        /// The app client whose enrolment grants the role, if one does: the grant is judged
        /// again against that client's `enrolment.roles` when the configuration moved. Not
        /// journaled.
        enrolment: Option<ClientId>,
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
            RoleAssigned { user_id, role, .. } | RoleUnassigned { user_id, role } => subject([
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

/// Refuses, inside the transaction, a change that grants access while an admin operation on
/// the realm is unfinished (its intent record names anything but a plain flush): until it
/// is finished, the store may not yet show what it removes, such as an invite it voids.
/// `admin` writes an intent while holding the store's write lock, so this check can't race
/// one. A record that can't be read refuses too. The whole change rolls back. A running op's
/// record has been waited for before this ([`crate::admin_busy`]); nothing waits here.
fn refuse_grant_while_admin_busy(witness_dir: &Path, realm_id: &RealmId) -> Result<(), StoreError> {
    let why = match intent_op(witness_dir, realm_id) {
        Ok(None) => return Ok(()),
        Ok(Some(op)) if op == FLUSH_INTENT_OP => return Ok(()),
        Ok(Some(op)) => format!("an admin operation ({op}) is unfinished"),
        Err(e) => format!("an admin operation record can't be read ({e})"),
    };
    Err(StoreError::Refused(NbmError::new(
        ErrorCode::RealmNotReady,
        None,
        format!("realm {realm_id}: changes that grant access are paused: {why}"),
        "Retry shortly. Admin finishes the operation within a minute; health shows intent_open.",
    )))
}

/// Inside the transaction: the grants in `events`, decided under configuration `decided`,
/// still hold under the revision the store has committed. When `admin` committed another
/// revision meanwhile, the grants are judged again, once, against that configuration (read
/// from its file, which must be that revision): what a grant depends on is the auth host
/// (the passkey's relying party) and, for each role it assigns, that role being active and
/// the same role (same creation time), and, for a role an app enrolment grants, that the
/// client may still grant it (its `enrolment.roles` now). A grant that still holds goes
/// through; one that no longer does is refused with the reason. The store's revision can't move while this
/// transaction holds the write lock, so this never loops.
///
/// # Errors
/// `Refused`: `conflict` for a role no longer active, `realm_not_ready` when the file is
/// not the store's revision yet, the auth host changed, or an enrolment no longer grants a
/// role (a retry is judged under the new configuration); a store or read failure.
fn still_granted(
    tx: &Transaction,
    decided: &RealmConfig,
    config_path: &Path,
    realm_id: &RealmId,
    events: &[Staged],
) -> Result<(), StoreError> {
    let current = nbm_store::config_copy::revision(tx)?;
    if current == decided.realm.revision {
        return Ok(());
    }
    let retry = |why: String| {
        StoreError::Refused(NbmError::new(
            ErrorCode::RealmNotReady,
            None,
            format!("realm {realm_id}: {why}"),
            "Retry the request.",
        ))
    };
    let now = nbm_store::read_config(config_path, realm_id).map_err(|e| {
        retry(format!(
            "its configuration revision {current} can't be read yet: {}",
            e.message
        ))
    })?;
    if now.realm.revision != current {
        return Err(retry(format!(
            "its configuration file is at revision {}, the store at {current}",
            now.realm.revision
        )));
    }
    if now.realm.auth_host != decided.realm.auth_host {
        return Err(retry(
            "its auth host changed while this request was in flight".into(),
        ));
    }
    let role = |cfg: &RealmConfig, name: &RoleName| {
        cfg.roles
            .iter()
            .find(|r| r.name == *name)
            .map(|r| (r.state, r.created_at))
    };
    for e in events {
        let FrontEvent::RoleAssigned {
            role: name,
            enrolment,
            ..
        } = &e.event
        else {
            continue;
        };
        if let Some(client) = enrolment {
            let grantable = crate::oidc::enrolment::grantable(&now, *client);
            if !grantable.is_some_and(|g| g.contains(name)) {
                return Err(retry(format!(
                    "the client {client} may no longer grant the role {name} through an enrolment (revision {current})"
                )));
            }
        }
        let after = role(&now, name);
        if after != role(decided, name) || after.is_none_or(|(s, _)| s != RoleState::Active) {
            return Err(StoreError::Refused(NbmError::new(
                ErrorCode::Conflict,
                None,
                format!(
                    "realm {realm_id}: the role {name} is no longer active in the configuration now in force (revision {current})"
                ),
                "Ask the realm's admin which roles exist now.",
            )));
        }
    }
    Ok(())
}

/// Runs `f` and stages `events` in one `BEGIN IMMEDIATE` transaction on the realm's store,
/// then touches `data/outbox-pending/<realm_id>` so `admin` flushes soon. The touch runs on the
/// store's pool thread right after the commit, so it happens even if the caller stops waiting.
///
/// The change and its events commit together or not at all. A marker that cannot be touched
/// after the commit is logged (`marker_touch_failed`) and the call still succeeds: the rows are
/// committed, and `admin` flushes on every tick anyway. When `events` grant access the write
/// first waits for a running admin op, as [`granting_write_with`] does.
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
    let grants = events.iter().any(|e| e.event.grants_access());
    write_with(realm, grants, grants, move |tx| Ok((f(tx)?, events))).await
}

/// Like [`staged_write`], but `f` returns the events along with its result, so a change that
/// decides inside the transaction whether anything is journaled can say so. The marker is
/// touched only when the returned events are non-empty. `f` must grant no access: a change
/// that may uses [`granting_write_with`]. This one never waits for an admin op.
///
/// # Errors
/// `internal` when `f` returns an event that grants access; a store error from `f` or from
/// staging, logged.
pub async fn staged_write_with<T: Send + 'static>(
    realm: &RealmCtx,
    f: impl FnOnce(&Transaction) -> Result<(T, Vec<Staged>), StoreError> + Send + 'static,
) -> Result<T, NbmError> {
    write_with(realm, false, false, f).await
}

/// Like [`staged_write_with`], for a change that may grant access. While the realm's admin
/// record looks like a running op's ([`crate::admin_busy`]), the write waits for it, holding
/// nothing, for at most [`crate::admin_busy::WAIT`] in all: before it starts, and again if
/// admin started another op before the write took the lock (the transaction is then let go
/// before `f` runs). An interrupted op's record, or one still there after the wait, refuses
/// the grants with `realm_not_ready` (retryable); a change that turns out to grant nothing
/// goes through.
///
/// # Errors
/// `realm_not_ready`; a store error from `f` or from staging, logged.
pub async fn granting_write_with<T: Send + 'static>(
    realm: &RealmCtx,
    f: impl FnOnce(&Transaction) -> Result<(T, Vec<Staged>), StoreError> + Send + 'static,
) -> Result<T, NbmError> {
    write_with(realm, true, true, f).await
}

/// Like [`granting_write_with`], but never waits: for a change that refuses itself while any
/// admin op is open (the realm admin page, whose script retries), so its removals go through
/// at once and its grants are refused, not held.
///
/// # Errors
/// `realm_not_ready`; a store error from `f` or from staging, logged.
pub async fn page_write_with<T: Send + 'static>(
    realm: &RealmCtx,
    f: impl FnOnce(&Transaction) -> Result<(T, Vec<Staged>), StoreError> + Send + 'static,
) -> Result<T, NbmError> {
    write_with(realm, true, false, f).await
}

/// `f` waits in its slot until a transaction may run it: one let go for a running admin op
/// leaves it there for the next try.
type Slot<F> = Arc<Mutex<Option<F>>>;

async fn write_with<T: Send + 'static, F>(
    realm: &RealmCtx,
    may_grant: bool,
    waits: bool,
    f: F,
) -> Result<T, NbmError>
where
    F: FnOnce(&Transaction) -> Result<(T, Vec<Staged>), StoreError> + Send + 'static,
{
    let claimed_at = realm.clock.now();
    let (witness_dir, realm_id) = (realm.store.witness_dir(), realm.realm_id);
    // The admin wait leaves the request time for the write itself (`crate::deadline`).
    let deadline = crate::deadline::before_write(crate::admin_busy::WAIT);
    let slot: Slot<F> = Arc::new(Mutex::new(Some(f)));
    loop {
        if waits {
            crate::admin_busy::settle(&witness_dir, &realm_id, deadline).await;
        }
        if let Some(out) = attempt(realm, may_grant, waits, deadline, claimed_at, &slot).await? {
            return Ok(out);
        }
    }
}

/// One transaction. With `waits`, a record that looks like a running op's, before
/// `deadline`, ends the transaction before `f` runs, having written nothing: `None`.
async fn attempt<T: Send + 'static, F>(
    realm: &RealmCtx,
    may_grant: bool,
    waits: bool,
    deadline: Instant,
    claimed_at: i64,
    slot: &Slot<F>,
) -> Result<Option<T>, NbmError>
where
    F: FnOnce(&Transaction) -> Result<(T, Vec<Staged>), StoreError> + Send + 'static,
{
    let (witness_dir, realm_id) = (realm.store.witness_dir(), realm.realm_id);
    let (logger, slug) = (realm.logger.clone(), realm.slug.clone());
    let (decided, config_path) = (Arc::clone(&realm.config), realm.store.config_path());
    let slot = Arc::clone(slot);
    realm
        .store
        .write_staged(
            move |tx| {
                // Admin writes an intent only while it holds this lock, so what this sees
                // holds for the whole transaction.
                if waits
                    && Instant::now() < deadline
                    && crate::admin_busy::record(&witness_dir, &realm_id)
                        == crate::admin_busy::Record::Running
                {
                    return Ok((None, false));
                }
                let f = slot
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .ok_or_else(|| internal("a staged write ran its change twice"))?;
                let (out, events) = f(tx)?;
                if events.iter().any(|e| e.event.grants_access()) {
                    if !may_grant {
                        return Err(internal(
                            "a change that grants access was written with staged_write_with; use granting_write_with",
                        ));
                    }
                    refuse_grant_while_admin_busy(&witness_dir, &realm_id)?;
                    // What it grants was decided from the request's configuration.
                    still_granted(tx, &decided, &config_path, &realm_id, &events)?;
                    refuse_grant_while_held(tx, &witness_dir, &realm_id)?;
                }
                for event in &events {
                    outbox::stage(tx, &event.to_row(claimed_at))?;
                }
                Ok((Some(out), !events.is_empty()))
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

fn internal(what: &str) -> StoreError {
    StoreError::Refused(NbmError::new(
        ErrorCode::Internal,
        None,
        what.to_owned(),
        "report this as a bug",
    ))
}

#[cfg(test)]
#[path = "stage_grant_tests.rs"]
mod grant_tests;
#[cfg(test)]
#[path = "stage_tests.rs"]
mod tests;
