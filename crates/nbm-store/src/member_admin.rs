//! The member changes both the admin socket and `front`'s admin pages make, and the R27
//! guards in front of them: a realm always keeps an active admin, and one who can sign in.
//!
//! Every function takes the caller's transaction. A guarded function does all its reads
//! and checks before its first write, so a refusal (`Ok(Err(_))`) has written nothing and
//! the caller may still commit whatever else it did. The guards read in the same
//! transaction as the change, so another writer can't slip a change in between.
//! Each caller words a [`Refusal`] its own way: the socket in its contract text, the pages
//! from the catalogue.
use crate::error::StoreError;
use crate::members::{
    clear_user_access, credential_ids, delete_credentials, end_session, insert_invite,
    list_members, live_gids, live_sids, other_active_admins, other_signable_admins,
    pending_invite_ids_created_by, pending_invite_ids_for, pending_invites, revoke_family,
    set_state, sql, tampered, user_facts, void_invite, MemberRow, NewInvite, UserFacts, UserState,
};
use nbm_types::{InviteId, RoleName, Ulid, UserId};
use rusqlite::{params, Transaction};
use std::collections::{BTreeMap, BTreeSet};

/// Session `end_reason` and family `revoke_reason` when a member is disabled.
pub const REASON_DISABLED: &str = "user_disabled";
/// Session `end_reason` and family `revoke_reason` when a member is reinvited.
pub const REASON_REINVITED: &str = "user_reinvited";

/// Why a guarded member change was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The realm has no member with that user id.
    NoSuchMember,
    /// The member is the realm's last active admin.
    LastActiveAdmin,
    /// The member is the realm's last active admin who holds a passkey.
    LastSignableAdmin,
    /// The member is disabled (a reinvite needs an enabled member).
    Disabled,
}

/// A store result whose `Ok` is the change's outcome or the refusal that stopped it before
/// it wrote anything.
pub type Guarded<T> = Result<Result<T, Refusal>, StoreError>;

fn facts(tx: &Transaction, user: &UserId) -> Guarded<UserFacts> {
    Ok(user_facts(tx, user)?.ok_or(Refusal::NoSuchMember))
}

/// Refuses with `LastActiveAdmin` when `f` is an active admin and no other is.
fn keeps_an_active_admin(tx: &Transaction, user: &UserId, f: UserFacts) -> Guarded<UserFacts> {
    if f.state == UserState::Active && f.realm_admin && other_active_admins(tx, user)? == 0 {
        return Ok(Err(Refusal::LastActiveAdmin));
    }
    Ok(Ok(f))
}

/// Whether `user` may be disabled: not when they are the realm's last active admin.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
pub fn may_disable(tx: &Transaction, user: &UserId) -> Guarded<UserFacts> {
    match facts(tx, user)? {
        Ok(f) => keeps_an_active_admin(tx, user, f),
        Err(r) => Ok(Err(r)),
    }
}

/// Whether `user`'s admin flag may be revoked: the same rule as [`may_disable`].
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
pub fn may_revoke_admin(tx: &Transaction, user: &UserId) -> Guarded<UserFacts> {
    may_disable(tx, user)
}

/// Whether `user` may be reinvited: not when disabled, and not when they are an admin with
/// a passkey and no other active admin holds one (a reinvite removes every passkey).
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
pub fn may_reinvite(tx: &Transaction, user: &UserId) -> Guarded<UserFacts> {
    let f = match facts(tx, user)? {
        Ok(f) => f,
        Err(r) => return Ok(Err(r)),
    };
    if f.state == UserState::Disabled {
        return Ok(Err(Refusal::Disabled));
    }
    if f.realm_admin && f.passkeys >= 1 && other_signable_admins(tx, user)? == 0 {
        return Ok(Err(Refusal::LastSignableAdmin));
    }
    Ok(Ok(f))
}

/// The holdings of one member: sessions, token families, and the invites bound to them or
/// created by them from the admin page, by public id.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HoldingIds {
    pub sids: Vec<Ulid>,
    pub gids: Vec<Ulid>,
    pub invites: Vec<InviteId>,
}

impl HoldingIds {
    /// Every live holding of `user`: each session not ended, each family not revoked and
    /// each invite bound to or created by them neither consumed nor voided (whatever its
    /// expiry), each in id order.
    ///
    /// # Errors
    /// `Sqlite` on failure; `Tampered` if a stored id does not parse.
    pub fn live(tx: &Transaction, user: &UserId) -> Result<Self, StoreError> {
        Ok(Self {
            sids: live_sids(tx, user)?,
            gids: live_gids(tx, user)?,
            invites: pending_invite_ids_for(tx, user)?,
        })
    }

    /// Ends these sessions and revokes these families with `reason`, then voids these
    /// invites (and drops their ceremonies). Each is a no-op for one already ended.
    ///
    /// # Errors
    /// `Sqlite` on failure.
    pub fn end(&self, tx: &Transaction, reason: &str, now: i64) -> Result<(), StoreError> {
        for sid in &self.sids {
            end_session(tx, &sid.to_string(), reason, now)?;
        }
        for gid in &self.gids {
            revoke_family(tx, &gid.to_string(), reason, now)?;
        }
        for id in &self.invites {
            void_invite(tx, id, now)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sids.is_empty() && self.gids.is_empty() && self.invites.is_empty()
    }
}

/// Ends every live holding of `user` with `reason` and returns what ended.
fn end_live(
    tx: &Transaction,
    user: &UserId,
    reason: &str,
    now: i64,
) -> Result<HoldingIds, StoreError> {
    let held = HoldingIds::live(tx, user)?;
    held.end(tx, reason, now)?;
    Ok(held)
}

/// What a disable did: whether the state flipped (callers record `user.disabled` only
/// then) and which holdings it ended.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Disabled {
    pub changed: bool,
    pub ended: HoldingIds,
}

/// Disables `user`, clears their ceremonies, codes and gate sessions, and ends everything
/// they hold. Disabling a disabled member ends whatever is still live (normally nothing)
/// and leaves the state alone (`changed` is false).
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
pub fn disable(tx: &Transaction, user: &UserId, now: i64) -> Guarded<Disabled> {
    let f = match may_disable(tx, user)? {
        Ok(f) => f,
        Err(r) => return Ok(Err(r)),
    };
    let changed = f.state != UserState::Disabled;
    if changed {
        set_state(tx, user, UserState::Disabled, now)?;
    }
    clear_user_access(tx, user)?;
    let ended = end_live(tx, user, REASON_DISABLED, now)?;
    Ok(Ok(Disabled { changed, ended }))
}

/// Makes `user` active again; nothing they lost comes back. `true` when the state changed.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
pub fn enable(tx: &Transaction, user: &UserId, now: i64) -> Guarded<bool> {
    let f = match facts(tx, user)? {
        Ok(f) => f,
        Err(r) => return Ok(Err(r)),
    };
    if f.state == UserState::Active {
        return Ok(Ok(false));
    }
    set_state(tx, user, UserState::Active, now)?;
    Ok(Ok(true))
}

/// What a reinvite ended and how many passkeys it removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reinvited {
    pub ended: HoldingIds,
    pub passkeys_removed: u64,
}

/// `front`'s reinvite: removes every passkey of `user`, clears their access, ends their
/// holdings (voiding any earlier bound invite) and inserts `invite`, which must be bound to
/// `user`. The admin socket deletes an intent-listed set of passkeys instead.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
///
/// # Panics
/// If `invite` is not bound to `user`: a caller bug, caught before any read or write.
pub fn reinvite(
    tx: &Transaction,
    user: &UserId,
    invite: &NewInvite,
    now: i64,
) -> Guarded<Reinvited> {
    assert!(
        invite.for_user_id.as_ref() == Some(user),
        "reinvite of {user} was handed invite {} bound to {:?}",
        invite.invite_id,
        invite.for_user_id
    );
    if let Err(r) = may_reinvite(tx, user)? {
        return Ok(Err(r));
    }
    let ids = credential_ids(tx, user)?;
    let passkeys_removed = delete_credentials(tx, user, &ids)?;
    clear_user_access(tx, user)?;
    let ended = end_live(tx, user, REASON_REINVITED, now)?;
    insert_invite(tx, invite)?;
    Ok(Ok(Reinvited {
        ended,
        passkeys_removed,
    }))
}

/// The roles a [`set_roles`] call added and removed, each sorted.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RoleChange {
    pub added: Vec<RoleName>,
    pub removed: Vec<RoleName>,
}

impl RoleChange {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

fn held_roles(tx: &Transaction, user: &UserId) -> Result<BTreeSet<RoleName>, StoreError> {
    let id = user.to_string();
    let mut stmt = tx
        .prepare("SELECT role FROM user_roles WHERE user_id = ?1")
        .map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map([&id], |r| r.get::<_, String>(0))
        .map_err(|e| sql(tx, e))?;
    rows.map(|r| {
        let name = r.map_err(|e| sql(tx, e))?;
        RoleName::parse(&name)
            .map_err(|_| tampered("user_roles", &id, "a role name does not parse"))
    })
    .collect()
}

fn touch(tx: &Transaction, user: &UserId, now: i64) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE users SET updated_at = ?1 WHERE user_id = ?2",
        params![now, user.to_string()],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

/// Makes `user`'s roles within `assignable` equal `wanted`; a held role outside
/// `assignable` is kept. Stamps `users.updated_at` when anything changed. `wanted` must be
/// a subset of `assignable` (the caller refuses anything else as `role_invalid`).
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
///
/// # Panics
/// If `wanted` is not a subset of `assignable`: a caller bug, caught before any read.
pub fn set_roles(
    tx: &Transaction,
    user: &UserId,
    wanted: &BTreeSet<RoleName>,
    assignable: &BTreeSet<RoleName>,
    now: i64,
) -> Guarded<RoleChange> {
    assert!(
        wanted.is_subset(assignable),
        "set_roles was handed wanted roles outside the assignable set"
    );
    if let Err(r) = facts(tx, user)? {
        return Ok(Err(r));
    }
    let held = held_roles(tx, user)?;
    let change = RoleChange {
        added: wanted.difference(&held).cloned().collect(),
        removed: held
            .iter()
            .filter(|r| assignable.contains(*r) && !wanted.contains(*r))
            .cloned()
            .collect(),
    };
    if change.is_empty() {
        return Ok(Ok(change));
    }
    let id = user.to_string();
    for r in &change.added {
        tx.execute(
            "INSERT INTO user_roles (user_id, role) VALUES (?1, ?2)",
            params![id, r.as_str()],
        )
        .map_err(|e| sql(tx, e))?;
    }
    for r in &change.removed {
        tx.execute(
            "DELETE FROM user_roles WHERE user_id = ?1 AND role = ?2",
            params![id, r.as_str()],
        )
        .map_err(|e| sql(tx, e))?;
    }
    touch(tx, user, now)?;
    Ok(Ok(change))
}

/// Grants (`on`) or revokes `user`'s realm admin flag; revoking is refused for the last
/// active admin. `true` when the flag changed (then `users.updated_at` is stamped).
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
pub fn set_realm_admin(tx: &Transaction, user: &UserId, on: bool, now: i64) -> Guarded<bool> {
    let f = match facts(tx, user)? {
        Ok(f) => f,
        Err(r) => return Ok(Err(r)),
    };
    if f.realm_admin == on {
        return Ok(Ok(false));
    }
    if !on {
        if let Err(r) = keeps_an_active_admin(tx, user, f)? {
            return Ok(Err(r));
        }
    }
    tx.execute(
        "UPDATE users SET realm_admin = ?1, updated_at = ?2 WHERE user_id = ?3",
        params![i64::from(on), now, user.to_string()],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(Ok(true))
}

/// Voids every pending invite `user` created from the admin page (and drops their
/// ceremonies): a member who stops being a realm admin can no longer stand behind them.
/// Returns the ids voided, in id order.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if an id does not parse.
pub fn void_created_invites(
    tx: &Transaction,
    user: &UserId,
    now: i64,
) -> Result<Vec<InviteId>, StoreError> {
    let ids = pending_invite_ids_created_by(tx, user)?;
    for id in &ids {
        void_invite(tx, id, now)?;
    }
    Ok(ids)
}

/// One member as [`list_members`] reports them (same validation: a malformed row anywhere
/// in the member table fails the read); `None` if there is no such member.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if any member row is malformed.
pub fn member(tx: &Transaction, user: &UserId) -> Result<Option<MemberRow>, StoreError> {
    Ok(list_members(tx)?.into_iter().find(|m| m.user_id == *user))
}

/// A pending invite as the admin page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteView {
    pub invite_id: InviteId,
    pub roles: Vec<RoleName>,
    pub realm_admin: bool,
    pub name_hint: Option<String>,
    pub for_user_id: Option<UserId>,
    pub expires_at: i64,
}

fn name_hints(tx: &Transaction, now: i64) -> Result<BTreeMap<String, Option<String>>, StoreError> {
    let mut stmt = tx
        .prepare(
            "SELECT invite_id, name_hint FROM invites \
             WHERE consumed_at IS NULL AND voided_at IS NULL AND expires_at > ?1 \
             AND client_id IS NULL",
        )
        .map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map([now], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })
        .map_err(|e| sql(tx, e))?;
    rows.map(|r| r.map_err(|e| sql(tx, e))).collect()
}

/// The invites [`pending_invites`] returns, in its order, with their name hints.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if any row is malformed.
pub fn pending_invite_views(tx: &Transaction, now: i64) -> Result<Vec<InviteView>, StoreError> {
    let mut hints = name_hints(tx, now)?;
    pending_invites(tx, now)?
        .into_iter()
        .map(|p| {
            let id = p.invite_id.to_string();
            let name_hint = hints.remove(&id).ok_or_else(|| {
                tampered("invites", &id, "the pending invite has no name_hint row")
            })?;
            Ok(InviteView {
                invite_id: p.invite_id,
                roles: p.roles,
                realm_admin: p.realm_admin,
                name_hint,
                for_user_id: p.for_user_id,
                expires_at: p.expires_at,
            })
        })
        .collect()
}

/// Voids the invite and drops its ceremonies if it is pending (neither consumed, voided
/// nor expired at `now`); `true` only then. Anything else writes nothing.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if any invite row is malformed.
pub fn revoke_invite(tx: &Transaction, id: &InviteId, now: i64) -> Result<bool, StoreError> {
    if !pending_invites(tx, now)?.iter().any(|p| p.invite_id == *id) {
        return Ok(false);
    }
    void_invite(tx, id, now)?;
    Ok(true)
}
