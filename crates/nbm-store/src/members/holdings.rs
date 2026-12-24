//! The member writes that end what a member holds (sessions, token families, invites,
//! passkeys, ceremonies and codes), and the id reads they start from. Re-exported from
//! [`crate::members`].
use super::{sql, tampered};
use crate::error::StoreError;
use nbm_types::{InviteId, Ulid, UserId};
use rusqlite::{params, Transaction};

fn strings(tx: &Transaction, query: &str, id: &str) -> Result<Vec<String>, StoreError> {
    let mut stmt = tx.prepare(query).map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map([id], |r| r.get::<_, String>(0))
        .map_err(|e| sql(tx, e))?;
    rows.map(|r| r.map_err(|e| sql(tx, e))).collect()
}

fn ulids(table: &str, rows: Vec<String>) -> Result<Vec<Ulid>, StoreError> {
    rows.iter()
        .map(|s| Ulid::parse(s).map_err(|_| tampered(table, s, "the public id does not parse")))
        .collect()
}

/// Public ids of the user's sessions that have not ended.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if an id does not parse.
pub fn live_sids(tx: &Transaction, user: &UserId) -> Result<Vec<Ulid>, StoreError> {
    let rows = strings(
        tx,
        "SELECT substr(public_sid, 1, 31) FROM sessions WHERE user_id = ?1 \
         AND ended_at IS NULL ORDER BY public_sid",
        &user.to_string(),
    )?;
    ulids("sessions", rows)
}

/// Ends a session that has not ended and drops its gate sessions and codes; a no-op otherwise.
///
/// # Errors
/// `Sqlite` on failure.
pub fn end_session(tx: &Transaction, sid: &str, reason: &str, now: i64) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE sessions SET ended_at = ?1, end_reason = ?2 \
         WHERE public_sid = ?3 AND ended_at IS NULL",
        params![now, reason, sid],
    )
    .map_err(|e| sql(tx, e))?;
    // Unconditional: a session ended by another path must not leave a usable gate session
    // or an unredeemed code.
    for table in ["gate_sessions", "codes"] {
        tx.execute(
            &format!(
                "DELETE FROM {table} WHERE session_hash = \
                 (SELECT session_hash FROM sessions WHERE public_sid = ?1)"
            ),
            [sid],
        )
        .map_err(|e| sql(tx, e))?;
    }
    Ok(())
}

/// Public ids of the user's token families that are not revoked.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if an id does not parse.
pub fn live_gids(tx: &Transaction, user: &UserId) -> Result<Vec<Ulid>, StoreError> {
    let rows = strings(
        tx,
        "SELECT substr(public_gid, 1, 31) FROM families WHERE user_id = ?1 \
         AND revoked_at IS NULL ORDER BY public_gid",
        &user.to_string(),
    )?;
    ulids("families", rows)
}

/// Revokes a family that is not revoked; a no-op otherwise.
///
/// # Errors
/// `Sqlite` on failure.
pub fn revoke_family(
    tx: &Transaction,
    gid: &str,
    reason: &str,
    now: i64,
) -> Result<(), StoreError> {
    tx.execute(
        "UPDATE families SET revoked_at = ?1, revoke_reason = ?2 \
         WHERE public_gid = ?3 AND revoked_at IS NULL",
        params![now, reason, gid],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

/// Ids of unconsumed, unvoided invites bound to `user`, or created by `user` from the admin
/// page (`created_by` is `admin_page:<user_id>`), expired ones included. A member who is
/// disabled or reinvited loses both: an invite they minted as a realm admin does not outlive
/// their removal.
///
/// App-enrolment rows (`client_id` set) bind to no user, so the disable and reinvite sweeps
/// built on this leave them alone on purpose: they die by expiry and purge, and the
/// enrolment consume path gates on the client and realm state itself.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if an id does not parse.
pub fn pending_invite_ids_for(
    tx: &Transaction,
    user: &UserId,
) -> Result<Vec<InviteId>, StoreError> {
    invite_ids(
        tx,
        "SELECT substr(invite_id, 1, 31) FROM invites WHERE (for_user_id = ?1 \
         OR (client_id IS NULL AND created_by = 'admin_page:' || ?1)) \
         AND consumed_at IS NULL AND voided_at IS NULL ORDER BY invite_id",
        user,
    )
}

/// Ids of invites `user` created from the admin page that are still pending at `now`
/// (unconsumed, unvoided, unexpired): what a member who stops being a realm admin can no
/// longer stand behind. An expired invite can't be used, so it needs no voiding; the page's
/// per-admin cap bounds how many are pending.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if an id does not parse.
pub fn pending_invite_ids_created_by(
    tx: &Transaction,
    user: &UserId,
    now: i64,
) -> Result<Vec<InviteId>, StoreError> {
    let mut stmt = tx
        .prepare(
            "SELECT substr(invite_id, 1, 31) FROM invites WHERE client_id IS NULL \
             AND created_by = 'admin_page:' || ?1 \
             AND consumed_at IS NULL AND voided_at IS NULL AND expires_at > ?2 \
             ORDER BY invite_id",
        )
        .map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map(params![user.to_string(), now], |r| r.get::<_, String>(0))
        .map_err(|e| sql(tx, e))?;
    rows.map(|r| {
        let s = r.map_err(|e| sql(tx, e))?;
        InviteId::parse(&s).map_err(|_| tampered("invites", &s, "the invite id does not parse"))
    })
    .collect()
}

fn invite_ids(tx: &Transaction, query: &str, user: &UserId) -> Result<Vec<InviteId>, StoreError> {
    strings(tx, query, &user.to_string())?
        .iter()
        .map(|s| {
            InviteId::parse(s).map_err(|_| tampered("invites", s, "the invite id does not parse"))
        })
        .collect()
}

/// Voids an unconsumed, unvoided invite and deletes its ceremonies; a no-op otherwise.
///
/// # Errors
/// `Sqlite` on failure.
pub fn void_invite(tx: &Transaction, id: &InviteId, now: i64) -> Result<(), StoreError> {
    let id = id.to_string();
    tx.execute(
        "UPDATE invites SET voided_at = ?1 WHERE invite_id = ?2 \
         AND consumed_at IS NULL AND voided_at IS NULL",
        params![now, id],
    )
    .map_err(|e| sql(tx, e))?;
    // Unconditional: an invite voided by another path must not leave a finishable ceremony.
    // A consumed invite is skipped, as its ceremonies belong to the registration that used it.
    tx.execute(
        "DELETE FROM ceremonies WHERE invite_id = ?1 AND NOT EXISTS \
         (SELECT 1 FROM invites WHERE invite_id = ?1 AND consumed_at IS NOT NULL)",
        [&id],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

/// The `credential_id`s of the user's passkeys, in id order.
///
/// # Errors
/// `Sqlite` on failure.
pub fn credential_ids(tx: &Transaction, user: &UserId) -> Result<Vec<Vec<u8>>, StoreError> {
    let mut stmt = tx
        .prepare("SELECT credential_id FROM credentials WHERE user_id = ?1 ORDER BY credential_id")
        .map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map([user.to_string()], |r| r.get::<_, Vec<u8>>(0))
        .map_err(|e| sql(tx, e))?;
    rows.map(|r| r.map_err(|e| sql(tx, e))).collect()
}

/// Deletes the user's passkeys with these `credential_id`s and returns how many there
/// were. An id that is already gone (or belongs to someone else) is skipped.
///
/// # Errors
/// `Sqlite` on failure.
pub fn delete_credentials(
    tx: &Transaction,
    user: &UserId,
    ids: &[Vec<u8>],
) -> Result<u64, StoreError> {
    let user_id = user.to_string();
    let mut n: u64 = 0;
    for id in ids {
        let gone = tx
            .execute(
                "DELETE FROM credentials WHERE user_id = ?1 AND credential_id = ?2",
                params![user_id, id],
            )
            .map_err(|e| sql(tx, e))?;
        let gone = u64::try_from(gone)
            .map_err(|_| tampered("credentials", &user_id, "a count is negative"))?;
        n = n.saturating_add(gone);
    }
    Ok(n)
}

/// Deletes the user's ceremonies and codes, and the gate sessions of all their sessions.
///
/// # Errors
/// `Sqlite` on failure.
pub fn clear_user_access(tx: &Transaction, user: &UserId) -> Result<(), StoreError> {
    let id = user.to_string();
    for q in [
        "DELETE FROM ceremonies WHERE user_id = ?1",
        "DELETE FROM codes WHERE user_id = ?1",
        "DELETE FROM gate_sessions WHERE session_hash IN \
         (SELECT session_hash FROM sessions WHERE user_id = ?1)",
    ] {
        tx.execute(q, [&id]).map_err(|e| sql(tx, e))?;
    }
    Ok(())
}
