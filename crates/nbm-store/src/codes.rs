//! Authorization codes: single-use, sixty seconds, bound to the session that approved them.
//! Only the SHA-256 of a code is stored. Every function takes the caller's transaction.
use crate::enrolments::Outcome;
use crate::error::StoreError;
use crate::members::{sql, tampered, user_id};
use nbm_types::{ClientId, RedirectUri, UserId};
use rusqlite::{params, OptionalExtension, Transaction};

/// Seconds a code stays redeemable.
pub const CODE_TTL: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCode {
    pub hash: [u8; 32],
    pub client_id: ClientId,
    pub redirect_uri: RedirectUri,
    pub challenge: String,
    pub nonce: Option<String>,
    pub scope: String,
    pub session_hash: [u8; 32],
    pub user_id: UserId,
    pub auth_time: i64,
    pub amr: String,
    pub now: i64,
    /// Set when the code completes an app-mediated enrolment (contract 2).
    pub enrolment: Option<Outcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeRow {
    pub client_id: ClientId,
    pub redirect_uri: String,
    pub challenge: String,
    pub nonce: Option<String>,
    pub scope: String,
    pub session_hash: [u8; 32],
    pub user_id: UserId,
    pub auth_time: i64,
    pub amr: String,
    pub enrolment: Option<Outcome>,
}

/// Codes one realm session holds at most: issuing another first drops its oldest.
pub const PER_SESSION: i64 = 32;

/// Stores a code; it expires at `now + CODE_TTL`. The session's oldest codes beyond
/// [`PER_SESSION`] are dropped first, so however often a session asks, its codes stay bounded.
///
/// # Errors
/// `Sqlite` on failure (a duplicate hash included).
pub fn insert(tx: &Transaction, c: &NewCode) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM codes WHERE session_hash = ?1 AND rowid NOT IN \
         (SELECT rowid FROM codes WHERE session_hash = ?1 \
          ORDER BY expires_at DESC, rowid DESC LIMIT ?2)",
        params![c.session_hash.as_slice(), PER_SESSION.saturating_sub(1)],
    )
    .map_err(|e| sql(tx, e))?;
    tx.execute(
        "INSERT INTO codes (code_hash, client_id, redirect_uri, challenge, nonce, scope, \
         session_hash, user_id, auth_time, amr, expires_at, enrolment) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            c.hash.as_slice(),
            c.client_id.to_string(),
            c.redirect_uri.as_str(),
            c.challenge,
            c.nonce,
            c.scope,
            c.session_hash.as_slice(),
            c.user_id.to_string(),
            c.auth_time,
            c.amr,
            c.now.saturating_add(CODE_TTL),
            c.enrolment.map(Outcome::as_str),
        ],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

type Raw = (
    String,
    String,
    String,
    Option<String>,
    String,
    Vec<u8>,
    String,
    i64,
    String,
    i64,
    Option<String>,
);

/// Consumes a code: the row is deleted whether or not it is still usable. `None` when it is
/// absent, expired (`expires_at <= now`) or was issued before `restore_epoch`.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row does not parse. The row is already deleted
/// when that is reported: a caller that commits anyway keeps the code consumed (rolling back
/// would restore it).
pub fn take(
    tx: &Transaction,
    hash: &[u8; 32],
    now: i64,
    restore_epoch: Option<i64>,
) -> Result<Option<CodeRow>, StoreError> {
    let raw: Option<Raw> = tx
        .query_row(
            "DELETE FROM codes WHERE code_hash = ?1 RETURNING client_id, redirect_uri, \
             challenge, nonce, scope, session_hash, user_id, auth_time, amr, expires_at, enrolment",
            [hash.as_slice()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    let Some((
        client,
        redirect_uri,
        challenge,
        nonce,
        scope,
        session,
        user,
        auth_time,
        amr,
        exp,
        enrolment,
    )) = raw
    else {
        return Ok(None);
    };
    if exp <= now || restore_epoch.is_some_and(|e| exp.saturating_sub(CODE_TTL) < e) {
        return Ok(None);
    }
    let bad = |what: &str| tampered("codes", "(redacted)", what);
    Ok(Some(CodeRow {
        client_id: ClientId::parse(&client).map_err(|_| bad("a client id does not parse"))?,
        redirect_uri,
        challenge,
        nonce,
        scope,
        session_hash: session
            .try_into()
            .map_err(|_| bad("the session hash is not 32 bytes"))?,
        user_id: user_id("codes", "(redacted)", &user)?,
        auth_time,
        amr,
        enrolment: enrolment
            .map(|o| Outcome::parse(&o).ok_or_else(|| bad("the enrolment outcome is unknown")))
            .transpose()?,
    }))
}
