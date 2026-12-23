//! App-mediated enrolment rows (contract 2): invites that carry a `client_id`. They are never
//! redeemable at `/invite` and never listed with member invites; the tick purges them a day
//! after they expire or are consumed. Every function takes the caller's transaction.
use crate::error::StoreError;
use crate::members::{invite_roles, sql, tampered};
use nbm_types::{canonical_json, ClientId, InviteId, RoleName, UserId};
use rusqlite::{params, OptionalExtension, Transaction};

/// How an enrolment ended up with its user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    New,
    Existing,
}

impl Outcome {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Existing => "existing",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "new" => Some(Self::New),
            "existing" => Some(Self::Existing),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEnrolment {
    pub invite_id: InviteId,
    pub token_hash: [u8; 32],
    pub client_id: ClientId,
    pub roles: Vec<RoleName>,
    pub name_hint: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveEnrolment {
    pub invite_id: InviteId,
    pub client_id: ClientId,
    pub roles: Vec<RoleName>,
    pub name_hint: Option<String>,
    pub expires_at: i64,
}

/// Inserts an enrolment invite: `created_by` is the client id and `realm_admin` is 0.
///
/// # Errors
/// `Sqlite` on failure (a duplicate id or token hash included).
pub fn insert(tx: &Transaction, e: &NewEnrolment) -> Result<(), StoreError> {
    let names: Vec<&str> = e.roles.iter().map(RoleName::as_str).collect();
    let id = e.invite_id.to_string();
    let roles = String::from_utf8(canonical_json(&serde_json::json!(names)))
        .map_err(|_| tampered("invites", &id, "roles is not UTF-8"))?;
    let client = e.client_id.to_string();
    tx.execute(
        "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, name_hint, created_by, \
         created_at, expires_at, client_id) VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, ?5)",
        params![
            id,
            e.token_hash.as_slice(),
            roles,
            e.name_hint,
            client,
            e.created_at,
            e.expires_at
        ],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(())
}

/// How many enrolments the client created at or after `since`, and the oldest `created_at`
/// among them.
///
/// # Errors
/// `Sqlite` on failure.
pub fn created_since(
    tx: &Transaction,
    client: &ClientId,
    since: i64,
) -> Result<(u64, Option<i64>), StoreError> {
    let (n, oldest): (i64, Option<i64>) = tx
        .query_row(
            "SELECT COUNT(*), MIN(created_at) FROM invites \
             WHERE client_id = ?1 AND created_at >= ?2",
            params![client.to_string(), since],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| sql(tx, e))?;
    Ok((count(n)?, oldest))
}

const LIVE: &str = "client_id IS NOT NULL AND consumed_at IS NULL AND voided_at IS NULL";

/// Voids every unconsumed, unvoided enrolment of `client` and deletes their ceremonies, so
/// none of them can be redeemed again whatever the client's configuration becomes. Returns
/// how many were voided.
///
/// # Errors
/// `Sqlite` on failure.
pub fn void_for_client(tx: &Transaction, client: &ClientId, now: i64) -> Result<usize, StoreError> {
    let client = client.to_string();
    tx.execute(
        &format!(
            "DELETE FROM ceremonies WHERE invite_id IN \
             (SELECT invite_id FROM invites WHERE client_id = ?1 AND {LIVE})"
        ),
        [&client],
    )
    .map_err(|e| sql(tx, e))?;
    tx.execute(
        &format!("UPDATE invites SET voided_at = ?2 WHERE client_id = ?1 AND {LIVE}"),
        params![client, now],
    )
    .map_err(|e| sql(tx, e))
}

/// Enrolments unconsumed, unvoided and unexpired at `now` whose client is in `enrolling`
/// (the clients that still have `enrolment` configured). A client that loses its
/// `enrolment` or is removed has its rows voided (see [`void_for_client`]); filtering on
/// `enrolling` as well keeps rows of a configuration not yet applied out of the count.
///
/// # Errors
/// `Sqlite` on failure.
pub fn live_count(tx: &Transaction, now: i64, enrolling: &[ClientId]) -> Result<u64, StoreError> {
    let mut stmt = tx
        .prepare(&format!(
            "SELECT client_id, COUNT(*) FROM invites WHERE {LIVE} AND expires_at > ?1 GROUP BY client_id"
        ))
        .map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map([now], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
        .map_err(|e| sql(tx, e))?;
    let mut total = 0u64;
    for row in rows {
        let (client, n) = row.map_err(|e| sql(tx, e))?;
        if enrolling.iter().any(|c| c.to_string() == client) {
            total = total.saturating_add(count(n)?);
        }
    }
    Ok(total)
}

fn count(n: i64) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(|_| tampered("invites", "(count)", "a count is negative"))
}

type Raw = (String, String, String, Option<String>, i64);
const COLS: &str = "invite_id, client_id, roles, name_hint, expires_at";

fn raw(r: &rusqlite::Row) -> rusqlite::Result<Raw> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
}

fn parse((id, client, roles, name_hint, expires_at): Raw) -> Result<LiveEnrolment, StoreError> {
    Ok(LiveEnrolment {
        invite_id: InviteId::parse(&id)
            .map_err(|_| tampered("invites", &id, "the invite id does not parse"))?,
        client_id: ClientId::parse(&client)
            .map_err(|_| tampered("invites", &id, "the client id does not parse"))?,
        roles: invite_roles(&id, &roles)?,
        name_hint,
        expires_at,
    })
}

fn live_where(
    tx: &Transaction,
    column: &str,
    key: &dyn rusqlite::ToSql,
    now: i64,
) -> Result<Option<LiveEnrolment>, StoreError> {
    tx.query_row(
        &format!("SELECT {COLS} FROM invites WHERE {column} = ?1 AND {LIVE} AND expires_at > ?2"),
        params![key, now],
        raw,
    )
    .optional()
    .map_err(|e| sql(tx, e))?
    .map(parse)
    .transpose()
}

/// The live enrolment behind `token_hash`.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn live_by_token(
    tx: &Transaction,
    token_hash: &[u8; 32],
    now: i64,
) -> Result<Option<LiveEnrolment>, StoreError> {
    live_where(tx, "token_hash", &token_hash.as_slice(), now)
}

/// The live enrolment behind `token_hash`, when `client` created it, detached from that
/// token in the same step: its stored hash is replaced by random bytes no token hashes to,
/// so the token is accepted once and the enrolment is reachable by its id from then on.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn take_by_token(
    tx: &Transaction,
    token_hash: &[u8; 32],
    client: &ClientId,
    now: i64,
) -> Result<Option<LiveEnrolment>, StoreError> {
    let Some(found) = live_by_token(tx, token_hash, now)?.filter(|e| e.client_id == *client) else {
        return Ok(None);
    };
    tx.execute(
        "UPDATE invites SET token_hash = randomblob(32) WHERE invite_id = ?1",
        [found.invite_id.to_string()],
    )
    .map_err(|e| sql(tx, e))?;
    Ok(Some(found))
}

/// The live enrolment with this id.
///
/// # Errors
/// As [`live_by_token`].
pub fn live_by_id(
    tx: &Transaction,
    id: &InviteId,
    now: i64,
) -> Result<Option<LiveEnrolment>, StoreError> {
    live_where(tx, "invite_id", &id.to_string(), now)
}

/// Consumes the enrolment for `user`, recording the outcome; `None` if it is not live.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn consume(
    tx: &Transaction,
    id: &InviteId,
    user: &UserId,
    outcome: Outcome,
    now: i64,
) -> Result<Option<LiveEnrolment>, StoreError> {
    tx.query_row(
        &format!(
            "UPDATE invites SET consumed_at = ?3, consumed_by_user = ?2, enrolment_outcome = ?4 \
             WHERE invite_id = ?1 AND {LIVE} AND expires_at > ?3 RETURNING {COLS}"
        ),
        params![id.to_string(), user.to_string(), now, outcome.as_str()],
        raw,
    )
    .optional()
    .map_err(|e| sql(tx, e))?
    .map(parse)
    .transpose()
}

/// The outcome recorded when this enrolment was consumed by exactly `user`; `None` if it was
/// not consumed, or by someone else.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a consumed row has no valid outcome.
pub fn consumed_for(
    tx: &Transaction,
    id: &InviteId,
    user: &UserId,
) -> Result<Option<Outcome>, StoreError> {
    let found: Option<Option<String>> = tx
        .query_row(
            "SELECT enrolment_outcome FROM invites WHERE invite_id = ?1 AND client_id IS NOT NULL \
             AND consumed_at IS NOT NULL AND consumed_by_user = ?2",
            params![id.to_string(), user.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    found
        .map(|o| {
            o.as_deref().and_then(Outcome::parse).ok_or_else(|| {
                tampered(
                    "invites",
                    &id.to_string(),
                    "a consumed enrolment has no outcome",
                )
            })
        })
        .transpose()
}
