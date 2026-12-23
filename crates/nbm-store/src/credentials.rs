//! Passkey rows: the single-statement primitives behind registration, sign-in and the
//! member's own passkey list. Every function takes the caller's transaction. Reads
//! validate like `members`: a malformed row is `StoreError::Tampered`.
use crate::error::StoreError;
use crate::members::{count, flag, sql, state, tampered, user_id, UserState};
use nbm_types::UserId;
use rusqlite::{params, OptionalExtension, Transaction};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredential {
    pub user_id: UserId,
    pub credential_id: Vec<u8>,
    pub passkey: Vec<u8>,
    pub name: String,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub now: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub row: i64,
    pub passkey: Vec<u8>,
    pub backup_eligible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub row: i64,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub flagged: bool,
}

fn exactly_one(n: usize, row: i64) -> Result<(), StoreError> {
    if n == 1 {
        Ok(())
    } else {
        Err(tampered(
            "credentials",
            &row.to_string(),
            "the row is missing",
        ))
    }
}

/// Inserts a passkey and returns its row id, or `None` if `credential_id` is already
/// registered (to anyone).
///
/// # Errors
/// `Sqlite` on failure.
pub fn insert(tx: &Transaction, c: &NewCredential) -> Result<Option<i64>, StoreError> {
    let done = tx
        .execute(
            "INSERT INTO credentials (user_id, credential_id, passkey, name, backup_eligible, \
             backup_state, counter, created_at, flagged_counter_regression) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, 0) ON CONFLICT (credential_id) DO NOTHING",
            params![
                c.user_id.to_string(),
                c.credential_id,
                c.passkey,
                c.name,
                c.backup_eligible,
                c.backup_state,
                c.now
            ],
        )
        .map_err(|e| sql(tx, e))?;
    Ok((done == 1).then(|| tx.last_insert_rowid()))
}

/// The user a WebAuthn user handle names in this realm, with their state.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn user_by_handle(
    tx: &Transaction,
    handle: &[u8; 16],
) -> Result<Option<(UserId, UserState)>, StoreError> {
    let raw = tx
        .query_row(
            "SELECT user_id, state FROM users WHERE user_handle = ?1",
            [handle.as_slice()],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    raw.map(|(id, st)| Ok((user_id("users", &id, &id)?, state("users", &id, &st)?)))
        .transpose()
}

/// The user's passkey with this `credential_id`.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn for_user(
    tx: &Transaction,
    user: &UserId,
    credential_id: &[u8],
) -> Result<Option<Stored>, StoreError> {
    let raw = tx
        .query_row(
            "SELECT id, passkey, backup_eligible FROM credentials \
             WHERE user_id = ?1 AND credential_id = ?2",
            params![user.to_string(), credential_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    raw.map(|(row, passkey, eligible)| {
        Ok(Stored {
            row,
            passkey,
            backup_eligible: flag("credentials", &row.to_string(), eligible)?,
        })
    })
    .transpose()
}

/// Stores a passkey's state after a sign-in and stamps `last_used_at`.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row does not exist.
pub fn record_use(
    tx: &Transaction,
    row: i64,
    passkey: &[u8],
    counter: u32,
    backup_state: bool,
    now: i64,
) -> Result<(), StoreError> {
    let n = tx
        .execute(
            "UPDATE credentials SET passkey = ?2, counter = ?3, backup_state = ?4, \
             last_used_at = ?5 WHERE id = ?1",
            params![row, passkey, i64::from(counter), backup_state, now],
        )
        .map_err(|e| sql(tx, e))?;
    exactly_one(n, row)
}

/// Marks a passkey whose signature counter went backwards.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row does not exist.
pub fn flag_regression(tx: &Transaction, row: i64) -> Result<(), StoreError> {
    let n = tx
        .execute(
            "UPDATE credentials SET flagged_counter_regression = 1 WHERE id = ?1",
            [row],
        )
        .map_err(|e| sql(tx, e))?;
    exactly_one(n, row)
}

/// The user's passkeys, oldest first.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a row is malformed.
pub fn list(tx: &Transaction, user: &UserId) -> Result<Vec<View>, StoreError> {
    let mut stmt = tx
        .prepare(
            "SELECT id, name, created_at, last_used_at, flagged_counter_regression, counter \
             FROM credentials WHERE user_id = ?1 ORDER BY created_at, id",
        )
        .map_err(|e| sql(tx, e))?;
    let rows = stmt
        .query_map([user.to_string()], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })
        .map_err(|e| sql(tx, e))?;
    rows.map(|r| {
        let (row, name, created_at, last_used_at, flagged, counter) = r.map_err(|e| sql(tx, e))?;
        let id = row.to_string();
        count("credentials", &id, counter)?;
        if created_at < 0 {
            return Err(tampered("credentials", &id, "created_at is negative"));
        }
        if last_used_at.is_some_and(|t| t < 0) {
            return Err(tampered("credentials", &id, "last_used_at is negative"));
        }
        Ok(View {
            row,
            name,
            created_at,
            last_used_at,
            flagged: flag("credentials", &id, flagged)?,
        })
    })
    .collect()
}

/// What [`rename`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renamed {
    /// The passkey is not the user's.
    NotYours,
    /// It already had that name: nothing was written.
    Unchanged,
    Changed,
}

/// Renames the user's passkey. A name equal to the current one writes nothing.
///
/// # Errors
/// `Sqlite` on failure.
pub fn rename(
    tx: &Transaction,
    user: &UserId,
    row: i64,
    name: &str,
) -> Result<Renamed, StoreError> {
    let current: Option<String> = tx
        .query_row(
            "SELECT name FROM credentials WHERE id = ?1 AND user_id = ?2",
            params![row, user.to_string()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    match current {
        None => Ok(Renamed::NotYours),
        Some(c) if c == name => Ok(Renamed::Unchanged),
        Some(_) => {
            tx.execute(
                "UPDATE credentials SET name = ?3 WHERE id = ?1 AND user_id = ?2",
                params![row, user.to_string(), name],
            )
            .map_err(|e| sql(tx, e))?;
            Ok(Renamed::Changed)
        }
    }
}

/// Deletes the user's passkey and returns its `credential_id`; `None` if it is not theirs.
///
/// # Errors
/// `Sqlite` on failure.
pub fn delete(tx: &Transaction, user: &UserId, row: i64) -> Result<Option<Vec<u8>>, StoreError> {
    tx.query_row(
        "DELETE FROM credentials WHERE id = ?1 AND user_id = ?2 RETURNING credential_id",
        params![row, user.to_string()],
        |r| r.get::<_, Vec<u8>>(0),
    )
    .optional()
    .map_err(|e| sql(tx, e))
}
