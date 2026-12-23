//! Bounded reads for `front`'s admin pages: one page of members or of pending admin-page
//! invites at a time, one member or one invite by key, and the counts the invite form is
//! capped by. Nothing here reads a whole table into memory.
//!
//! Pages are keyset pages in the order the full lists use (oldest first, then by id): the
//! caller passes the id of the last row it showed, and asks for one row more than it shows to
//! learn whether there is a next page. Each row is validated as the full lists validate it.
use crate::error::StoreError;
use crate::members::{
    count, flag, invite_roles, role, shown_display_name, sql, state, tampered, user_id, MemberRow,
    DISPLAY_NAME_SQL,
};
use nbm_types::{InviteId, UserId};
use rusqlite::{params, OptionalExtension, Row, Transaction};

/// The member columns, in the order [`member_from_row`] reads them; the display name is read
/// bounded, as [`DISPLAY_NAME_SQL`] reads it.
const MEMBER_COLUMNS: &str = "u.user_id, substr(u.display_name, 1, 257), u.state, u.realm_admin, \
     u.created_at, (SELECT COUNT(*) FROM credentials c WHERE c.user_id = u.user_id), \
     (SELECT MAX(c.last_used_at) FROM credentials c WHERE c.user_id = u.user_id)";

/// Which members a page lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberQuery {
    /// The last member of the previous page; `None` for the first page.
    pub after: Option<UserId>,
    /// Only members whose display name contains this text, ignoring ASCII case.
    pub name: Option<String>,
    /// The most rows to return.
    pub limit: u32,
}

/// The raw columns of one member row.
type RawMember = (String, String, String, i64, i64, i64, Option<i64>);

fn raw_member(r: &Row<'_>) -> rusqlite::Result<RawMember> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    ))
}

fn roles_of(tx: &Transaction, id: &str) -> Result<Vec<nbm_types::RoleName>, StoreError> {
    let mut stmt = tx
        .prepare("SELECT role FROM user_roles WHERE user_id = ?1 ORDER BY role")
        .map_err(|e| sql(tx, e))?;
    let names = stmt
        .query_map([id], |r| r.get::<_, String>(0))
        .map_err(|e| sql(tx, e))?;
    names
        .map(|n| role("user_roles", id, &n.map_err(|e| sql(tx, e))?))
        .collect()
}

fn member_from_row(tx: &Transaction, raw: RawMember) -> Result<MemberRow, StoreError> {
    let (id, display_name, st, admin, created_at, passkeys, last) = raw;
    Ok(MemberRow {
        user_id: user_id("users", &id, &id)?,
        display_name: shown_display_name(&display_name),
        state: state("users", &id, &st)?,
        realm_admin: flag("users", &id, admin)?,
        passkeys: count("users", &id, passkeys)?,
        last_sign_in_at: last,
        created_at,
        roles: roles_of(tx, &id)?,
    })
}

/// One page of members, oldest first.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a returned row is malformed.
pub fn members_page(tx: &Transaction, q: &MemberQuery) -> Result<Vec<MemberRow>, StoreError> {
    // `?1` is NULL for the first page; a name filter of NULL matches everyone.
    let sql_text = format!(
        "SELECT {MEMBER_COLUMNS} FROM users u \
         WHERE (?1 IS NULL OR (u.created_at, u.user_id) > \
                ((SELECT created_at FROM users WHERE user_id = ?1), ?1)) \
         AND (?2 IS NULL OR instr(lower(u.display_name), lower(?2)) > 0) \
         ORDER BY u.created_at, u.user_id LIMIT ?3"
    );
    let raws = {
        let mut stmt = tx.prepare(&sql_text).map_err(|e| sql(tx, e))?;
        let rows = stmt
            .query_map(
                params![q.after.map(|u| u.to_string()), q.name, q.limit],
                raw_member,
            )
            .map_err(|e| sql(tx, e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| sql(tx, e))?
    };
    raws.into_iter().map(|r| member_from_row(tx, r)).collect()
}

/// One member, as [`members_page`] reports them; `None` if there is no such member.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn member_by_id(tx: &Transaction, user: &UserId) -> Result<Option<MemberRow>, StoreError> {
    let raw = tx
        .query_row(
            &format!("SELECT {MEMBER_COLUMNS} FROM users u WHERE u.user_id = ?1"),
            [user.to_string()],
            raw_member,
        )
        .optional()
        .map_err(|e| sql(tx, e))?;
    raw.map(|r| member_from_row(tx, r)).transpose()
}

/// A pending admin-page invite as the admin pages show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteView {
    pub invite_id: InviteId,
    pub roles: Vec<nbm_types::RoleName>,
    pub realm_admin: bool,
    pub name_hint: Option<String>,
    pub for_user_id: Option<UserId>,
    pub expires_at: i64,
}

/// What makes an invite pending at `?1`: not consumed, not voided, not expired, and made on
/// the admin page or the socket rather than by an app's enrolment.
const PENDING: &str = "consumed_at IS NULL AND voided_at IS NULL AND expires_at > ?1 \
     AND client_id IS NULL";
const INVITE_COLUMNS: &str = "invite_id, roles, realm_admin, name_hint, for_user_id, expires_at";

type RawInvite = (String, String, i64, Option<String>, Option<String>, i64);

fn raw_invite(r: &Row<'_>) -> rusqlite::Result<RawInvite> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
    ))
}

fn invite_from_row(raw: RawInvite) -> Result<InviteView, StoreError> {
    let (id, roles, admin, name_hint, for_user, expires_at) = raw;
    Ok(InviteView {
        invite_id: InviteId::parse(&id)
            .map_err(|_| tampered("invites", &id, "the invite id does not parse"))?,
        roles: invite_roles(&id, &roles)?,
        realm_admin: flag("invites", &id, admin)?,
        name_hint,
        for_user_id: for_user.map(|u| user_id("invites", &id, &u)).transpose()?,
        expires_at,
    })
}

fn invites_where(
    tx: &Transaction,
    filter: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Vec<InviteView>, StoreError> {
    let sql_text = format!("SELECT {INVITE_COLUMNS} FROM invites WHERE {PENDING} {filter}");
    let raws = {
        let mut stmt = tx.prepare(&sql_text).map_err(|e| sql(tx, e))?;
        let rows = stmt.query_map(args, raw_invite).map_err(|e| sql(tx, e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| sql(tx, e))?
    };
    raws.into_iter().map(invite_from_row).collect()
}

/// One page of the invites pending at `now`, oldest first, after the invite `after`.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if a returned row is malformed.
pub fn pending_invites_page(
    tx: &Transaction,
    now: i64,
    after: Option<&InviteId>,
    limit: u32,
) -> Result<Vec<InviteView>, StoreError> {
    invites_where(
        tx,
        "AND (?2 IS NULL OR (created_at, invite_id) > \
              ((SELECT created_at FROM invites WHERE invite_id = ?2), ?2)) \
         ORDER BY created_at, invite_id LIMIT ?3",
        &[&now, &after.map(ToString::to_string), &limit],
    )
}

/// The invite pending at `now` with id `id`, if there is one.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn pending_invite(
    tx: &Transaction,
    now: i64,
    id: &InviteId,
) -> Result<Option<InviteView>, StoreError> {
    Ok(
        invites_where(tx, "AND invite_id = ?2", &[&now, &id.to_string()])?
            .into_iter()
            .next(),
    )
}

/// The oldest invite pending at `now` that was made for `user` (a new invitation for an
/// existing member), if any.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` if the row is malformed.
pub fn pending_invite_for(
    tx: &Transaction,
    now: i64,
    user: &UserId,
) -> Result<Option<InviteView>, StoreError> {
    let rows = invites_where(
        tx,
        "AND for_user_id = ?2 ORDER BY created_at, invite_id LIMIT 1",
        &[&now, &user.to_string()],
    )?;
    Ok(rows.into_iter().next())
}

/// The prefix of `invites.created_by` for invites made on `front`'s admin page.
pub const ADMIN_PAGE_CREATOR: &str = "admin_page:";

/// How many admin-page invites are pending at `now`, in all and among those `created_by`
/// made.
///
/// # Errors
/// `Sqlite` on failure.
pub fn pending_page_invite_counts(
    tx: &Transaction,
    now: i64,
    created_by: &str,
) -> Result<(u64, u64), StoreError> {
    let (all, own): (i64, i64) = tx
        .query_row(
            &format!(
                "SELECT COALESCE(SUM(substr(created_by, 1, length(?3)) = ?3), 0), \
                 COALESCE(SUM(created_by = ?2), 0) FROM invites WHERE {PENDING}"
            ),
            params![now, created_by, ADMIN_PAGE_CREATOR],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| sql(tx, e))?;
    Ok((
        count("invites", "(count)", all)?,
        count("invites", "(count)", own)?,
    ))
}

/// How many admin-page or socket invites `created_by` made at or after `since`, and when the
/// oldest of them was made.
///
/// # Errors
/// `Sqlite` on failure.
pub fn invites_created_since(
    tx: &Transaction,
    created_by: &str,
    since: i64,
) -> Result<(u64, Option<i64>), StoreError> {
    let (n, oldest): (i64, Option<i64>) = tx
        .query_row(
            "SELECT COUNT(*), MIN(created_at) FROM invites \
             WHERE client_id IS NULL AND created_at >= ?1 AND created_by = ?2",
            params![since, created_by],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| sql(tx, e))?;
    Ok((count("invites", "(count)", n)?, oldest))
}

/// The display names of those of `ids` who are members, each read by key.
///
/// # Errors
/// `Sqlite` on failure.
pub fn display_names<'a>(
    tx: &Transaction,
    ids: impl IntoIterator<Item = &'a UserId>,
) -> Result<std::collections::BTreeMap<UserId, String>, StoreError> {
    let mut stmt = tx
        .prepare(&format!(
            "SELECT {DISPLAY_NAME_SQL} FROM users WHERE user_id = ?1"
        ))
        .map_err(|e| sql(tx, e))?;
    let mut out = std::collections::BTreeMap::new();
    for id in ids {
        if out.contains_key(id) {
            continue;
        }
        let name: Option<String> = stmt
            .query_row([id.to_string()], |r| r.get(0))
            .optional()
            .map_err(|e| sql(tx, e))?;
        if let Some(name) = name {
            out.insert(*id, shown_display_name(&name));
        }
    }
    Ok(out)
}
