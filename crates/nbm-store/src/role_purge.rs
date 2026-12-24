//! Ending a role's holdings: its assignments, and the pending invites and enrolments that
//! would grant it. Used wherever a role stops existing (a prune, its replay and its recovery)
//! and wherever one is created afresh, so a role of the same name made later starts with no
//! holders and no outstanding grant.
use crate::error::StoreError;
use crate::members::{invite_roles, sql};
use nbm_types::canonical_json;
use rusqlite::{params, Transaction};

/// Deletes every assignment of `role` and removes it from every pending (neither consumed
/// nor voided) invite and enrolment, which keep their other roles. Idempotent.
///
/// Returns how many assignments were deleted.
///
/// # Errors
/// `Sqlite` on failure; `Tampered` when a pending invite's roles don't parse.
pub fn purge_role(tx: &Transaction, role: &str) -> Result<u64, StoreError> {
    let n = tx
        .execute("DELETE FROM user_roles WHERE role = ?1", [role])
        .map_err(|e| sql(tx, e))?;
    strip_pending(tx, role)?;
    Ok(u64::try_from(n).unwrap_or(u64::MAX))
}

/// Removes `role` from the roles of every pending invite naming it. A role name has no
/// character JSON escapes, so `"<role>"` finds exactly the rows to read.
fn strip_pending(tx: &Transaction, role: &str) -> Result<(), StoreError> {
    let needle = format!("\"{role}\"");
    let rows = {
        let mut stmt = tx
            .prepare(
                "SELECT invite_id, roles FROM invites WHERE consumed_at IS NULL \
                 AND voided_at IS NULL AND instr(roles, ?1) > 0",
            )
            .map_err(|e| sql(tx, e))?;
        let rows = stmt
            .query_map([&needle], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| sql(tx, e))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| sql(tx, e))?
    };
    for (id, text) in rows {
        let kept: Vec<String> = invite_roles(&id, &text)?
            .into_iter()
            .map(|r| r.as_str().to_owned())
            .filter(|r| r != role)
            .collect();
        let kept = String::from_utf8(canonical_json(&serde_json::json!(kept)))
            .map_err(|_| StoreError::Tampered(format!("invite {id}: roles is not UTF-8")))?;
        tx.execute(
            "UPDATE invites SET roles = ?1 WHERE invite_id = ?2",
            params![kept, id],
        )
        .map_err(|e| sql(tx, e))?;
    }
    Ok(())
}
