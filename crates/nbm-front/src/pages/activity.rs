//! Recent activity in plain words: one catalogue sentence per audit event of spec §12.
//! Only `{actor}` and `{member}` are filled; `source_ip`, `request_id` and every `details` key
//! but `user_id` are never read. The sentences are plain text; the template escapes them once.
use super::msg::Msg;
use nbm_store::audit::AuditRow;
use nbm_types::NbmError;
use std::collections::BTreeMap;

/// One line of the activity list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityLine {
    pub at: i64,
    pub text: String,
}

/// Every audit event the catalogue has a sentence for (spec §12), as `activity.<event>` with
/// each `.` as `_`.
pub(crate) const KNOWN: [&str; 39] = [
    "signin.succeeded",
    "signin.failed",
    "credential.counter_regression",
    "invite.created",
    "invite.redeemed",
    "invite.revoked",
    "credential.added",
    "credential.renamed",
    "credential.removed",
    "user.disabled",
    "user.enabled",
    "user.reinvited",
    "user.holdings_ended",
    "role.assigned",
    "role.unassigned",
    "realm_admin.granted",
    "realm_admin.revoked",
    "session.ended",
    "signout.everywhere",
    "family.revoked",
    "token.reuse_detected",
    "client.auth_failed",
    "client.created",
    "client.updated",
    "client.removed",
    "client.secret_rotated",
    "role.created",
    "role.retired",
    "role.reenabled",
    "role.purged",
    "realm.applied",
    "keys.rotated",
    "keys.inconsistent",
    "restore.finalised",
    "op.recovered",
    "journal.refused",
    "rate.limited",
    "enrolment.created",
    "enrolment.consumed",
];

/// The sentence for a known event, or `None`. A member's holdings ended by a user (an admin
/// re-disabling a disabled member) is not crash recovery, so it has its own sentence.
fn sentence_msg(event: &str, actor_kind: &str) -> Option<Msg> {
    if !KNOWN.contains(&event) {
        return None;
    }
    let by_user = event == "user.holdings_ended" && actor_kind == "user";
    let id = format!(
        "activity.{}{}",
        event.replace('.', "_"),
        if by_user { "_by_user" } else { "" }
    );
    Msg::ALL.iter().copied().find(|m| m.id() == id)
}

/// The actor in words, or `None` for an actor kind the page does not know.
fn actor_text(
    row: &AuditRow,
    names: &BTreeMap<String, String>,
) -> Result<Option<String>, NbmError> {
    Ok(match row.actor_kind.as_str() {
        "user" => Some(who(row.actor_id.as_deref(), names)?),
        "admin_socket" => Some(Msg::ActivityActorControlPlane.text()?.to_owned()),
        "system" => Some(Msg::ActivityActorSystem.text()?.to_owned()),
        "client" => Some(Msg::ActivityActorClient.text()?.to_owned()),
        _ => None,
    })
}

/// A member's display name, or "Someone" for an id that is not a member (or none).
fn who(id: Option<&str>, names: &BTreeMap<String, String>) -> Result<String, NbmError> {
    match id.and_then(|i| names.get(i)) {
        Some(name) => Ok(name.clone()),
        None => Msg::ActivitySomeone.text().map(str::to_owned),
    }
}

/// The member a row is about. The admin socket and recovery target the realm and carry the
/// member in `details.user_id`; every other writer targets the member.
fn member_of<'a>(row: &'a AuditRow, realm_id: &str) -> Option<&'a str> {
    match row.target.as_deref() {
        Some(t) if t == realm_id => row.member_id.as_deref(),
        t => t,
    }
}

/// `row` in plain words. `names` maps a user id to the member's display name.
///
/// # Errors
/// `internal` when the catalogue has no sentence for a known event, or a sentence takes a
/// placeholder other than `{actor}` or `{member}`.
pub fn sentence(
    row: &AuditRow,
    realm_id: &str,
    names: &BTreeMap<String, String>,
) -> Result<String, NbmError> {
    let unrecognised = || Msg::ActivityUnrecognised.fill(&[("event", &row.event)]);
    let Some(msg) = sentence_msg(&row.event, &row.actor_kind) else {
        return unrecognised();
    };
    let Some(actor) = actor_text(row, names)? else {
        return unrecognised();
    };
    let member = who(member_of(row, realm_id), names)?;
    let args: Vec<(&str, &str)> = msg
        .placeholders()
        .iter()
        .map(|p| match *p {
            "actor" => Ok(("actor", actor.as_str())),
            "member" => Ok(("member", member.as_str())),
            other => Err(NbmError::new(
                nbm_types::ErrorCode::Internal,
                None,
                format!(
                    "`{}` takes `{{{other}}}`; activity fills only actor and member",
                    msg.id()
                ),
                "report this as a bug",
            )),
        })
        .collect::<Result<_, _>>()?;
    msg.fill(&args)
}

/// The activity lines for `rows` (already newest first), in order.
///
/// # Errors
/// As [`sentence`].
pub fn lines(
    rows: &[AuditRow],
    realm_id: &str,
    names: &BTreeMap<String, String>,
) -> Result<Vec<ActivityLine>, NbmError> {
    rows.iter()
        .map(|r| {
            Ok(ActivityLine {
                at: r.at,
                text: sentence(r, realm_id, names)?,
            })
        })
        .collect()
}

#[cfg(test)]
#[path = "activity_tests.rs"]
mod tests;
