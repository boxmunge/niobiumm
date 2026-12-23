//! What `member.disable`, `member.enable` and `member.reinvite` do inside their commit
//! transaction: the guards, the store changes and one journal line per revocation. The
//! guards read in the same transaction as the change, so `front` can't slip a change in
//! between the check and the commit.
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nbm_journal::{Event, JournalLine};
use nbm_store::member_admin::{self, may_reinvite, HoldingIds, Refusal};
pub(crate) use nbm_store::member_admin::{REASON_DISABLED, REASON_REINVITED};
use nbm_store::members::{
    clear_user_access, credential_ids, delete_credentials, end_session, insert_invite,
    orphaned_gids, orphaned_sids, pending_invite_ids_for, set_state, user_facts, void_invite,
    NewInvite, UserState,
};
use nbm_store::StoreError;
use nbm_types::{pointer_push, ErrorCode, InviteId, NbmError, UserId};
use rusqlite::Transaction;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The follow-up commit recovery runs after rolling a `member.disable` forward: it ends
/// whatever the member gained between the crash and the roll-forward.
pub(crate) const DISABLE_SWEEP: &str = "member.disable_sweep";
/// The same after a `member.reinvite`.
pub(crate) const REINVITE_SWEEP: &str = "member.reinvite_sweep";

/// The reason an op's session/family revocations carry; `None` for any other op.
/// Recovery of an interrupted member op reads it.
pub(crate) fn end_reason(op: &str) -> Option<&'static str> {
    match op {
        "member.disable" | DISABLE_SWEEP => Some(REASON_DISABLED),
        "member.reinvite" | REINVITE_SWEEP => Some(REASON_REINVITED),
        _ => None,
    }
}

/// The journal lines of every holding ended, and how many of each kind.
#[derive(Debug, Default)]
pub(crate) struct Ended {
    pub lines: Vec<(Event, Value, Value)>,
    pub sessions_ended: u64,
    pub families_revoked: u64,
    pub invites_voided: u64,
}

fn len(n: usize) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(|_| StoreError::Tampered("a holding count exceeds u64".into()))
}

/// Holdings of one member to end: [`HoldingIds`] plus the admin journal lines for them.
#[derive(Debug, Default)]
pub(crate) struct Holdings(HoldingIds);

impl Holdings {
    /// What a recovered `op` (a sweep) must still end for `user`. After a disable that is
    /// every live holding. After a reinvite it is the sessions and families whose passkey
    /// is gone and every bound invite but `keep` (the reinvite's own), so a sign-in through
    /// the new invite survives (unless the member has been disabled since: then it too).
    ///
    /// # Errors
    /// `Tampered` for an op that is not a sweep, or a reinvite sweep without `keep`;
    /// otherwise a store failure.
    pub(crate) fn left_after(
        tx: &Transaction,
        op: &str,
        user: &UserId,
        keep: Option<&InviteId>,
    ) -> Result<Self, StoreError> {
        match (op, keep) {
            (DISABLE_SWEEP, None) => Ok(Self(HoldingIds::live(tx, user)?)),
            // A member disabled since the crash keeps no invite: everything live is voided.
            (REINVITE_SWEEP, Some(_))
                if user_facts(tx, user)?.is_some_and(|f| f.state == UserState::Disabled) =>
            {
                Ok(Self(HoldingIds::live(tx, user)?))
            }
            (REINVITE_SWEEP, Some(keep)) => Ok(Self(HoldingIds {
                sids: orphaned_sids(tx, user)?,
                gids: orphaned_gids(tx, user)?,
                invites: pending_invite_ids_for(tx, user)?
                    .into_iter()
                    .filter(|i| i != keep)
                    .collect(),
            })),
            _ => Err(StoreError::Tampered(format!(
                "{op} is not a member sweep, or its kept invite is wrong"
            ))),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Ends these holdings with `reason`. Returns one line per revocation: `session.ended`
    /// (sid order), `family.revoked` (gid order), then `invite.voided` (invite_id order).
    ///
    /// # Errors
    /// `Sqlite` on failure.
    pub(crate) fn end(
        &self,
        tx: &Transaction,
        user: &UserId,
        reason: &'static str,
        now: i64,
    ) -> Result<Ended, StoreError> {
        self.0.end(tx, reason, now)?;
        Ended::of(&self.0, user, reason)
    }
}

impl Ended {
    /// The lines and counts for holdings just ended with `reason`.
    fn of(ids: &HoldingIds, user: &UserId, reason: &str) -> Result<Self, StoreError> {
        let mut lines = Vec::new();
        for sid in &ids.sids {
            let subject = json!({"user_id": user.to_string(), "sid": sid.to_string()});
            lines.push((Event::SessionEnded, subject, json!({})));
        }
        for gid in &ids.gids {
            let subject = json!({"gid": gid.to_string(), "reason": reason});
            lines.push((Event::FamilyRevoked, subject, json!({})));
        }
        for id in &ids.invites {
            let subject = json!({"invite_id": id.to_string()});
            lines.push((Event::InviteVoided, subject, json!({})));
        }
        Ok(Self {
            lines,
            sessions_ended: len(ids.sids.len())?,
            families_revoked: len(ids.gids.len())?,
            invites_voided: len(ids.invites.len())?,
        })
    }
}

/// A refusal in the socket's wording.
fn refuse(code: ErrorCode, message: String, fix: &str) -> StoreError {
    StoreError::Refused(NbmError::new(
        code,
        Some(pointer_push("/args", "user_id")),
        message,
        fix,
    ))
}

/// The socket's error for a refusal of `op`, in its contract wording. The member's name is
/// read again in the same transaction (nothing was written).
fn refused(tx: &Transaction, user: &UserId, r: Refusal) -> Result<StoreError, StoreError> {
    let name = || -> Result<String, StoreError> {
        Ok(user_facts(tx, user)?
            .ok_or_else(|| StoreError::Tampered(format!("member {user} vanished mid-guard")))?
            .display_name)
    };
    Ok(match r {
        Refusal::NoSuchMember => refuse(
            ErrorCode::InvalidValue,
            format!("The realm has no member with user_id `{user}`."),
            "Check the user_id with member.list.",
        ),
        Refusal::LastActiveAdmin => refuse(
            ErrorCode::Conflict,
            format!(
                "{} is the realm's last active admin, so disabling them would leave nobody to administer it.",
                name()?
            ),
            "Invite another admin first (invite.create with realm_admin: true), then disable this one.",
        ),
        Refusal::Disabled => refuse(
            ErrorCode::Conflict,
            format!(
                "{} is disabled. Enable them first, then send the new invitation.",
                name()?
            ),
            "Run member.enable, then member.reinvite.",
        ),
        Refusal::LastSignableAdmin => refuse(
            ErrorCode::Conflict,
            format!(
                "{} is the only realm admin who can sign in, and a new invitation would remove their passkeys. Invite another admin first.",
                name()?
            ),
            "Run invite.create with realm_admin: true, let them enrol, then reinvite this admin.",
        ),
    })
}

/// Disables `user` and ends everything they hold. Disabling a disabled member ends
/// whatever is still live (normally nothing) and changes nothing else.
///
/// # Errors
/// `Refused` (`invalid_value`) for an unknown member, or (`conflict`) when the member is
/// the realm's last active admin; otherwise a store failure.
pub(crate) fn disable(tx: &Transaction, user: &UserId, now: i64) -> Result<Ended, StoreError> {
    match member_admin::disable(tx, user, now)? {
        Ok(d) => Ended::of(&d.ended, user, REASON_DISABLED),
        Err(r) => Err(refused(tx, user, r)?),
    }
}

/// Makes `user` active again; nothing they lost comes back.
///
/// # Errors
/// `Refused` (`invalid_value`) for an unknown member; otherwise a store failure.
pub(crate) fn enable(tx: &Transaction, user: &UserId, now: i64) -> Result<(), StoreError> {
    match member_admin::enable(tx, user, now)? {
        Ok(_) => Ok(()),
        Err(r) => Err(refused(tx, user, r)?),
    }
}

/// What `member.reinvite` records in its intent: the invite it inserts and the ids (never
/// the keys) of the passkeys it deletes, base64url. Recovery deletes exactly these, so a
/// passkey enrolled after a crash survives the roll-forward.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReinviteRows {
    pub invite: NewInvite,
    pub credential_ids: Vec<String>,
}

impl ReinviteRows {
    pub(crate) fn new(invite: NewInvite, ids: &[Vec<u8>]) -> Self {
        let credential_ids = ids.iter().map(|id| URL_SAFE_NO_PAD.encode(id)).collect();
        Self {
            invite,
            credential_ids,
        }
    }

    fn ids(&self) -> Result<Vec<Vec<u8>>, StoreError> {
        self.credential_ids
            .iter()
            .map(|id| {
                URL_SAFE_NO_PAD.decode(id).map_err(|_| {
                    StoreError::Tampered(format!(
                        "the reinvite intent records a credential id that is not base64url: {id}"
                    ))
                })
            })
            .collect()
    }
}

/// Removes `user`'s passkeys (exactly those `rows` lists, read before the commit), ends
/// everything they hold (voiding any earlier bound invite) and inserts `rows.invite`.
/// Returns what ended and how many passkeys were removed.
///
/// # Errors
/// `Refused` (`invalid_value`) for an unknown member, (`conflict`) for a disabled member,
/// the realm's last admin who can sign in, or a passkey enrolled since `rows` was read;
/// otherwise a store failure.
pub(crate) fn reinvite(
    tx: &Transaction,
    user: &UserId,
    rows: &ReinviteRows,
    now: i64,
) -> Result<(Ended, u64), StoreError> {
    let f = match may_reinvite(tx, user)? {
        Ok(f) => f,
        Err(r) => return Err(refused(tx, user, r)?),
    };
    let removed = delete_credentials(tx, user, &rows.ids()?)?;
    if !credential_ids(tx, user)?.is_empty() {
        return Err(refuse(
            ErrorCode::Conflict,
            format!(
                "{} enrolled a passkey while the new invitation was being prepared, so it was not sent.",
                f.display_name
            ),
            "Run member.reinvite again.",
        ));
    }
    clear_user_access(tx, user)?;
    let held = HoldingIds::live(tx, user)?;
    held.end(tx, REASON_REINVITED, now)?;
    let ended = Ended::of(&held, user, REASON_REINVITED)?;
    insert_invite(tx, &rows.invite)?;
    Ok((ended, removed))
}

/// The store change one recorded admin line of a member op stands for.
#[derive(Debug)]
enum LineEffect {
    Disable(UserId),
    Enable(UserId),
    Reinvite(UserId),
    EndSession(String, &'static str),
    VoidInvite(InviteId),
}

fn line_tampered(line: &JournalLine, what: &str) -> StoreError {
    StoreError::Tampered(format!(
        "recorded {} line seq {} {what}",
        line.event.as_str(),
        line.seq
    ))
}

/// A string member of a recorded line's subject.
///
/// # Errors
/// `Tampered` when it is missing or not a string.
pub(crate) fn subject_str<'a>(line: &'a JournalLine, key: &str) -> Result<&'a str, StoreError> {
    line.subject
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| line_tampered(line, &format!("has no {key}")))
}

fn subject_user(line: &JournalLine) -> Result<UserId, StoreError> {
    UserId::parse(subject_str(line, "user_id")?)
        .map_err(|_| line_tampered(line, "has a user_id that does not parse"))
}

/// What a recorded line of `op` asks recovery to do; `None` for a line that isn't a member
/// effect.
fn parse_line(op: &str, line: &JournalLine) -> Result<Option<LineEffect>, StoreError> {
    Ok(Some(match line.event {
        Event::UserDisabled => LineEffect::Disable(subject_user(line)?),
        Event::UserEnabled => LineEffect::Enable(subject_user(line)?),
        Event::UserReinvited => LineEffect::Reinvite(subject_user(line)?),
        Event::SessionEnded => {
            let reason = end_reason(op).ok_or_else(|| {
                line_tampered(line, &format!("is recorded by {op}, which ends no session"))
            })?;
            LineEffect::EndSession(subject_str(line, "sid")?.to_owned(), reason)
        }
        Event::InviteVoided => LineEffect::VoidInvite(
            InviteId::parse(subject_str(line, "invite_id")?)
                .map_err(|_| line_tampered(line, "has an invite_id that does not parse"))?,
        ),
        _ => return Ok(None),
    }))
}

/// The store rows `op` recorded in its intent: `member.reinvite`'s invite and passkey ids,
/// nothing for any other op.
fn parse_rows(op: &str, rows: Option<&Value>) -> Result<Option<ReinviteRows>, StoreError> {
    let bad = |what: &str| StoreError::Tampered(format!("the intent of {op} {what}"));
    match (op, rows) {
        ("member.reinvite", Some(v)) => serde_json::from_value(v.clone())
            .map(Some)
            .map_err(|e| bad(&format!("records rows that do not parse: {e}"))),
        ("member.reinvite", None) => Err(bad("records no rows")),
        (_, None) => Ok(None),
        (_, Some(_)) => Err(bad("records rows, but the op creates none")),
    }
}

/// Sets `user`'s state unless it already holds it, as the live op does.
fn ensure_state(
    tx: &Transaction,
    user: &UserId,
    to: UserState,
    now: i64,
) -> Result<(), StoreError> {
    let facts = user_facts(tx, user)?.ok_or_else(|| {
        StoreError::Tampered(format!(
            "the recorded member {user} is missing from the store"
        ))
    })?;
    if facts.state != to {
        set_state(tx, user, to, now)?;
    }
    Ok(())
}

/// The store effect of one recorded admin line of a member op (idempotent), with the same
/// primitives as the live op (`member.reinvite` deletes the passkeys after the lines, which
/// recovery's rows step also does; the effects commute): `user.disabled` sets the state and clears
/// access, `user.enabled` sets the state, `user.reinvited` clears access (the passkeys it
/// removed are in the intent's rows, see [`recover_rows`]), `session.ended` ends that
/// session with the op's reason and `invite.voided` voids that invite. Any other event is
/// left to the caller. `now` is the line's own time.
///
/// # Errors
/// `Tampered` for a line recovery can't apply (`session.ended` under an op that ends no
/// session, a missing or unparseable id, a missing member); otherwise a store failure.
pub(crate) fn recover_line(
    tx: &Transaction,
    op: &str,
    line: &JournalLine,
    now: i64,
) -> Result<(), StoreError> {
    match parse_line(op, line)? {
        None => Ok(()),
        Some(LineEffect::Disable(u)) => {
            ensure_state(tx, &u, UserState::Disabled, now)?;
            clear_user_access(tx, &u)
        }
        Some(LineEffect::Enable(u)) => ensure_state(tx, &u, UserState::Active, now),
        Some(LineEffect::Reinvite(u)) => clear_user_access(tx, &u),
        Some(LineEffect::EndSession(sid, reason)) => end_session(tx, &sid, reason, now),
        Some(LineEffect::VoidInvite(id)) => void_invite(tx, &id, now),
    }
}

/// Re-applies the rows `op` recorded in its intent (idempotent): for `member.reinvite`,
/// deletes the invite's user's passkeys and inserts the new bound invite. When the op's own
/// store transaction `committed`, only the recorded passkeys go: one enrolled since came
/// through the new invite. When it never committed, the new invite was never in the store,
/// so every passkey the member holds now is one the reinvite must remove. The invite must be
/// bound to the user of the op's `user.reinvited` line in `lines`.
///
/// # Errors
/// `Tampered` when `member.reinvite`'s rows are missing or malformed, its invite is bound
/// to nobody or to a user other than the line's, or another op recorded rows; otherwise a
/// store failure.
pub(crate) fn recover_rows(
    tx: &Transaction,
    op: &str,
    rows: Option<&Value>,
    lines: &[JournalLine],
    committed: bool,
) -> Result<(), StoreError> {
    let Some(rows) = parse_rows(op, rows)? else {
        return Ok(());
    };
    let user = rows.invite.for_user_id.ok_or_else(|| {
        StoreError::Tampered(format!(
            "the intent of {op} records an invite bound to nobody"
        ))
    })?;
    let reinvited = lines
        .iter()
        .find(|l| l.event == Event::UserReinvited)
        .ok_or_else(|| {
            StoreError::Tampered(format!("the journal lines of {op} have no user.reinvited"))
        })?;
    if subject_user(reinvited)? != user {
        return Err(line_tampered(
            reinvited,
            "names a different member from the intent's invite",
        ));
    }
    let ids = if committed {
        rows.ids()?
    } else {
        credential_ids(tx, &user)?
    };
    delete_credentials(tx, &user, &ids)?;
    insert_invite(tx, &rows.invite)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_reason_names_the_revoking_ops_only() {
        assert_eq!(end_reason("member.disable"), Some(REASON_DISABLED));
        assert_eq!(end_reason("member.reinvite"), Some(REASON_REINVITED));
        assert_eq!(end_reason("member.enable"), None);
        assert_eq!(end_reason("client.rotate"), None);
    }

    fn recorded(event: Event, subject: Value) -> JournalLine {
        serde_json::from_value(json!({
            "jv": 1, "seq": 7, "at": 100, "origin": "admin",
            "realm_id": "rlm_01jf0000000000000000000000", "event": event.as_str(),
            "subject": subject, "actor": {"kind": "system"}, "details": {},
            "prev": "0".repeat(64), "hash": "0".repeat(64),
        }))
        .unwrap()
    }

    fn tampered<T: std::fmt::Debug>(r: Result<T, StoreError>) -> bool {
        matches!(r, Err(StoreError::Tampered(_)))
    }

    #[test]
    fn session_ended_under_an_op_that_ends_none_is_tampered() {
        let sid = "01jf5500000000000000000001";
        let line = recorded(Event::SessionEnded, json!({"user_id": sid, "sid": sid}));
        assert!(tampered(parse_line("member.enable", &line)));
        assert!(parse_line("member.disable", &line).is_ok());
    }

    #[test]
    fn rows_belong_to_reinvite_only() {
        let invite = NewInvite {
            invite_id: InviteId::parse("inv_01jf7700000000000000000001").unwrap(),
            token_hash: [7; 32],
            roles: Vec::new(),
            realm_admin: false,
            name_hint: None,
            for_user_id: Some(UserId::parse("01jf1000000000000000000001").unwrap()),
            created_by: "operator:test".into(),
            created_at: 1,
            expires_at: 2,
        };
        let rows = serde_json::to_value(ReinviteRows::new(invite, &[vec![1, 2, 255]])).unwrap();
        assert_eq!(rows["credential_ids"], json!(["AQL_"]));
        let parsed = parse_rows("member.reinvite", Some(&rows)).unwrap().unwrap();
        assert_eq!(parsed.ids().unwrap(), vec![vec![1, 2, 255]]);
        assert!(tampered(parse_rows("member.disable", Some(&rows))));
        assert!(tampered(parse_rows("member.reinvite", None)));
        assert!(tampered(parse_rows(
            "member.reinvite",
            Some(&json!({"invite": {}}))
        )));
        let mut extra = rows.clone();
        extra["other"] = json!(1);
        assert!(tampered(parse_rows("member.reinvite", Some(&extra))));
        assert!(parse_rows("member.enable", None).unwrap().is_none());
    }

    #[test]
    fn unparseable_user_id_is_tampered() {
        let line = recorded(Event::UserDisabled, json!({"user_id": "nope"}));
        assert!(tampered(parse_line("member.disable", &line)));
    }
}
