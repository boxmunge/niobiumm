//! The follow-up commit after a rolled-forward `member.disable` or `member.reinvite`.
//!
//! Between the crash and the roll-forward, `front` may have given the member something new
//! (a session, a family, a gate session), because the store didn't show the op yet. The
//! roll-forward replays only what the intent recorded, so recovery then runs one ordinary
//! journaled commit, as `system` and without guards, that ends whatever is still left (see
//! `Holdings::left_after`): one journal line per revocation, and no commit at all when
//! nothing is left.
//!
//! The roll-forward swaps the op's intent for an open sweep intent (no lines) in one atomic
//! write, so a sweep that fails is retried like any unfinished intent; a sweep interrupted
//! after its lines rolls forward like any other op.
use super::{internal, Fail};
use crate::ctx::Ctx;
use crate::ops::commit_op::{self, Commit, Requester, Steps};
use crate::ops::member_effects::{
    end_reason, subject_str, Holdings, ReinviteRows, DISABLE_SWEEP, REINVITE_SWEEP,
};
use crate::paths::Paths;
use nbm_journal::{remove_intent, witness_intent_path, Event, IntentRecord, JournalFile, Origin};
use nbm_store::{open_store, Head, OpenMode, StoreError};
use nbm_types::{Clock, InviteId, RealmId, UserId};
use rusqlite::Transaction;
use serde_json::{json, Value};
use std::cell::Cell;

/// The audit event of a sweep that ended something.
const AUDIT_EVENT: &str = "user.holdings_ended";

/// Whether `op` is a sweep (so an open intent of it, without lines, is resumed).
pub(super) fn is_sweep(op: &str) -> bool {
    op == DISABLE_SWEEP || op == REINVITE_SWEEP
}

fn bad(id: &RealmId, what: String) -> Fail {
    Fail::Retry(internal(
        format!("the interrupted member op of {id} {what}"),
        "Report this as a bug; admin retries.",
    ))
}

/// The open sweep intent that must replace `rec`'s once it is rolled forward to `head`;
/// `None` for an op that needs no sweep.
pub(super) fn pending(
    id: &RealmId,
    rec: &IntentRecord,
    head: Head,
) -> Result<Option<IntentRecord>, Fail> {
    let (op, event) = match rec.op.as_str() {
        "member.disable" => (DISABLE_SWEEP, Event::UserDisabled),
        "member.reinvite" => (REINVITE_SWEEP, Event::UserReinvited),
        _ => return Ok(None),
    };
    let line = rec
        .lines
        .iter()
        .find(|l| l.origin == Origin::Admin && l.event == event)
        .ok_or_else(|| bad(id, format!("records no {} line", event.as_str())))?;
    let user = subject_str(line, "user_id")?;
    let keep = match op {
        REINVITE_SWEEP => {
            let rows: ReinviteRows = rec
                .rows
                .clone()
                .ok_or_else(|| bad(id, "records no rows".into()))
                .and_then(|r| {
                    serde_json::from_value(r)
                        .map_err(|e| bad(id, format!("records rows that do not parse: {e}")))
                })?;
            json!(rows.invite.invite_id.to_string())
        }
        _ => Value::Null,
    };
    Ok(Some(IntentRecord {
        op: op.into(),
        args_redacted: json!({"user_id": user, "keep_invite": keep}),
        target_config: None,
        head_before: head,
        lines: Vec::new(),
        staging_ids: Vec::new(),
        step: "sweep_pending".into(),
        kids: Vec::new(),
        rows: None,
    }))
}

/// The member and the kept invite an open sweep intent names.
fn target(id: &RealmId, rec: &IntentRecord) -> Result<(UserId, Option<InviteId>), Fail> {
    let a = &rec.args_redacted;
    let user = a
        .get("user_id")
        .and_then(Value::as_str)
        .and_then(|u| UserId::parse(u).ok())
        .ok_or_else(|| bad(id, format!("({}) names no member", rec.op)))?;
    let keep = match a.get("keep_invite") {
        Some(Value::Null) => None,
        Some(Value::String(s)) => Some(
            InviteId::parse(s).map_err(|_| bad(id, format!("({}) keeps a bad invite", rec.op)))?,
        ),
        _ => return Err(bad(id, format!("({}) has no keep_invite", rec.op))),
    };
    Ok((user, keep))
}

/// Runs the sweep an open sweep intent records: removes the intent when nothing is left
/// to end, otherwise commits the revocations (the commit removes the intent).
pub(super) fn run(
    paths: &Paths,
    clock: &dyn Clock,
    id: &RealmId,
    rec: &IntentRecord,
) -> Result<(), Fail> {
    let op = rec.op.as_str();
    let (user, keep) = target(id, rec)?;
    let reason = end_reason(op).ok_or_else(|| bad(id, format!("({op}) has no end reason")))?;
    let store = open_store(&paths.store(id), id, OpenMode::Admin)?;
    let left = store.read_tx(|tx| Holdings::left_after(tx, op, &user, keep.as_ref()))?;
    drop(store);
    if left.is_empty() {
        return drop_intent(paths, id);
    }
    let now = clock.now();
    // `front` may end the holdings between the read above and the commit's transaction:
    // then the hook aborts the transaction (no line, no audit) and the intent just goes.
    let nothing_left = Cell::new(false);
    let hook = |tx: &Transaction| -> Result<Vec<(Event, Value, Value)>, StoreError> {
        let left = Holdings::left_after(tx, op, &user, keep.as_ref())?;
        if left.is_empty() {
            nothing_left.set(true);
            return Err(StoreError::Refused(internal(
                "nothing is left to end".into(),
                "None needed.",
            )));
        }
        Ok(left.end(tx, &user, reason, now)?.lines)
    };
    let none = |_: &Transaction, _: i64| -> Result<(), StoreError> { Ok(()) };
    let mut journal = JournalFile::open(&paths.realm_journal(id))?;
    let committed = commit_op::run(
        Commit {
            paths,
            realm_id: *id,
            clock,
            who: &Requester::system(),
            op,
            args: &rec.args_redacted,
            target: None,
            intent_rows: None,
            lines: Vec::new(),
            effects: &none,
            lines_from_effects: Some(&hook),
            audit_event: AUDIT_EVENT,
            audit_details: json!({"user_id": user.to_string(), "reason": reason}),
            write_file: false,
            kids: Vec::new(),
            steps: Steps {
                intent_fault: None,
                config_fault: "",
                signer: None,
                signer_fault: "",
            },
        },
        &mut journal,
    );
    match committed {
        Err(_) if nothing_left.get() => drop_intent(paths, id),
        other => Ok(other?),
    }
}

/// Removes the open sweep intent of a sweep with nothing to end.
fn drop_intent(paths: &Paths, id: &RealmId) -> Result<(), Fail> {
    let dir = paths.witness_dir();
    remove_intent(&dir, id).map_err(|e| {
        Fail::Retry(internal(
            format!("{}: {e}", witness_intent_path(&dir, id).display()),
            "Check the witness directory permissions and disk space; admin retries.",
        ))
    })
}

/// Runs an open sweep intent on the worker pool.
pub(super) async fn resume(ctx: &Ctx, id: RealmId, rec: IntentRecord) -> Result<(), Fail> {
    let (paths, clock) = (ctx.paths.clone(), std::sync::Arc::clone(&ctx.clock));
    ctx.pool.run(move || run(&paths, &*clock, &id, &rec)).await
}
