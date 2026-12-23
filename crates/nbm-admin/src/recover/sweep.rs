//! What a rolled-forward `member.disable` or `member.reinvite` must still end.
//!
//! Between the crash and the roll-forward, `front` may have given the member something new
//! (a session, a family, a gate session), because the store didn't show the op yet. The
//! roll-forward ends whatever is still left (see `Holdings::left_after`) in its own store
//! transaction, without guards and without journal lines: the op's recorded `user.*` line
//! already stands for every holding the member loses, so what the roll-forward ends never
//! depends on how much the member gained. A `system` audit record counts what it ended.
//!
//! An earlier version left an open sweep intent (no lines) for this instead; such an intent
//! is finished the same way, in one store transaction, and then removed.
use super::{internal, Fail};
use crate::ctx::Ctx;
use crate::ops::member_effects::{
    end_reason, subject_str, Ended, Holdings, ReinviteRows, DISABLE_SWEEP, REINVITE_SWEEP,
};
use crate::paths::Paths;
use nbm_journal::{remove_intent, witness_intent_path, Event, IntentRecord, Origin};
use nbm_store::audit::{append, AuditEntry};
use nbm_store::{open_store, OpenMode, StoreError};
use nbm_types::{Clock, InviteId, RealmId, UserId};
use rusqlite::Transaction;
use serde_json::{json, Value};

/// The audit event of a sweep that ended something.
const AUDIT_EVENT: &str = "user.holdings_ended";

/// Whether `op` is a sweep left open by an earlier version (resumed, not discarded).
pub(super) fn is_sweep(op: &str) -> bool {
    op == DISABLE_SWEEP || op == REINVITE_SWEEP
}

fn bad(id: &RealmId, what: String) -> Fail {
    Fail::Retry(internal(
        format!("the interrupted member op of {id} {what}"),
        "Report this as a bug; admin retries.",
    ))
}

/// What one sweep ends: the sweep op (which picks the holdings and the reason), the member,
/// the invite a reinvite keeps, and the time of the op's own line (none for an open sweep
/// intent).
pub(super) struct Sweep {
    op: &'static str,
    user: UserId,
    keep: Option<InviteId>,
    at: Option<i64>,
}

impl Sweep {
    /// The sweep a rolled-forward `rec` needs; `None` for an op that needs none.
    pub(super) fn after(id: &RealmId, rec: &IntentRecord) -> Result<Option<Self>, Fail> {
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
        let user = UserId::parse(subject_str(line, "user_id")?)
            .map_err(|_| bad(id, format!("({}) names no member", rec.op)))?;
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
                Some(rows.invite.invite_id)
            }
            _ => None,
        };
        Ok(Some(Self {
            op,
            user,
            keep,
            at: Some(line.at),
        }))
    }

    /// The sweep an open sweep intent names.
    fn open(id: &RealmId, rec: &IntentRecord) -> Result<Self, Fail> {
        let op = match rec.op.as_str() {
            DISABLE_SWEEP => DISABLE_SWEEP,
            REINVITE_SWEEP => REINVITE_SWEEP,
            other => return Err(bad(id, format!("({other}) is not a sweep"))),
        };
        let a = &rec.args_redacted;
        let user = a
            .get("user_id")
            .and_then(Value::as_str)
            .and_then(|u| UserId::parse(u).ok())
            .ok_or_else(|| bad(id, format!("({op}) names no member")))?;
        let keep = match a.get("keep_invite") {
            Some(Value::Null) => None,
            Some(Value::String(s)) => Some(
                InviteId::parse(s).map_err(|_| bad(id, format!("({op}) keeps a bad invite")))?,
            ),
            _ => return Err(bad(id, format!("({op}) has no keep_invite"))),
        };
        Ok(Self {
            op,
            user,
            keep,
            at: None,
        })
    }

    /// Ends what is left, in `tx`, and returns the counts.
    ///
    /// # Errors
    /// A store failure.
    fn end(&self, tx: &Transaction, now: i64) -> Result<Ended, StoreError> {
        let reason = end_reason(self.op)
            .ok_or_else(|| StoreError::Tampered(format!("{} has no end reason", self.op)))?;
        Holdings::left_after(tx, self.op, &self.user, self.keep.as_ref())?.end(tx, reason, now)
    }

    /// Ends what is left, in `tx`. With `audit` (the op's own transaction had committed),
    /// records a `system` audit entry when anything ended.
    ///
    /// # Errors
    /// A store failure.
    pub(super) fn run_in(
        &self,
        tx: &Transaction,
        id: &RealmId,
        now: i64,
        audit: bool,
    ) -> Result<(), StoreError> {
        // An op whose own transaction never committed is redone at its line's time; what
        // is left after one that committed was gained since, and ends now.
        let now = match (audit, self.at) {
            (false, Some(at)) => at,
            _ => now,
        };
        let ended = self.end(tx, now)?;
        if !audit || ended.is_empty() {
            return Ok(());
        }
        let details = json!({
            "user_id": self.user.to_string(),
            "reason": end_reason(self.op),
            "sessions_ended": ended.sessions_ended,
            "families_revoked": ended.families_revoked,
            "invites_voided": ended.invites_voided,
        });
        let entry = AuditEntry {
            at: now,
            actor_kind: "system".into(),
            actor_id: None,
            event: AUDIT_EVENT.into(),
            target: Some(id.to_string()),
            source_ip: None,
            request_id: None,
            details,
        };
        append(tx, &entry).map(drop)
    }
}

/// Finishes an open sweep intent: ends what is left in one store transaction, then removes
/// the intent.
pub(super) fn run(
    paths: &Paths,
    clock: &dyn Clock,
    id: &RealmId,
    rec: &IntentRecord,
) -> Result<(), Fail> {
    let sweep = Sweep::open(id, rec)?;
    let mut store = open_store(&paths.store(id), id, OpenMode::Admin)?;
    let now = clock.now();
    store.write_tx(|tx| sweep.run_in(tx, id, now, true))?;
    drop(store);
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
