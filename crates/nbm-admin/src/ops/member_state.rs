//! `member.disable` and `member.enable` (contract §6.13), and the journaled, target-less
//! commit every member op shares. A retry of either op succeeds: it reports zero counts and
//! journals its `user.*` line again.
use super::commit_op::{self, Commit, Requester, Steps};
use super::member_effects::{disable, enable};
use super::realm_op::{hold, ready};
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::fault_point;
use crate::paths::Paths;
use nbm_journal::{Event, JournalFile};
use nbm_store::members::UserState;
use nbm_store::StoreError;
use nbm_types::{Clock, NbmError, RealmId, RealmSlug, UserId};
use rusqlite::Transaction;
use serde::Deserialize;
use serde_json::{json, Value};
use std::cell::Cell;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
    user_id: UserId,
}

/// One member op on one realm, with the realm locks held by the caller.
pub(crate) struct MemberOp {
    pub paths: Paths,
    pub clock: Arc<dyn Clock + Send + Sync>,
    pub who: Requester,
    pub args: Value,
    pub realm_id: RealmId,
    pub user: UserId,
}

impl MemberOp {
    pub(crate) fn new(ctx: &Ctx, req: &Request, realm_id: RealmId, user: UserId) -> Self {
        Self {
            paths: ctx.paths.clone(),
            clock: Arc::clone(&ctx.clock),
            who: Requester {
                actor: req.actor.clone(),
                request_id: req.id.clone(),
                system: false,
            },
            args: req.args.clone(),
            realm_id,
            user,
        }
    }

    /// Commits the op's one `user.*` line, whose `details` the hook returns, with its audit
    /// record. The hook runs the op's guards and store changes inside the commit's
    /// transaction; the line stands for every holding they end.
    ///
    /// # Errors
    /// A refusal from the hook (nothing is written), or anything the commit refuses.
    pub(crate) fn commit(
        &self,
        op: &str,
        event: Event,
        audit_event: &str,
        audit_details: Value,
        intent_rows: Option<Value>,
        hook: &dyn Fn(&Transaction) -> Result<Value, StoreError>,
    ) -> Result<(), NbmError> {
        let mut journal = JournalFile::open(&self.paths.realm_journal(&self.realm_id))?;
        let none = |_: &Transaction, _: i64| -> Result<(), StoreError> { Ok(()) };
        let subject = json!({"user_id": self.user.to_string()});
        let line = |tx: &Transaction| -> Result<Vec<(Event, Value, Value)>, StoreError> {
            Ok(vec![(event, subject.clone(), hook(tx)?)])
        };
        commit_op::run(
            Commit {
                paths: &self.paths,
                realm_id: self.realm_id,
                clock: &*self.clock,
                who: &self.who,
                op,
                args: &self.args,
                target: None,
                intent_rows,
                lines: Vec::new(),
                effects: &none,
                lines_from_effects: Some(&line),
                audit_event,
                audit_details,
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
        )
    }
}

pub async fn member_disable(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    set_state(ctx, req, UserState::Disabled).await
}

pub async fn member_enable(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    set_state(ctx, req, UserState::Active).await
}

async fn set_state(ctx: &Ctx, req: &Request, to: UserState) -> Result<Value, NbmError> {
    let a: Args = parse_args(&req.args)?;
    let held = hold(ctx, &a.realm).await?;
    let job = MemberOp::new(ctx, req, held.id, a.user_id);
    let out = ctx.pool.run(move || job.set_state(to)).await;
    drop(held);
    out
}

impl MemberOp {
    fn set_state(self, to: UserState) -> Result<Value, NbmError> {
        let now = self.clock.now();
        ready(&self.paths, &self.realm_id, now)?;
        let counts = Cell::new((0u64, 0u64, 0u64));
        let user = self.user;
        let hook = |tx: &Transaction| -> Result<Value, StoreError> {
            match to {
                UserState::Disabled => {
                    let e = disable(tx, &user, now)?;
                    counts.set((e.sessions_ended, e.families_revoked, e.invites_voided));
                    Ok(e.details())
                }
                UserState::Active => enable(tx, &user, now).map(|()| json!({})),
            }
        };
        let (op, event, audit, fault) = match to {
            UserState::Disabled => (
                "member.disable",
                Event::UserDisabled,
                "user.disabled",
                "member_disable.commit",
            ),
            UserState::Active => (
                "member.enable",
                Event::UserEnabled,
                "user.enabled",
                "member_enable.commit",
            ),
        };
        let details = json!({"user_id": user.to_string()});
        self.commit(op, event, audit, details, None, &hook)?;
        fault_point!(fault);
        let (sessions, families, invites) = counts.get();
        Ok(json!({
            "user_id": user.to_string(),
            "state": to.as_str(),
            "sessions_ended": sessions,
            "families_revoked": families,
            "invites_voided": invites,
        }))
    }
}
