//! The journaled key change `keys.rotate` and the maintenance tick share (spec §10): an
//! intent, the signer's new keys, the new configuration, the signer's activate and delete
//! steps, and the journal line. The caller holds the realm (see `realm_op`). Every
//! configuration written here keeps one active key (with `activated_at`) and one next key,
//! or a ready realm would read as awaiting finalise.
use super::apply::unsigned_now;
use super::commit_op::{self, write_open_intent, OpenIntent, Requester, Steps};
use super::realm_op::{no_open_intent, ready};
use super::signer_ops::{generate_key, with_signer, Bridge};
use crate::ctx::Ctx;
use crate::fault_point;
use crate::paths::Paths;
use nbm_journal::{read_intent, remove_intent, Event, JournalFile};
use nbm_jws::PublicJwk;
use nbm_proto::SignerRequest;
use nbm_store::RealmConfig;
use nbm_types::{Clock, NbmError, RealmId};
use serde_json::{json, Value};
use std::sync::Arc;

/// What a key change does to a realm.
#[derive(Clone)]
pub(crate) struct Plan {
    pub target: RealmConfig,
    /// The key the signer activates, and the journal's `keys.rotated` line names. `None`:
    /// no key becomes active and nothing is journaled.
    pub new_active: Option<String>,
    /// The previous active key, when it is retiring rather than retired.
    pub retiring_kid: Option<String>,
    pub next_kid: Option<String>,
    /// Kids whose private keys the signer deletes.
    pub delete: Vec<String>,
}

/// One kind of key change.
pub(crate) struct Change<'a> {
    /// The intent's op name and the audit event.
    pub op: &'static str,
    pub audit_event: &'static str,
    /// How many new keys the signer makes first.
    pub fresh: usize,
    /// Whether the change applies to the configuration now in force (checked under the
    /// realm's locks: a tick that lost a race changes nothing).
    pub due: &'a (dyn Fn(&RealmConfig, u64) -> bool + Sync),
    /// The configuration after the change, from the configuration in force, the new keys
    /// and the time.
    pub plan: &'a (dyn Fn(&RealmConfig, Vec<PublicJwk>, u64) -> Plan + Sync),
}

/// Runs the change; `None` when it isn't due.
///
/// # Errors
/// The realm isn't ready, the signer refuses, or the commit does (an intent that has lines
/// then stays for recovery and the tick's retry).
pub(crate) async fn run(
    ctx: &Ctx,
    id: RealmId,
    who: &Requester,
    args: &Value,
    change: Change<'_>,
) -> Result<Option<Plan>, NbmError> {
    let paths = ctx.paths.clone();
    let (clock, now_i) = (Arc::clone(&ctx.clock), ctx.clock.now());
    let now = unsigned_now(now_i)?;
    // Step 6: the intent first, then the signer makes the keys.
    let (p, a, op) = (paths.clone(), args.clone(), change.op);
    let (current, _) = ctx
        .pool
        .run(move || -> Result<_, NbmError> {
            no_open_intent(&p, &id, &id.to_string())?;
            let (current, found) = ready(&p, &id, now_i)?;
            let head = found.journal.map(|j| j.head).ok_or_else(|| {
                NbmError::internal(
                    "The realm journal could not be read.",
                    "Check the realm with health; restore it if its journal is damaged.",
                )
            })?;
            Ok((current, head))
        })
        .await?;
    if !(change.due)(&current, now) {
        return Ok(None);
    }
    // The op's line follows every row staged before it starts: journal them first, as the
    // intent written next leaves no room for a flush. Rows staged later, while the signer
    // makes the keys, may follow the line instead (`run_key_change`), so they can't make
    // the commit refuse. Under the flush stop, a key change the owner asked for, or one
    // that makes no keys and so journals no line of its own (the tick's retire and prune),
    // leaves the rows staged: its line commutes with every staged row, and its commit takes
    // at most one batch ahead of it. A scheduled rotation waits instead.
    let leave = !who.system || change.fresh == 0;
    let (p, a2, drain_clock) = (paths.clone(), a.clone(), Arc::clone(&clock));
    let head = ctx
        .pool
        .run(move || -> Result<_, NbmError> {
            let head = crate::flush::drain_blocking(&p, id, &*drain_clock, leave)?;
            let intent = OpenIntent {
                op,
                args: &a2,
                target: None,
                head_before: head,
                kids: Vec::new(),
                step: "intent",
            };
            write_open_intent(&p, &id, intent).map(|()| head)
        })
        .await?;
    fault_point!("keys_rotate.intent");
    let mut made = Vec::new();
    let mut generated = Ok(());
    for _ in 0..change.fresh {
        match generate_key(ctx, id).await {
            Ok(k) => made.push(k),
            Err(e) => {
                generated = Err(e);
                break;
            }
        }
    }
    let kids: Vec<String> = made.iter().map(|k| k.kid.clone()).collect();
    if let Err(e) = generated {
        abandon(ctx, &paths, &id, kids).await;
        return Err(e);
    }
    let plan = (change.plan)(&current, made, now);
    let (p, a2) = (paths.clone(), a.clone());
    let (kid_list, target) = (kids.clone(), plan.target.clone());
    let saved = ctx
        .pool
        .run(move || {
            let intent = OpenIntent {
                op,
                args: &a2,
                target: Some(&target),
                head_before: head,
                kids: kid_list,
                step: "keys",
            };
            write_open_intent(&p, &id, intent)
        })
        .await;
    if let Err(e) = saved {
        abandon(ctx, &paths, &id, kids).await;
        return Err(e);
    }
    let committed = {
        let job = Job {
            paths: paths.clone(),
            who: who.clone(),
            args: a,
            plan: plan.clone(),
            op,
            audit_event: change.audit_event,
            kids: kids.clone(),
        };
        with_signer(ctx, move |bridge| job.run(&*clock, bridge)).await
    };
    if let Err(e) = committed {
        // A commit that refused before writing its own intent has changed nothing visible.
        let p = paths.clone();
        let untouched = ctx
            .pool
            .run(move || {
                matches!(read_intent(&p.witness_dir(), &id), Ok(Some(rec)) if rec.lines.is_empty())
            })
            .await;
        if untouched {
            abandon(ctx, &paths, &id, kids).await;
        }
        return Err(e);
    }
    fault_point!("keys_rotate.commit");
    Ok(Some(plan))
}

/// Drops an intent that changed nothing visible and deletes the keys made for it.
async fn abandon(ctx: &Ctx, paths: &Paths, id: &RealmId, kids: Vec<String>) {
    if !kids.is_empty() {
        let del = SignerRequest::KeyDelete {
            realm_id: *id,
            kids,
        };
        if let Err(e) = ctx.signer.call(del).await {
            eprintln!(
                "admin: the keys made for the abandoned key change of {id} were not deleted: {e}"
            );
        }
    }
    let p = paths.clone();
    let id = *id;
    let removed = ctx
        .pool
        .run(move || remove_intent(&p.witness_dir(), &id))
        .await;
    if let Err(e) = removed {
        eprintln!("admin: the intent of the abandoned key change of {id} was not removed: {e}");
    }
}

struct Job {
    paths: Paths,
    who: Requester,
    args: Value,
    plan: Plan,
    op: &'static str,
    audit_event: &'static str,
    kids: Vec<String>,
}

impl Job {
    fn run(self, clock: &dyn Clock, bridge: &Bridge) -> Result<(), NbmError> {
        let (id, plan) = (self.plan.target.realm.realm_id, &self.plan);
        let mut journal = JournalFile::open(&self.paths.realm_journal(&id))?;
        let lines = plan
            .new_active
            .iter()
            .map(|kid| (Event::KeysRotated, json!({"active_kid": kid}), json!({})))
            .collect();
        let steps = || {
            let mut reqs = Vec::new();
            if let Some(kid) = &plan.new_active {
                reqs.push(SignerRequest::KeyActivate {
                    realm_id: id,
                    kid: kid.clone(),
                });
            }
            if !plan.delete.is_empty() {
                reqs.push(SignerRequest::KeyDelete {
                    realm_id: id,
                    kids: plan.delete.clone(),
                });
            }
            bridge.run(reqs)
        };
        commit_op::run_key_change(
            commit_op::Commit {
                paths: &self.paths,
                realm_id: id,
                clock,
                who: &self.who,
                op: self.op,
                args: &self.args,
                target: Some(&plan.target),
                intent_rows: None,
                lines,
                effects: &|_, _| Ok(()),
                lines_from_effects: None,
                audit_event: self.audit_event,
                audit_details: json!({"active_kid": plan.new_active, "next_kid": plan.next_kid,
                    "retired_kids": plan.delete, "args": self.args}),
                write_file: true,
                kids: self.kids.clone(),
                steps: Steps {
                    intent_fault: None,
                    config_fault: "keys_rotate.config",
                    signer: Some(&steps),
                    signer_fault: "keys_rotate.signer",
                },
            },
            &mut journal,
        )
    }
}
