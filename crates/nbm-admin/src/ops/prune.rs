//! `realm.prune` (contract §6.8): purges disabled roles and their assignments.
use super::apply::{unsigned_now, Requester};
use super::commit_op::{self, Steps};
use super::realm_op::{hold, ready};
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::fault_point;
use crate::paths::Paths;
use nbm_journal::{Event, JournalFile};
use nbm_store::{RoleState, StoreError};
use nbm_types::{Clock, ErrorCode, NbmError, RealmId, RealmSlug, RoleName};
use rusqlite::Transaction;
use serde::Deserialize;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
    roles: Option<Vec<RoleName>>,
}

pub async fn realm_prune(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    let a: Args = parse_args(&req.args)?;
    if a.roles.as_ref().is_some_and(Vec::is_empty) {
        return Err(NbmError::new(
            ErrorCode::InvalidValue,
            Some("/args/roles".into()),
            "`roles` is empty; it must name at least one role, or be left out to purge every disabled role.",
            "Name the roles to purge, or omit `roles`.",
        ));
    }
    let held = hold(ctx, &a.realm).await?;
    let job = Job {
        paths: ctx.paths.clone(),
        clock: Arc::clone(&ctx.clock),
        who: Requester {
            actor: req.actor.clone(),
            request_id: req.id.clone(),
            system: false,
        },
        args: req.args.clone(),
        named: a.roles,
        realm_id: held.id,
    };
    ctx.pool.run(move || job.run()).await
}

struct Job {
    paths: Paths,
    clock: Arc<dyn Clock + Send + Sync>,
    who: Requester,
    args: Value,
    named: Option<Vec<RoleName>>,
    realm_id: RealmId,
}

fn clock_behind(now: i64, last: i64) -> NbmError {
    NbmError::new(
        ErrorCode::Conflict,
        None,
        format!("The clock reads earlier than the last journal entry (clock {now}, entry {last}); nothing was purged."),
        "Correct the host clock, then retry.",
    )
}

impl Job {
    /// The roles to purge: those named (each must be disabled) or every disabled role.
    fn select(&self, cfg: &nbm_store::RealmConfig) -> Result<Vec<RoleName>, NbmError> {
        let Some(named) = &self.named else {
            return Ok(cfg
                .roles
                .iter()
                .filter(|r| r.state == RoleState::Disabled)
                .map(|r| r.name.clone())
                .collect());
        };
        let mut out: Vec<RoleName> = Vec::new();
        for (i, name) in named.iter().enumerate() {
            let state = cfg.roles.iter().find(|r| &r.name == name).map(|r| r.state);
            if state != Some(RoleState::Disabled) {
                let why = if state.is_some() {
                    "is still active"
                } else {
                    "does not exist"
                };
                return Err(NbmError::new(
                    ErrorCode::Conflict,
                    Some(format!("/args/roles/{i}")),
                    format!("The role {name} {why}; only a disabled role can be purged."),
                    "Retire the role with realm.apply (retire_roles) first, then prune it.",
                ));
            }
            if !out.contains(name) {
                out.push(name.clone());
            }
        }
        Ok(out)
    }

    fn run(self) -> Result<Value, NbmError> {
        let (paths, id) = (&self.paths, &self.realm_id);
        let now = self.clock.now();
        unsigned_now(now)?;
        let (current, _) = ready(paths, id, now)?;
        let mut journal = JournalFile::open(&paths.realm_journal(id))?;
        let last = JournalFile::summarise(journal.path())?.last_at;
        if let Some(last) = last.filter(|l| now < *l) {
            return Err(clock_behind(now, last));
        }
        let names = self.select(&current)?;
        if names.is_empty() {
            return Ok(json!({"purged": [], "revision": current.realm.revision}));
        }
        let mut target = current;
        target.roles.retain(|r| !names.contains(&r.name));
        target.realm.revision = target.realm.revision.saturating_add(1);
        let removed = RefCell::new(BTreeMap::new());
        let effects = |tx: &Transaction, _: i64| -> Result<(), StoreError> {
            for name in &names {
                let n = tx
                    .execute("DELETE FROM user_roles WHERE role = ?1", [name.as_str()])
                    .map_err(|e| StoreError::Sqlite {
                        path: tx.path().map(std::path::PathBuf::from).unwrap_or_default(),
                        source: e,
                    })?;
                removed.borrow_mut().insert(name.to_string(), n);
            }
            Ok(())
        };
        let mut lines: Vec<(Event, Value, Value)> = names
            .iter()
            .map(|n| (Event::RolePurged, json!({"role": n}), json!({})))
            .collect();
        lines.push((
            Event::RealmApplied,
            json!({"revision": target.realm.revision, "config": target.journal_view()?}),
            json!({}),
        ));
        commit_op::run(
            commit_op::Commit {
                paths,
                realm_id: *id,
                clock: &*self.clock,
                who: &self.who,
                op: "realm.prune",
                args: &self.args,
                target: Some(&target),
                intent_rows: None,
                lines,
                effects: &effects,
                lines_from_effects: None,
                audit_event: "role.purged",
                audit_details: json!({"roles": names, "revision": target.realm.revision}),
                write_file: true,
                kids: Vec::new(),
                steps: Steps {
                    intent_fault: Some("prune.intent"),
                    config_fault: "prune.config",
                    signer: None,
                    signer_fault: "",
                },
            },
            &mut journal,
        )?;
        fault_point!("prune.commit");
        let purged: Vec<Value> = names
            .iter()
            .map(|n| {
                let count = removed.borrow().get(n.as_str()).copied().unwrap_or(0);
                json!({"name": n, "assignments_removed": count})
            })
            .collect();
        Ok(json!({"purged": purged, "revision": target.realm.revision}))
    }
}
