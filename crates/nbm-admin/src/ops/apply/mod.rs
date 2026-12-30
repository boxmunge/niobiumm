//! `realm.apply` (contract §6.5): creates a realm or updates it declaratively, in the order
//! of spec §10. Every apply runs under the configuration lock (gate hosts and slugs are
//! shared between realms) and then the realm's own op lock.
mod args;
pub(crate) mod create;
mod diff;
mod effects;
pub(crate) mod plan;
mod validate;

pub use args::ApplyArgs;
pub use effects::{applied_lines, audit, Requester, CLIENTS_REMOVED};
pub(crate) use plan::rotate_secret;
pub use plan::{plan_apply, ApplyPlan};
pub use validate::validate_apply;

use crate::ctx::{Ctx, Lookup};
use crate::envelope::{parse_args, Request};
use crate::fault_point;
use crate::paths::Paths;
use crate::state::{inspect, RealmState};
use nbm_journal::{JournalFile, RealmEntry};
use nbm_store::assets;
use nbm_types::{Clock, ErrorCode, NbmError, RealmId};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

/// The largest serialised `args` accepted (contract §6.5 caps).
pub const MAX_ARGS_BYTES: usize = 262_144;

pub(crate) fn not_ready(what: &str) -> NbmError {
    NbmError::new(
        ErrorCode::RealmNotReady,
        Some("/args/realm".into()),
        format!("The realm is {what}, so its configuration can't change now."),
        "Check realm.status; restore and finalise the realm first if it is awaiting finalise.",
    )
}

/// The refusal of an op the realm's `state` doesn't allow: the retryable `admin_starting`
/// while admin has not yet checked the store (with `why` it could not, when known),
/// `realm_not_ready` otherwise.
pub(crate) fn refuse_state(state: RealmState, why: Option<&str>) -> NbmError {
    if state != RealmState::Starting {
        return not_ready(state.as_str());
    }
    let msg = "admin has not yet been able to read the realm's store steadily; nothing was changed";
    let fix = match why {
        Some(w) if w.contains("chown") => "With the containers stopped, chown the file as the message says, then send the request again.",
        _ => "Send the request again shortly. If it keeps failing, check the data volume.",
    };
    let msg = why.map_or_else(|| msg.to_owned(), |w| format!("{msg}: {w}"));
    NbmError::new(
        ErrorCode::AdminStarting,
        Some("/args/realm".into()),
        msg,
        fix,
    )
}

/// The reply (contract §6.5 `result`). The only place a client secret ever appears.
fn result(realm_id: &RealmId, created: bool, plan: &ApplyPlan, removed: usize) -> Value {
    json!({
        "realm_id": realm_id,
        "issuer": plan.target.realm.issuer,
        "created": created,
        "revision": plan.target.realm.revision,
        "diff": plan.diff.to_json(),
        "secret": plan.minted.as_ref().map(|m| json!({
            "label": m.label, "client_id": m.client_id, "client_secret": m.secret.expose()})),
        "assets_removed": removed,
        "warnings": plan.warnings,
    })
}

pub async fn realm_apply(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    let size = serde_json::to_vec(&req.args).map_or(usize::MAX, |b| b.len());
    if size > MAX_ARGS_BYTES {
        return Err(NbmError::new(
            ErrorCode::CapExceeded,
            Some("/args".into()),
            format!("The serialised args are {size} bytes; the cap is {MAX_ARGS_BYTES}."),
            "Send a smaller spec.",
        ));
    }
    let a: ApplyArgs = parse_args(&req.args)?;
    let who = Requester::of(req);
    let _config = ctx.config_lock.lock().await;
    let (realms, too_new) = ctx.realms.all();
    if too_new {
        return Err(not_ready("journal_too_new"));
    }
    match ctx.realms.by_slug(&a.realm).0 {
        Lookup::Tombstoned => Err(NbmError::new(
            ErrorCode::RealmTombstoned,
            Some("/args/realm".into()),
            format!(
                "The realm `{}` was retired and its name can never be used again.",
                a.realm
            ),
            "Choose a different realm name.",
        )),
        Lookup::Unknown if a.expected_revision == 0 => {
            create::create(ctx, &who, &req.args, a, realms).await
        }
        Lookup::Unknown => Err(NbmError::new(
            ErrorCode::RealmNotFound,
            Some("/args/realm".into()),
            format!("There is no realm named `{}`.", a.realm),
            "Create it with expected_revision 0, or check the name with realm.list.",
        )),
        Lookup::Found(id, _) => {
            let _realm = ctx.locks.lock(&id).await;
            crate::ops::realm_op::no_open_intent(&ctx.paths, &id, a.realm.as_str())?;
            let job = Update {
                paths: ctx.paths.clone(),
                clock: Arc::clone(&ctx.clock),
                who,
                args: req.args.clone(),
                a,
                realm_id: id,
                realms,
                aside: ctx.starting.aside(),
            };
            ctx.pool.run(move || job.run()).await
        }
    }
}

/// An update of an existing realm, run on the store pool under both locks.
struct Update {
    paths: Paths,
    clock: Arc<dyn Clock + Send + Sync>,
    who: Requester,
    args: Value,
    a: ApplyArgs,
    realm_id: RealmId,
    realms: BTreeMap<RealmId, RealmEntry>,
    aside: crate::set_aside::Aside,
}

/// Admin's clock as unsigned seconds; a clock before 1970 is refused, never guessed.
pub(crate) fn unsigned_now(now: i64) -> Result<u64, NbmError> {
    u64::try_from(now).map_err(|_| {
        NbmError::internal(
            format!("Admin's clock reads {now}, before 1970; nothing was changed."),
            "Fix the host clock, then retry.",
        )
    })
}

/// The hosts the other realms hold. When they can't be determined, only a request that lists
/// gate routes, or creates a realm (whose auth host is checked against them), is refused.
pub(crate) fn others_for(
    paths: &Paths,
    realms: &BTreeMap<RealmId, RealmEntry>,
    except: Option<&RealmId>,
    a: &ApplyArgs,
) -> Result<crate::registry::Claims, NbmError> {
    match crate::registry::other_claims(paths, realms, except) {
        Ok(m) => Ok(m),
        Err(_)
            if except.is_some() && a.spec.clients.0.iter().all(|c| c.gate_routes.0.is_empty()) =>
        {
            Ok(crate::registry::Claims::default())
        }
        Err(e) => Err(e.at("/args/spec/clients")),
    }
}

/// A role is created at the apply's time, and `front` tells it from an earlier role of the
/// same name by that time; a purge is never earlier than the journal's last entry, so a
/// clock reading earlier than that entry could stamp the new role with the old one's time.
fn clock_for_new_roles(plan: &ApplyPlan, now: i64, journal: &JournalFile) -> Result<(), NbmError> {
    if plan.diff.roles_created.is_empty() {
        return Ok(());
    }
    let last = JournalFile::summarise(journal.path())?.last_at;
    match last.filter(|l| now < *l) {
        None => Ok(()),
        Some(l) => Err(NbmError::new(
            ErrorCode::Conflict,
            Some("/args/spec/roles".into()),
            format!("The clock reads earlier than the last journal entry (clock {now}, entry {l}), so no role can be created; nothing was applied."),
            "Correct the host clock, then retry.",
        )),
    }
}

impl Update {
    fn run(self) -> Result<Value, NbmError> {
        let (paths, id) = (&self.paths, &self.realm_id);
        let now = self.clock.now();
        let at = unsigned_now(now)?;
        let found = inspect(paths, id, false, now);
        let (Some(current), RealmState::Ready) = (found.config, found.state) else {
            return Err(refuse_state(found.state, found.unsettled.as_deref()));
        };
        // Spec §10: validate, then (under the locks) compare the revision.
        let others = others_for(paths, &self.realms, Some(id), &self.a)?;
        let stored = assets::stored(&paths.config_dir(), id)?;
        let v = validate_apply(&self.a, Some(&current), &others, &stored)?;
        if current.realm.revision != self.a.expected_revision {
            return Err(NbmError::new(
                ErrorCode::RevisionConflict,
                Some("/args/expected_revision".into()),
                format!(
                    "The realm {} is at revision {}, not {}.",
                    current.realm.slug, current.realm.revision, self.a.expected_revision
                ),
                "Read the realm with realm.status and apply against its current revision.",
            ));
        }
        let counts = found.stats.map(|s| s.role_assignments).unwrap_or_default();
        let plan = plan_apply(&v, &current, false, at, &counts)?;
        let to_remove = effects::planned_removals(paths, id, &plan.target)?;
        if plan.revision_bumped || plan.minted.is_some() {
            let mut journal = JournalFile::open(&paths.realm_journal(id))?;
            clock_for_new_roles(&plan, now, &journal)?;
            effects::run_commit(
                effects::Commit {
                    paths,
                    realm_id: *id,
                    clock: &*self.clock,
                    who: &self.who,
                    op: "realm.apply",
                    args: &self.args,
                    plan: &plan,
                    lead: Vec::new(),
                    write_file: true,
                    kids: Vec::new(),
                    to_remove: &to_remove,
                },
                &mut journal,
            )?;
            fault_point!("apply.committed");
            // A changed journal_quota_mib takes effect now, not at the next flush.
            crate::quota::after_flush(paths, id);
        } else if !to_remove.is_empty() {
            // No commit, but the clean-up will delete images: record that first.
            let details = effects::apply_details(&plan, &to_remove);
            effects::audit(paths, id, &self.who, now, "realm.applied", details)?;
        }
        let gc = effects::collect_assets(paths, id, &plan.target);
        effects::audit_cleanup_failure(paths, id, &self.who, now, &gc);
        crate::registry::rebuild_logged(paths, &self.realms, &self.aside);
        Ok(result(id, false, &plan, gc.removed.len()))
    }
}
