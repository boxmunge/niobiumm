//! What an apply writes: the store effects and lines of its journal commit (spec §10
//! steps 7-10), the brand-image clean-up after it (contract §6.22) and its audit record.
use super::plan::ApplyPlan;
use crate::fault_point;
pub use crate::ops::commit_op::Requester;
use crate::ops::commit_op::{self, entry, Steps};
use crate::ops::families;
use crate::paths::Paths;
use nbm_journal::{Event, JournalFile};
use nbm_store::audit::append;
use nbm_store::{assets, enrolments, open_store, OpenMode, RealmConfig, StoreError};
use nbm_types::{ClientId, Clock, NbmError, RealmId, Sha256Hex};
use rusqlite::Transaction;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// The reason recorded on a refresh family revoked because its client was removed.
const FAMILY_REASON: &str = "client_removed";
/// The reason recorded on a refresh family revoked because its client's secret was removed.
const SECRET_REASON: &str = "secret_rotated";

/// The `details` key of a `realm.applied` line naming the clients the apply removed; recovery
/// revokes their families from it.
pub const CLIENTS_REMOVED: &str = "clients_removed";

/// Removing a client revokes its families (contract §6.5 `remove_clients`), and so does
/// removing its secret (a client left gate-only), set-wise in the commit's own transaction.
/// A removed client's revocation is journaled by `realm.applied` (its `clients_removed`); a
/// removed secret's by its `client.secret_rotated` line, which carries the count and is
/// returned here.
fn revoke_families(
    tx: &Transaction,
    plan: &ApplyPlan,
    now: i64,
) -> Result<Vec<(Event, Value, Value)>, StoreError> {
    for id in &plan.removed_clients {
        families::revoke_client(tx, id, now, now, FAMILY_REASON)?;
    }
    plan.secrets_removed
        .iter()
        .map(|id| {
            let n = families::revoke_client(tx, id, now, now, SECRET_REASON)?;
            Ok(families::rotated_line(id, n))
        })
        .collect()
}

/// Voids the outstanding enrolments of every client whose `enrolment` ended.
fn void_enrolments(tx: &Transaction, plan: &ApplyPlan, now: i64) -> Result<(), StoreError> {
    for id in &plan.enrolment_ended {
        enrolments::void_for_client(tx, id, now)?;
    }
    Ok(())
}

/// A role this apply creates starts with no holders: any assignment left under its name
/// (from a role of that name purged earlier) is deleted.
fn clear_created_roles(tx: &Transaction, plan: &ApplyPlan) -> Result<(), StoreError> {
    for name in &plan.diff.roles_created {
        tx.execute("DELETE FROM user_roles WHERE role = ?1", [name.as_str()])
            .map_err(|e| StoreError::Sqlite {
                path: tx.path().map(std::path::PathBuf::from).unwrap_or_default(),
                source: e,
            })?;
    }
    Ok(())
}

/// The op's own journal lines known before its transaction: `realm.applied` when the
/// revision changed, whose `details` name the clients it removes (`clients_removed`, whose
/// families it revokes), then `client.secret_rotated` for a mint. Each secret removed adds
/// its `client.secret_rotated` line from the transaction ([`revoke_families`]). Never a
/// secret or a secret hash.
///
/// # Errors
/// `internal` if the configuration can't be serialised, or clients are removed without a
/// new revision.
pub fn admin_lines(plan: &ApplyPlan) -> Result<Vec<(Event, Value, Value)>, NbmError> {
    let mut lines = applied_lines(
        &plan.target,
        plan.revision_bumped,
        plan.minted.as_ref().map(|m| &m.client_id),
    )?;
    if !plan.removed_clients.is_empty() {
        let applied = lines
            .iter_mut()
            .find(|(e, _, _)| *e == Event::RealmApplied)
            .ok_or_else(|| {
                NbmError::new(
                    nbm_types::ErrorCode::Internal,
                    None,
                    "an apply removes clients without a new revision",
                    "Report this as a bug; nothing was changed.",
                )
            })?;
        applied.2 = json!({CLIENTS_REMOVED: plan.removed_clients});
    }
    Ok(lines)
}

/// The lines of an apply that resulted in `target`: `realm.applied` when the revision
/// changed, then `client.secret_rotated` for the client whose secret was minted. Start-up
/// recovery builds an interrupted creation's lines with this too.
///
/// # Errors
/// `internal` if the configuration can't be serialised.
pub fn applied_lines(
    target: &RealmConfig,
    revision_bumped: bool,
    minted: Option<&ClientId>,
) -> Result<Vec<(Event, Value, Value)>, NbmError> {
    let mut lines = Vec::new();
    if revision_bumped {
        lines.push((
            Event::RealmApplied,
            json!({"revision": target.realm.revision, "config": target.journal_view()?}),
            json!({}),
        ));
    }
    if let Some(client_id) = minted {
        lines.push((
            Event::ClientSecretRotated,
            json!({"client_id": client_id}),
            json!({}),
        ));
    }
    Ok(lines)
}

/// One journaled apply commit. `lead` lines come first (creation's `realm.created`);
/// `write_file` writes the configuration once the intent holds the lines.
pub struct Commit<'a> {
    pub paths: &'a Paths,
    pub realm_id: RealmId,
    pub clock: &'a dyn Clock,
    pub who: &'a Requester,
    pub op: &'a str,
    pub args: &'a Value,
    pub plan: &'a ApplyPlan,
    pub lead: Vec<(Event, Value, Value)>,
    pub write_file: bool,
    pub kids: Vec<String>,
    /// The stored images the clean-up after this commit will delete, for the audit record.
    pub to_remove: &'a BTreeSet<Sha256Hex>,
}

/// Runs the apply's journal commit: store effects, intent, configuration file, lines, head.
///
/// # Errors
/// Anything the commit refuses; the intent then stays for start-up recovery.
pub fn run_commit(c: Commit<'_>, journal: &mut JournalFile) -> Result<(), NbmError> {
    let plan = c.plan;
    let mut lines = c.lead;
    lines.extend(admin_lines(plan)?);
    let now = c.clock.now();
    let revoke_lines = |tx: &Transaction| revoke_families(tx, plan, now);
    let effects = |tx: &Transaction, at: i64| {
        clear_created_roles(tx, plan)?;
        void_enrolments(tx, plan, at)
    };
    commit_op::run(
        commit_op::Commit {
            paths: c.paths,
            realm_id: c.realm_id,
            clock: c.clock,
            who: c.who,
            op: c.op,
            args: c.args,
            target: Some(&plan.target),
            intent_rows: None,
            lines,
            effects: &effects,
            lines_from_effects: Some(&revoke_lines),
            audit_event: "realm.applied",
            audit_details: apply_details(plan, c.to_remove),
            write_file: c.write_file,
            kids: c.kids,
            steps: Steps {
                intent_fault: None,
                config_fault: "apply.config_written",
                signer: None,
                signer_fault: "apply.signer",
            },
        },
        journal,
    )
}

/// The clean-up after a successful apply (contract §6.22): deletes the stored images the
/// resulting brand doesn't name. A failure is logged and returned for the audit record; it
/// never undoes the apply.
pub fn collect_assets(paths: &Paths, realm_id: &RealmId, cfg: &RealmConfig) -> assets::GcOutcome {
    let out = assets::gc(
        &paths.config_dir(),
        realm_id,
        &cfg.realm.brand.image_hashes(),
    );
    if let Some(e) = &out.error {
        eprintln!("admin: brand image clean-up for {realm_id} was incomplete: {e}");
    }
    fault_point!("apply.assets_collected");
    out
}

/// The apply's audit record: what changed, and the images the clean-up will remove.
#[must_use]
pub fn apply_details(plan: &ApplyPlan, to_remove: &BTreeSet<Sha256Hex>) -> Value {
    json!({
        "revision": plan.target.realm.revision,
        "revision_bumped": plan.revision_bumped,
        "diff": plan.diff.to_json(),
        "secret_minted_for": plan.minted.as_ref().map(|m| m.client_id.to_string()),
        "secrets_removed_for": plan.secrets_removed,
        "enrolment_ended_for": plan.enrolment_ended,
        "assets_removed": to_remove,
    })
}

/// The stored images the target brand doesn't name: what the clean-up will delete.
///
/// # Errors
/// `internal` when the image directory can't be listed.
pub fn planned_removals(
    paths: &Paths,
    realm_id: &RealmId,
    cfg: &RealmConfig,
) -> Result<BTreeSet<Sha256Hex>, NbmError> {
    let keep = cfg.realm.brand.image_hashes();
    Ok(assets::stored(&paths.config_dir(), realm_id)?
        .into_iter()
        .filter(|h| !keep.contains(h))
        .collect())
}

/// Appends one audit record to the realm's store in its own transaction.
///
/// # Errors
/// Opening or writing the store.
pub fn audit(
    paths: &Paths,
    realm_id: &RealmId,
    who: &Requester,
    at: i64,
    event: &str,
    details: Value,
) -> Result<(), NbmError> {
    let mut store = open_store(&paths.store(realm_id), realm_id, OpenMode::Admin)?;
    let record = entry(who, realm_id, at, event, details);
    store.write_tx(|tx| append(tx, &record).map(drop))?;
    Ok(())
}

/// After a clean-up that failed: a follow-up audit record and a log line. The apply
/// stands either way.
pub fn audit_cleanup_failure(
    paths: &Paths,
    realm_id: &RealmId,
    who: &Requester,
    at: i64,
    gc: &assets::GcOutcome,
) {
    let Some(err) = &gc.error else { return };
    let details = json!({"removed": gc.removed, "error": err.message});
    if let Err(e) = audit(
        paths,
        realm_id,
        who,
        at,
        "brand.asset_cleanup_failed",
        details,
    ) {
        eprintln!("admin: the clean-up failure of {realm_id} was not audited: {e}");
    }
}
