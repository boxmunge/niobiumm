//! Rolling an intent with lines forward (spec §10 roll-forward steps 1-6).
//!
//! What each op's roll-forward re-applies (all idempotent; see the module doc of `recover`
//! for the audit rule):
//!
//! | op                | config file | signer steps                    | store effects |
//! |-------------------|-------------|---------------------------------|---------------|
//! | `realm.create`    | target      | activate active, keep unretired | `config_copy` |
//! | `realm.apply`     | target      | none                            | `config_copy`; per `realm.applied` with `clients_removed`: revoke those clients' families; per `client.secret_rotated` with `families_revoked`: revoke that client's families; per `family.revoked` (an earlier version's lines): revoke that family; enrolments of clients without `enrolment` in the target voided; unless its commit happened, the roles it creates start with no holders |
//! | `realm.prune`     | target      | none                            | `config_copy`; per `role.purged`: delete its assignments and drop it from pending invites |
//! | `client.rotate`   | target      | none                            | `config_copy`; per `client.secret_rotated` with `families_revoked`: revoke that client's families; per `family.revoked` (an earlier version's lines): revoke that family; with `revoke_previous`, the client's enrolments voided |
//! | `keys.rotate`     | target      | activate active, keep unretired | `config_copy` |
//! | `flush`           | none        | none                            | none (front's effects are already stored) |
//! | `member.disable`  | none        | none                            | `user.disabled`: state disabled, access cleared; every live holding ended |
//! | `member.enable`   | none        | none                            | `user.enabled`: state active |
//! | `member.reinvite` | none        | none                            | `user.reinvited`: access cleared; then the passkeys deleted (those in `rows.credential_ids` once the op's store transaction committed, every one of the member's before), `rows.invite` inserted, and every holding of a removed passkey and every other bound invite ended |
//! | `export.snapshot` | none        | none                            | none (`snapshot.taken` is detection-only) |
//!
//! A member op's holdings are ended set-wise in the roll-forward's own transaction (see
//! `sweep`), whatever the member gained since the crash; `session.ended`, `family.revoked`
//! and `invite.voided` lines an earlier version recorded are still applied one by one. Every
//! op that writes a target configuration also voids the outstanding enrolments of each
//! client without `enrolment` in it, so a roll-forward never leaves one redeemable.
//!
//! Line effects take their times from the recorded lines, not the recovery clock. Every
//! roll-forward then sets `journal_head` to the last recorded line and deletes the recorded
//! staging rows in the same transaction.
//!
//! Recovery never re-checks an op's guards: once the lines are recorded, the intent decides,
//! so a member whose state changed since (another admin demoted, say) doesn't stop the
//! replay. A failure in the store transaction (including a row recovery can't apply) is
//! retried like any other; only the rollback guard and a differing journal tail are tamper.
use super::sweep::Sweep;
use super::{internal, Fail, Outcome};
use crate::ctx::Ctx;
use crate::ops::apply::CLIENTS_REMOVED;
use crate::ops::commit_op::write_config_copy;
use crate::ops::families::{self, FAMILIES_REVOKED};
use crate::ops::member_effects::{
    recover_line, recover_rows, subject_str, DISABLE_SWEEP, REINVITE_SWEEP,
};
use crate::paths::Paths;
use nbm_journal::{
    read_head, remove_intent, witness_intent_path, write_head, Event, History, IntentRecord,
    JournalFile, JournalLine, Origin,
};
use nbm_proto::SignerRequest;
use nbm_store::audit::{append, AuditEntry};
use nbm_store::{
    enrolments, meta, outbox, read_config, write_config, Head, KeyState, RealmConfig, StoreError,
};
use nbm_types::{ClientId, NbmError, RealmId};
use rusqlite::Transaction;
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::Arc;

/// The reason a rotation's revoked families carry.
const SECRET_ROTATED: &str = "secret_rotated";
/// The reason a removed client's revoked families carry.
const CLIENT_REMOVED: &str = "client_removed";

/// The ops whose roll-forward redoes signer steps: their configuration's key set is what
/// the signer must hold.
const SIGNER_OPS: [&str; 2] = ["keys.rotate", "realm.create"];

/// The audit event an op records with its change.
fn audit_event(op: &str) -> Option<&'static str> {
    match op {
        "realm.apply" | "realm.create" => Some("realm.applied"),
        "realm.prune" => Some("role.purged"),
        "client.rotate" => Some("client.secret_rotated"),
        "keys.rotate" => Some("keys.rotated"),
        "member.disable" => Some("user.disabled"),
        "member.enable" => Some("user.enabled"),
        "member.reinvite" => Some("user.reinvited"),
        DISABLE_SWEEP | REINVITE_SWEEP => Some("user.holdings_ended"),
        _ => None,
    }
}

/// The recorded target configuration, which must belong to the realm.
///
/// # Errors
/// `internal` when it doesn't parse or names another realm.
pub(crate) fn target_config(
    id: &RealmId,
    rec: &IntentRecord,
) -> Result<Option<RealmConfig>, NbmError> {
    let Some(v) = &rec.target_config else {
        return Ok(None);
    };
    let cfg: RealmConfig = serde_json::from_value(v.clone()).map_err(|e| {
        internal(
            format!("the intent's target configuration of {id} doesn't parse: {e}"),
            "Report this: admin wrote an intent it can't read back.",
        )
    })?;
    if cfg.realm.realm_id != *id {
        return Err(internal(
            format!(
                "the intent of {id} holds the configuration of {}",
                cfg.realm.realm_id
            ),
            "Inspect the witness directory; an intent record was moved between realms.",
        ));
    }
    Ok(Some(cfg))
}

/// Step 1: writes the target configuration unless the file already holds it.
pub(crate) fn write_config_if_differs(paths: &Paths, cfg: &RealmConfig) -> Result<(), NbmError> {
    let id = cfg.realm.realm_id;
    if read_config(&paths.config(&id), &id).is_ok_and(|c| c == *cfg) {
        return Ok(());
    }
    write_config(&paths.config_dir(), cfg).map_err(|e| {
        internal(
            format!("{}: {e}", paths.config(&id).display()),
            "Check the config directory permissions and disk space; admin retries.",
        )
    })
}

/// Step 2 for a key-changing op: the configuration's active key is active in the signer, and
/// the signer keeps only the configuration's unretired keys. Both calls are idempotent.
pub(crate) async fn redo_keys(ctx: &Ctx, cfg: &RealmConfig) -> Result<(), NbmError> {
    let realm_id = cfg.realm.realm_id;
    let active = cfg
        .keys
        .iter()
        .find(|k| k.state == KeyState::Active)
        .ok_or_else(|| {
            internal(
                format!("the intent's target configuration of {realm_id} has no active key"),
                "Report this: admin recorded a configuration it could not serve.",
            )
        })?;
    ctx.signer
        .call(SignerRequest::KeyActivate {
            realm_id,
            kid: active.kid.clone(),
        })
        .await?;
    let kids = cfg
        .keys
        .iter()
        .filter(|k| k.state != KeyState::Retired)
        .map(|k| k.kid.clone())
        .collect();
    ctx.signer
        .call(SignerRequest::KeyKeepOnly { realm_id, kids })
        .await?;
    Ok(())
}

/// Refuses to write a target whose gate hosts another realm (or another realm's open operation)
/// holds, or that is an auth host: recovery runs under the configuration lock, like the apply
/// that recorded the target, and never lets two realms claim one host.
fn check_hosts_unclaimed(
    paths: &Paths,
    realms: &std::collections::BTreeMap<RealmId, nbm_journal::RealmEntry>,
    cfg: &RealmConfig,
) -> Result<(), Fail> {
    let id = cfg.realm.realm_id;
    let claims = crate::registry::other_claims(paths, realms, Some(&id))?;
    let own = &cfg.realm.auth_host;
    for r in &cfg.gate_routes {
        if let Some(why) = claims.gate_host_refusal(&r.host, own) {
            return Err(Fail::Retry(internal(
                format!("The interrupted operation of {id} can't be finished: {why}"),
                "Remove the conflicting routes from the other realm, or discard the operation; admin retries.",
            )));
        }
    }
    Ok(())
}

pub(super) async fn roll_forward(
    ctx: &Ctx,
    id: RealmId,
    rec: IntentRecord,
) -> Result<Outcome, Fail> {
    // Before anything is written: a store head other than the witness head or the intent's
    // own last line is a rollback or a forgery, not a crash.
    let (paths, last) = (ctx.paths.clone(), rec.lines.last().map(JournalLine::head));
    ctx.pool
        .run(move || rollback_guard(&paths, &id, last))
        .await?;
    let target = target_config(&id, &rec)?;
    if let Some(cfg) = target.clone() {
        let (paths, realms) = (ctx.paths.clone(), ctx.realms.all().0);
        let held = cfg.clone();
        ctx.pool
            .run(move || check_hosts_unclaimed(&paths, &realms, &held))
            .await?;
        let paths = ctx.paths.clone();
        ctx.pool
            .run(move || write_config_if_differs(&paths, &cfg))
            .await?;
    }
    if let Some(cfg) = target
        .as_ref()
        .filter(|_| SIGNER_OPS.contains(&rec.op.as_str()))
    {
        redo_keys(ctx, cfg).await?;
    }
    let (paths, clock) = (ctx.paths.clone(), Arc::clone(&ctx.clock));
    ctx.pool
        .run(move || finish(&paths, &id, &rec, target.as_ref(), clock.now()))
        .await?;
    Ok(Outcome::RolledForward)
}

pub(crate) fn sq(tx: &Transaction, e: rusqlite::Error) -> StoreError {
    StoreError::Sqlite {
        path: tx.path().map(std::path::PathBuf::from).unwrap_or_default(),
        source: e,
    }
}

/// Refuses (as tampering) a store whose `journal_head` is neither the witness head (the
/// op's store transaction never committed) nor the intent's last line (it did): admin
/// writes no other head, so any other is an older copy or a forgery.
fn rollback_guard(paths: &Paths, id: &RealmId, last: Option<Head>) -> Result<(), Fail> {
    let store = crate::wal_verdict::open_checked(paths, id)?;
    let witness = read_head(&paths.witness_dir(), id)?;
    let store_head = store.read_tx(|tx| Ok(meta::get(tx)?.journal_head))?;
    let at_witness = witness.map_or(store_head.seq == 0, |w| store_head == w);
    if at_witness || Some(store_head) == last {
        return Ok(());
    }
    let w = witness.map_or_else(|| "none".to_owned(), |w| w.seq.to_string());
    Err(Fail::Tamper(internal(
        format!(
            "the store of {id} has journal head seq {}, which is neither its witness head (seq {w}) nor the interrupted operation's last line; recovery won't paper over a rollback",
            store_head.seq
        ),
        "Restore the realm from a snapshot and run restore.finalise.",
    )))
}

/// Step 3: the journal ends with exactly the intent's lines; returns the last one's head. A
/// present line that differs, or a missing one that doesn't chain on, is tampering.
pub(crate) fn reconcile(paths: &Paths, id: &RealmId, rec: &IntentRecord) -> Result<Head, Fail> {
    let last = rec.lines.last().map(JournalLine::head).ok_or_else(|| {
        internal(
            format!("the intent of {id} has no lines to roll forward"),
            "Report this as a bug.",
        )
    })?;
    let path = paths.realm_journal(id);
    let mut journal = JournalFile::open(&path)?;
    journal.reconcile_tail(&rec.lines).map_err(|e| {
        // InvalidData: a present line differs; InvalidInput: a missing line doesn't chain on.
        let mismatch = matches!(
            e.kind(),
            std::io::ErrorKind::InvalidData | std::io::ErrorKind::InvalidInput
        );
        let e = internal(
            format!("{}: {e}", path.display()),
            if mismatch {
                "Restore the realm journal from the newest off-box copy, then restore.finalise."
            } else if e.kind() == std::io::ErrorKind::Unsupported {
                "Run the newer version of the identity service that wrote this journal."
            } else {
                "Check the journal directory permissions and disk space; admin retries."
            },
        );
        if mismatch {
            Fail::Tamper(e)
        } else {
            Fail::Retry(e)
        }
    })?;
    Ok(last)
}

/// The op's store transaction committed: it set `journal_head` to the last line's head.
pub(crate) fn committed(tx: &Transaction, last: Head) -> Result<bool, StoreError> {
    Ok(meta::get(tx)?.journal_head == last)
}

/// A witness file recovery couldn't write.
pub(crate) fn witness_io(p: &std::path::Path, e: &std::io::Error) -> NbmError {
    internal(
        format!("{}: {e}", p.display()),
        "Check the witness directory permissions and disk space; admin retries.",
    )
}

/// Steps 3-6: the journal tail, the store transaction, the witness head, the intent.
fn finish(
    paths: &Paths,
    id: &RealmId,
    rec: &IntentRecord,
    target: Option<&RealmConfig>,
    now: i64,
) -> Result<(), Fail> {
    let sweep = Sweep::after(id, rec)?;
    let created = created_roles(paths, id, rec, target)?;
    let last = reconcile(paths, id, rec)?;
    let mut store = crate::wal_verdict::open_checked(paths, id)?;
    let witness_dir = paths.witness_dir();
    store.write_tx(|tx| {
        let op = Effects {
            rec,
            target,
            sweep: sweep.as_ref(),
            created: &created,
        };
        store_effects(tx, id, &op, last, now)
    })?;
    write_head(&witness_dir, id, last).map_err(|e| witness_io(&witness_dir, &e))?;
    let intent_path = witness_intent_path(&witness_dir, id);
    remove_intent(&witness_dir, id).map_err(|e| witness_io(&intent_path, &e))?;
    Ok(())
}

/// The roles an interrupted `realm.apply` or `realm.create` creates: those of its target
/// that the configuration in force before it lacked, read from the last `realm.applied`
/// before the op's lines (the journal, which only admin writes). Empty for other ops.
///
/// # Errors
/// The realm journal can't be read or holds a malformed `realm.applied`.
fn created_roles(
    paths: &Paths,
    id: &RealmId,
    rec: &IntentRecord,
    target: Option<&RealmConfig>,
) -> Result<Vec<String>, Fail> {
    let Some(cfg) = target.filter(|_| matches!(rec.op.as_str(), "realm.apply" | "realm.create"))
    else {
        return Ok(Vec::new());
    };
    let before = rec.head_before.seq;
    let mut prior: Option<(u64, BTreeSet<String>)> = None;
    if let Some(h) = History::open(&paths.journal_dir(), id)? {
        h.for_each(|_, l| {
            if l.event != Event::RealmApplied || l.seq > before {
                return Ok(());
            }
            if prior.as_ref().is_some_and(|(s, _)| *s > l.seq) {
                return Ok(());
            }
            let roles = l
                .subject
                .pointer("/config/roles")
                .and_then(|r| r.as_array());
            let names = roles.ok_or_else(|| {
                internal(
                    format!(
                        "journal entry {} of {id} has no roles in its configuration",
                        l.seq
                    ),
                    "Report this: admin wrote a realm.applied it can't read back.",
                )
            })?;
            let names = names
                .iter()
                .filter_map(|r| r.get("name").and_then(|n| n.as_str()).map(str::to_owned));
            prior = Some((l.seq, names.collect()));
            Ok(())
        })?;
    }
    let prior = prior.map(|(_, n)| n).unwrap_or_default();
    Ok(cfg
        .roles
        .iter()
        .map(|r| r.name.as_str().to_owned())
        .filter(|n| !prior.contains(n))
        .collect())
}

/// What one op's roll-forward re-applies in the store.
struct Effects<'a> {
    rec: &'a IntentRecord,
    target: Option<&'a RealmConfig>,
    sweep: Option<&'a Sweep>,
    /// The roles the op creates ([`created_roles`]).
    created: &'a [String],
}

/// Step 4: the op's effects (idempotent), the audit record if the original transaction
/// never committed, the store head and the staging rows, all in one transaction. A member
/// op's sweep ends what is left; it is audited on its own only when the op's transaction
/// had committed (otherwise the op's recovered audit record covers it). The roles an apply
/// creates start with no holders, as in its own commit, only when that commit never
/// happened: once it had, assignments made since are kept.
fn store_effects(
    tx: &Transaction,
    id: &RealmId,
    op: &Effects<'_>,
    last: Head,
    now: i64,
) -> Result<(), StoreError> {
    let Effects {
        rec,
        target,
        sweep,
        created,
    } = *op;
    let committed = rec.step == "store_committed" || committed(tx, last)?;
    if let Some(cfg) = target {
        write_config_copy(tx, cfg, now)?;
    }
    for role in created.iter().filter(|_| !committed) {
        nbm_store::role_purge::purge_role(tx, role)?;
    }
    let admin_lines: Vec<JournalLine> = rec
        .lines
        .iter()
        .filter(|l| l.origin == Origin::Admin)
        .cloned()
        .collect();
    for line in &admin_lines {
        line_effect(tx, &rec.op, line)?;
    }
    recover_rows(tx, &rec.op, rec.rows.as_ref(), &admin_lines, committed)?;
    if let Some(sweep) = sweep {
        sweep.run_in(tx, id, now, committed)?;
    }
    void_enrolments(tx, rec, target, &admin_lines, committed)?;
    if let Some(event) = audit_event(&rec.op).filter(|_| !committed) {
        let entry = AuditEntry {
            at: now,
            actor_kind: "system".into(),
            actor_id: None,
            event: event.into(),
            target: Some(id.to_string()),
            source_ip: None,
            request_id: None,
            details: json!({"recovered": rec.op, "step": rec.step, "journal_seq": last.seq}),
        };
        append(tx, &entry)?;
    }
    meta::set_journal_head(tx, last)?;
    outbox::delete(tx, &rec.staging_ids)
}

/// Voids the enrolments the op ended (idempotent), at the time of its first line: those of
/// every client without `enrolment` in the target configuration, and, unless the op's own
/// transaction committed, those of a `client.rotate` with `revoke_previous` (once it has, an
/// enrolment made since is the new secret's). The live ops void them in their own
/// transaction, which an interruption rolls back.
fn void_enrolments(
    tx: &Transaction,
    rec: &IntentRecord,
    target: Option<&RealmConfig>,
    admin_lines: &[JournalLine],
    committed: bool,
) -> Result<(), StoreError> {
    let Some(now) = admin_lines.first().map(|l| l.at) else {
        return Ok(());
    };
    if let Some(cfg) = target {
        let mut stmt = tx
            .prepare(
                "SELECT DISTINCT client_id FROM invites WHERE client_id IS NOT NULL \
                 AND consumed_at IS NULL AND voided_at IS NULL",
            )
            .map_err(|e| sq(tx, e))?;
        let held = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| sq(tx, e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| sq(tx, e))?;
        drop(stmt);
        for raw in held {
            let client = ClientId::parse(&raw).map_err(|_| {
                StoreError::Tampered(format!(
                    "an enrolment names client {raw}, which does not parse"
                ))
            })?;
            let enrolling = cfg
                .clients
                .iter()
                .any(|c| c.client_id == client && c.enrolment.is_some());
            if !enrolling {
                enrolments::void_for_client(tx, &client, now)?;
            }
        }
    }
    let revoke_previous = rec.args_redacted.get("revoke_previous") == Some(&json!(true));
    if rec.op == "client.rotate" && revoke_previous && !committed {
        for line in admin_lines
            .iter()
            .filter(|l| l.event == Event::ClientSecretRotated)
        {
            let raw = subject_str(line, "client_id")?;
            let client = ClientId::parse(raw).map_err(|_| {
                StoreError::Tampered(format!("recorded client_id {raw} does not parse"))
            })?;
            enrolments::void_for_client(tx, &client, now)?;
        }
    }
    Ok(())
}

/// The store effect an admin line stands for, if any, at the line's own time.
fn line_effect(tx: &Transaction, op: &str, line: &JournalLine) -> Result<(), StoreError> {
    match line.event {
        Event::RolePurged => {
            nbm_store::role_purge::purge_role(tx, subject_str(line, "role")?)?;
        }
        // An apply that removed clients names them.
        Event::RealmApplied => {
            let removed = line.details.get(CLIENTS_REMOVED).map(|v| {
                serde_json::from_value::<Vec<ClientId>>(v.clone()).map_err(|_| {
                    StoreError::Tampered(format!(
                        "recorded realm.applied seq {} names removed clients that do not parse",
                        line.seq
                    ))
                })
            });
            for client in removed.transpose()?.unwrap_or_default() {
                families::revoke_client(tx, &client, line.at, line.at, CLIENT_REMOVED)?;
            }
        }
        // A rotation that revoked the client's families says so with their count.
        Event::ClientSecretRotated if line.details.get(FAMILIES_REVOKED).is_some() => {
            let raw = subject_str(line, "client_id")?;
            let client = ClientId::parse(raw).map_err(|_| {
                StoreError::Tampered(format!("recorded client_id {raw} does not parse"))
            })?;
            families::revoke_client(tx, &client, line.at, line.at, SECRET_ROTATED)?;
        }
        // Written by an earlier version, one per family.
        Event::FamilyRevoked => {
            let (gid, reason) = (subject_str(line, "gid")?, subject_str(line, "reason")?);
            tx.execute(
                "UPDATE families SET revoked_at = ?1, revoke_reason = ?2 \
                 WHERE public_gid = ?3 AND revoked_at IS NULL",
                rusqlite::params![line.at, reason, gid],
            )
            .map_err(|e| sq(tx, e))?;
        }
        _ => recover_line(tx, op, line, line.at)?,
    }
    Ok(())
}
