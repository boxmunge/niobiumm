//! The journaled configuration commit every configuration op shares (spec §10 steps 7-10):
//! store effects, the intent, the configuration file, the op's signer steps, the journal
//! lines and the audit record, which commits in the same store transaction as the change.
use crate::fault_point;
use crate::paths::Paths;
use nbm_journal::{
    commit_commuting, commit_while, flush_while, read_intent, witness_intent_path, write_intent,
    Actor, CommitCtx, Event, IntentExtra, IntentRecord, JournalFile, OpCommit,
};
use nbm_store::audit::{append, AuditEntry};
use nbm_store::{write_config, Head, RealmConfig, StoreError};
use nbm_types::{canonical_json, Clock, NbmError, RealmId};
use rusqlite::Transaction;
use serde_json::Value;

/// Who asked, for journal lines and audit records.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Requester {
    pub actor: String,
    pub request_id: String,
    /// Admin itself (the tick), not a socket client: the actor kind is `system`.
    pub system: bool,
}

impl Requester {
    #[must_use]
    pub fn system() -> Self {
        Self {
            actor: "system".into(),
            request_id: String::new(),
            system: true,
        }
    }

    /// The socket client that sent `req`.
    pub(crate) fn of(req: &crate::envelope::Request) -> Self {
        Self {
            actor: req.actor.clone(),
            request_id: req.id.clone(),
            system: false,
        }
    }

    pub(crate) fn journal_actor(&self) -> Actor<'_> {
        if self.system {
            Actor::System
        } else {
            Actor::Socket(&self.actor)
        }
    }
}

pub(crate) fn internal(message: String, fix: &str) -> NbmError {
    NbmError::internal(message, fix)
}

/// A configuration as an intent records it.
fn config_value(target: Option<&RealmConfig>) -> Result<Option<Value>, NbmError> {
    target.map(serde_json::to_value).transpose().map_err(|e| {
        internal(
            format!("configuration not serialisable: {e}"),
            "Report this as a bug.",
        )
    })
}

/// The ops that remove access (member access, or a client's previous secret): under the
/// space reserve's size they may still journal the rows staged ahead of their own lines,
/// down to `crate::space::REVOKE_MARGIN_BYTES`, rather than being refused. Only socket
/// clients reach them; they consume the staged rows and never add to them.
const REVOKES: [&str; 3] = ["member.disable", "member.reinvite", "client.rotate"];

/// `config_copy` mirrors the configuration for a person inspecting a snapshot (spec §2.2).
/// The open sessions are brought within the configuration's session lifetime in the same
/// transaction, so a shortened lifetime applies to sessions that already exist. Every
/// configuration commit, its recovery and finalise run this.
pub(crate) fn write_config_copy(
    tx: &Transaction,
    cfg: &RealmConfig,
    now: i64,
) -> Result<(), StoreError> {
    let secs = |v: u64| {
        i64::try_from(v).map_err(|_| StoreError::Tampered("a session lifetime exceeds i64".into()))
    };
    nbm_store::sessions::fit_to_lifetime(
        tx,
        secs(cfg.realm.idle_seconds)?,
        secs(cfg.realm.absolute_seconds)?,
    )?;
    let json = serde_json::to_value(cfg)
        .map(|v| String::from_utf8_lossy(&canonical_json(&v)).into_owned())
        .map_err(|e| StoreError::Tampered(format!("configuration not serialisable: {e}")))?;
    let revision = i64::try_from(cfg.realm.revision)
        .map_err(|_| StoreError::Tampered("revision exceeds i64".into()))?;
    tx.execute(
        "UPDATE config_copy SET revision = ?1, json = ?2, written_at = ?3",
        rusqlite::params![revision, json, now],
    )
    .map_err(|e| StoreError::sqlite(tx, e))?;
    Ok(())
}

pub(crate) fn entry(
    who: &Requester,
    realm_id: &RealmId,
    at: i64,
    event: &str,
    details: Value,
) -> AuditEntry {
    AuditEntry {
        at,
        actor_kind: if who.system { "system" } else { "admin_socket" }.into(),
        actor_id: (!who.system).then(|| who.actor.clone()),
        event: event.into(),
        target: Some(realm_id.to_string()),
        source_ip: None,
        request_id: (!who.system).then(|| who.request_id.clone()),
        details,
    }
}

/// The op's own steps after the intent holds its lines, and the crash points around them.
pub struct Steps<'a> {
    /// Crash point once the intent holds the lines, before any visible effect.
    pub intent_fault: Option<&'a str>,
    /// Crash point after the configuration file is written.
    pub config_fault: &'a str,
    /// The signer calls that follow from the new configuration (idempotent), if any.
    pub signer: Option<&'a dyn Fn() -> Result<(), NbmError>>,
    /// Crash point after the signer calls.
    pub signer_fault: &'a str,
}

/// One journaled configuration commit.
pub struct Commit<'a> {
    pub paths: &'a Paths,
    pub realm_id: RealmId,
    pub clock: &'a dyn Clock,
    pub who: &'a Requester,
    pub op: &'a str,
    pub args: &'a Value,
    /// The configuration the op commits; `None` for an op that doesn't change it, which
    /// leaves `config_copy` as it is.
    pub target: Option<&'a RealmConfig>,
    /// Store rows recovery can't re-derive from the lines, recorded in the intent (secret
    /// hashes only).
    pub intent_rows: Option<Value>,
    /// The op's journal lines `(event, subject, details)`, in order.
    pub lines: Vec<(Event, Value, Value)>,
    /// The op's store changes, run in the commit's transaction after `config_copy`.
    pub effects: &'a dyn Fn(&Transaction, i64) -> Result<(), StoreError>,
    /// Lines computed in the transaction after the effects (see `OpCommit`).
    pub lines_from_effects: Option<&'a nbm_journal::commit::EffectLines<'a>>,
    pub audit_event: &'a str,
    pub audit_details: Value,
    /// Write the configuration file once the intent holds the lines. Needs a `target`.
    pub write_file: bool,
    pub kids: Vec<String>,
    pub steps: Steps<'a>,
}

/// Runs the journal commit: store effects, intent, configuration file, signer steps, lines,
/// head.
///
/// # Errors
/// Anything the commit refuses; the intent then stays for start-up recovery.
pub fn run(c: Commit<'_>, journal: &mut JournalFile) -> Result<(), NbmError> {
    run_ordered(c, journal, false)
}

/// [`run`] for a key change, whose line commutes with every staged event: rows staged while
/// it ran are left for the next flush instead of refusing it (`nbm_journal::commit_commuting`).
///
/// # Errors
/// As [`run`].
pub fn run_key_change(c: Commit<'_>, journal: &mut JournalFile) -> Result<(), NbmError> {
    run_ordered(c, journal, true)
}

fn run_ordered(c: Commit<'_>, journal: &mut JournalFile, commuting: bool) -> Result<(), NbmError> {
    let file_target = match (c.write_file, c.target) {
        (false, _) => None,
        (true, Some(t)) => Some(t),
        (true, None) => {
            return Err(internal(
                format!(
                    "{} asked to write a configuration file it has no configuration for",
                    c.op
                ),
                "Report this as a bug.",
            ))
        }
    };
    let target_config = config_value(c.target)?;
    let now = c.clock.now();
    let mut store = crate::wal_verdict::open_checked(c.paths, &c.realm_id)?;
    let revokes = !commuting && REVOKES.contains(&c.op);
    if revokes {
        // Released first, so the rows ahead may use the reserve's room too.
        crate::space::before_commit(c.paths);
    }
    let ahead = commuting || drain_ahead(&c, &mut store, journal, revokes)?;
    crate::space::before_commit(c.paths);
    // The audit record commits in the same transaction as the change. A malformed last audit row
    // forged by front makes this append fail (Tampered) and the op refuse: accepted,
    // because front can already take its own realm offline (spec §2.7).
    let record = entry(c.who, &c.realm_id, now, c.audit_event, c.audit_details);
    let (target, effects) = (c.target, c.effects);
    let store_effects = |tx: &Transaction| -> Result<(), StoreError> {
        if let Some(t) = target {
            write_config_copy(tx, t, now)?;
        }
        effects(tx, now)?;
        append(tx, &record).map(drop)
    };
    let config_dir = c.paths.config_dir();
    let hook = || -> Result<(), NbmError> {
        if let Some(point) = c.steps.intent_fault {
            fault_point!(point);
        }
        if let Some(t) = file_target {
            write_config(&config_dir, t).map_err(|e| {
                internal(
                    format!("{}: {e}", c.paths.config(&c.realm_id).display()),
                    "Check the config directory permissions and disk space; restart admin to finish the operation.",
                )
            })?;
            fault_point!(c.steps.config_fault);
        }
        if let Some(signer) = c.steps.signer {
            signer()?;
            fault_point!(c.steps.signer_fault);
        }
        Ok(())
    };
    let op = OpCommit {
        name: c.op,
        store_effects: &store_effects,
        admin_lines: c.lines,
        intent_extra: IntentExtra {
            args_redacted: c.args.clone(),
            target_config,
            kids: c.kids,
            rows: c.intent_rows,
        },
        after_intent: if c.write_file || c.steps.signer.is_some() {
            Some(&hook)
        } else {
            None
        },
        finalise: false,
        lines_from_effects: c.lines_from_effects,
    };
    let mut ctx = CommitCtx {
        journal,
        realm_id: &c.realm_id,
        witness_dir: &c.paths.witness_dir(),
        clock: c.clock,
        actor: c.who.journal_actor(),
    };
    if commuting {
        return commit_commuting(&mut ctx, &mut store, op).map(drop);
    }
    // Asked again before each batch ahead of the op's lines: rows staged since the drain
    // above follow the same space rule.
    let mut go_on = || ahead && crate::space::op_drain_may_go_on(c.paths, revokes);
    if commit_while(&mut ctx, &mut store, op, &mut go_on)?.stopped {
        return Err(NbmError::conflict(
            format!(
                "Events staged in {} wait to be journaled ahead of this change, and the journal filesystem has no room for them beyond the space kept for changes like this one.",
                c.realm_id
            ),
            "Free space on the journal volume, then retry; the flush journals the waiting events once there is room.",
        ));
    }
    Ok(())
}

/// Journals the rows staged ahead of the op while free space stays at or above the space
/// reserve's size (an op that `revokes` access: its margin), before the reserve may be
/// released for the op's own commit. `false` when it stopped for space with rows left, which
/// the op's commit then won't drain past one batch. An op that wrote its open intent first
/// can't be preceded by a plain flush; its commit refuses a backlog itself.
fn drain_ahead(
    c: &Commit<'_>,
    store: &mut nbm_store::Store,
    journal: &mut JournalFile,
    revokes: bool,
) -> Result<bool, NbmError> {
    let witness_dir = c.paths.witness_dir();
    if read_intent(&witness_dir, &c.realm_id)?.is_some() {
        return Ok(true);
    }
    let mut room = || crate::space::op_drain_may_go_on(c.paths, revokes);
    if !room() {
        return Ok(false);
    }
    let mut ctx = CommitCtx {
        journal,
        realm_id: &c.realm_id,
        witness_dir: &witness_dir,
        clock: c.clock,
        actor: Actor::System,
    };
    Ok(!flush_while(&mut ctx, store, false, &mut room)?.stopped)
}

/// An intent record with no lines yet: the op's first step with a visible effect has not
/// happened (spec §10 step 6). The commit later rewrites it with its lines.
pub(crate) struct OpenIntent<'a> {
    pub op: &'a str,
    pub args: &'a Value,
    pub target: Option<&'a RealmConfig>,
    pub head_before: Head,
    pub kids: Vec<String>,
    pub step: &'a str,
}

/// Writes the realm's open intent record.
///
/// # Errors
/// `internal` when the configuration can't be serialised or the file can't be written.
pub(crate) fn write_open_intent(
    paths: &Paths,
    id: &RealmId,
    i: OpenIntent<'_>,
) -> Result<(), NbmError> {
    let target_config = config_value(i.target)?;
    let rec = IntentRecord {
        op: i.op.into(),
        args_redacted: i.args.clone(),
        target_config,
        head_before: i.head_before,
        lines: Vec::new(),
        staging_ids: Vec::new(),
        step: i.step.into(),
        kids: i.kids,
        rows: None,
    };
    write_intent(&paths.witness_dir(), id, &rec).map_err(|e| {
        internal(
            format!(
                "{}: {e}",
                witness_intent_path(&paths.witness_dir(), id).display()
            ),
            "Check the directory permissions and disk space, then retry.",
        )
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use nbm_types::SystemClock;
    use serde_json::json;

    #[test]
    fn write_file_without_target_is_internal_before_anything_opens() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path().to_path_buf());
        let realm_id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
        let journal_path = dir.path().join("journal.jsonl");
        let mut journal = JournalFile::create(&journal_path).unwrap();
        let none = |_: &Transaction, _: i64| Ok(());
        let c = Commit {
            paths: &paths,
            realm_id,
            clock: &SystemClock,
            who: &Requester::system(),
            op: "member.disable",
            args: &json!({}),
            target: None,
            intent_rows: None,
            lines: Vec::new(),
            effects: &none,
            lines_from_effects: None,
            audit_event: "member.disabled",
            audit_details: json!({}),
            write_file: true,
            kids: Vec::new(),
            steps: Steps {
                intent_fault: None,
                config_fault: "test.config",
                signer: None,
                signer_fault: "test.signer",
            },
        };
        let err = run(c, &mut journal).unwrap_err();
        assert_eq!(err.code, nbm_types::ErrorCode::Internal);
        assert_eq!(err.fix, "Report this as a bug.");
        assert!(!paths.store(&realm_id).exists());
        assert!(!witness_intent_path(&paths.witness_dir(), &realm_id).exists());
    }
}
