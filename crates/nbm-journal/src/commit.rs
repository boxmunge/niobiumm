//! The journal commit (spec §4.3 steps 1-9): the only way a line enters a realm journal.
//!
//! The commit numbers lines from the journal file's own head, cached by [`JournalFile`]. It
//! never reads a journal position, time or origin from the store.
use crate::chain::ChainState;
use crate::error::JournalError;
use crate::fault_point;
use crate::file::{JournalFile, MAX_LINE_BYTES};
use crate::intent::{read_intent, remove_intent, write_intent, IntentRecord};
use crate::line::{Actor, Event, JournalLine, Origin};
use crate::outbox_batch::{read_staged, Batch};
use crate::staged::{journal_held, Held};
use crate::subject::{check, Scope};
use crate::witness::{read_head, witness_intent_path, write_head};
use nbm_store::{meta, outbox, Head, Store, StoreError};
use nbm_types::{Clock, ErrorCode, NbmError, RealmId};
use rusqlite::Transaction;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

/// Spec §4.3 step 2: the most outbox rows one commit reads. A larger outbox is journaled
/// in several commits, so what one commit holds in memory (its lines and its intent record)
/// stays small whatever `front` has staged.
pub const OUTBOX_BATCH: usize = 256;

/// The most staged bytes one commit reads: a commit stops before the row that would pass
/// this (it always takes at least one row).
pub const OUTBOX_BATCH_BYTES: usize = 256 * 1024;

/// The most commits one call runs. Reaching it means rows are staged faster than they can be
/// journaled; the call fails loudly instead of holding the realm lock indefinitely.
const MAX_COMMITS: usize = 4096;

/// While the journal is held, a coalescing flush ([`flush_coalescing`]) whose rows would all
/// be counted leaves them staged until the newest journal line is this old (seconds) or a
/// full batch is waiting, so one `journal.refused` line stands for the whole interval.
pub const HELD_COUNT_EVERY: i64 = 60;

/// The intent's `op` for a plain flush; `front` reads it to tell a flush from other ops.
const FLUSH: &str = nbm_store::witness::FLUSH_INTENT_OP;

pub struct CommitCtx<'a> {
    /// The realm journal, locked and verified: opened for this commit, never a handle kept
    /// from earlier. The witness check trusts its verified head (it re-reads the file only
    /// when that head is not the witness head), so its open must be this commit's.
    pub journal: &'a mut JournalFile,
    pub realm_id: &'a RealmId,
    pub witness_dir: &'a Path,
    /// `admin`'s clock: the `at` of every line.
    pub clock: &'a dyn Clock,
    /// The actor of `admin`-origin lines.
    pub actor: Actor<'a>,
}

/// Intent fields only the op knows (spec §10).
#[derive(Debug, Clone, Default)]
pub struct IntentExtra {
    pub args_redacted: Value,
    pub target_config: Option<Value>,
    pub kids: Vec<String>,
    /// Store rows recovery can't re-derive from the lines (secret hashes only).
    pub rows: Option<Value>,
}

/// A journaled admin op's part of the commit.
pub struct OpCommit<'a> {
    pub name: &'a str,
    /// Step 3: the op's store changes, in the commit's transaction.
    pub store_effects: &'a dyn Fn(&Transaction) -> Result<(), StoreError>,
    /// The op's own lines: `(event, subject, details)`, appended after `front`'s.
    pub admin_lines: Vec<(Event, Value, Value)>,
    pub intent_extra: IntentExtra,
    /// Runs after the intent holds the lines (step 5) and before they are appended (step 6),
    /// inside the open store transaction: a configuration op writes its configuration file
    /// and does its signer steps here (spec §10 steps 8-9).
    pub after_intent: Option<&'a dyn Fn() -> Result<(), NbmError>>,
    /// Reserved for `restore.finalise`'s sealing commit; nothing else may set it.
    /// It commits onto a restored store that is behind the witness by design (for every
    /// other op that is a rollback, and the commit refuses: spec §4.3, contract §9.1). It
    /// reads no staged rows (finalise cleared the outbox; anything staged since is from an
    /// untrusted store), and it leaves the intent at `witness_written` for finalise's tail.
    pub finalise: bool,
    /// Extra admin lines computed inside the commit's transaction, after `store_effects`
    /// and after `admin_lines` (e.g. one `family.revoked` per family the effects revoked).
    pub lines_from_effects: Option<&'a EffectLines<'a>>,
}

/// Computes lines from what the transaction's effects just changed.
pub type EffectLines<'a> =
    dyn Fn(&Transaction) -> Result<Vec<(Event, Value, Value)>, StoreError> + 'a;

fn internal(message: String, fix: &str) -> NbmError {
    NbmError::new(ErrorCode::Internal, None, message, fix)
}

fn io_failed(path: &Path, e: &std::io::Error) -> NbmError {
    internal(
        format!("{}: {e}", path.display()),
        "Check the journal and witness directories (permissions, disk space), then restart admin to recover.",
    )
}

/// Refuses to start over an intent recovery hasn't finished. An op may have written its own
/// intent (no lines yet) before calling the commit (spec §10 step 6): that one is returned.
fn check_open_intent(
    ctx: &CommitCtx<'_>,
    op: Option<&OpCommit<'_>>,
) -> Result<Option<IntentRecord>, NbmError> {
    let Some(open) = read_intent(ctx.witness_dir, ctx.realm_id)? else {
        return Ok(None);
    };
    let own = op.is_some_and(|o| o.name == open.op) && open.lines.is_empty();
    if own {
        return Ok(Some(open));
    }
    Err(internal(
        format!(
            "{} records an interrupted {} at step {}; it must be recovered before the next journal commit",
            witness_intent_path(ctx.witness_dir, ctx.realm_id).display(),
            open.op,
            open.step
        ),
        "Restart admin: start-up recovery finishes every open intent.",
    ))
}

/// Builds sealed lines on from the journal's head, checking each against the chain rules.
struct Builder {
    state: ChainState,
    realm_id: RealmId,
    at: i64,
    actor: Value,
    lines: Vec<JournalLine>,
}

impl Builder {
    fn push(
        &mut self,
        origin: Origin,
        event: Event,
        subject: Value,
        actor: Value,
        details: Value,
    ) -> Result<(), NbmError> {
        let fail = |r: String| {
            internal(
                format!("journal line {} can't be built: {r}", event.as_str()),
                "Report this: admin built an invalid journal line; nothing was written.",
            )
        };
        let line = JournalLine::seal(
            self.state.head,
            self.at,
            origin,
            &self.realm_id,
            event,
            subject,
            actor,
            details,
        )
        .ok_or_else(|| fail("seq overflows".into()))?;
        // Never write a line any reader would refuse.
        let len = line.to_line_bytes().len().saturating_sub(1);
        if u64::try_from(len).map_or(true, |n| n > MAX_LINE_BYTES) {
            return Err(fail(format!("it is {len} bytes, over {MAX_LINE_BYTES}")));
        }
        self.state.accept(&line).map_err(fail)?;
        self.lines.push(line);
        Ok(())
    }
}

fn is_finalise(op: Option<&OpCommit<'_>>) -> bool {
    op.is_some_and(|o| o.finalise)
}

/// Inside the commit's transaction, before anything is written: a store whose journal head
/// is behind the witness head is an older copy put back (a rollback). Without a witness
/// head, only a genesis store (seq 0) may proceed. The numbering never uses the store's head.
fn check_store_not_behind(
    ctx: &CommitCtx<'_>,
    tx: &Transaction,
    op: Option<&OpCommit<'_>>,
) -> Result<(), Failure> {
    if is_finalise(op) {
        return Ok(());
    }
    let store = meta::get(tx)?.journal_head;
    let witness = read_head(ctx.witness_dir, ctx.realm_id)?;
    let behind = match witness {
        Some(w) => store.seq < w.seq,
        None => store.seq != 0,
    };
    if !behind {
        return Ok(());
    }
    let witness_seq = witness.map_or_else(
        || "no witness head".to_owned(),
        |w| format!("witness head seq {}", w.seq),
    );
    Err(Failure::Other(NbmError::new(
        ErrorCode::RealmNotReady,
        None,
        format!(
            "the store of {} looks older than its journal (store journal head seq {}, {witness_seq}); nothing was written",
            ctx.realm_id, store.seq
        ),
        "Restore the realm from a snapshot and run restore.finalise.",
    )))
}

/// Before anything is written: the journal file must extend the witness head (its line at the
/// witness `seq` carries the witness hash). A truncated or replaced journal would otherwise be
/// papered over by the new lines. With no witness head only an empty journal may proceed.
/// Nothing bypasses this, `finalise` included. A journal whose verified, locked head (its
/// open's whole-chain pass plus this handle's own appends) is the witness head extends it
/// as it is, while the path still names the file the handle holds; otherwise the file at the
/// path is read again.
fn check_journal_extends_witness(ctx: &CommitCtx<'_>) -> Result<(), NbmError> {
    match read_head(ctx.witness_dir, ctx.realm_id)? {
        Some(w) if w == ctx.journal.head() && ctx.journal.is_at_path() => Ok(()),
        Some(w) => JournalFile::verify_against_witness(ctx.journal.path(), w)
            .map(drop)
            .map_err(NbmError::from),
        None if ctx.journal.head().seq == 0 => Ok(()),
        None => Err(NbmError::new(
            ErrorCode::RealmNotReady,
            None,
            format!(
                "{} has lines but the realm has no witness head; nothing was written",
                ctx.journal.path().display()
            ),
            "Put back the newest off-box journal copy, then run restore.finalise.",
        )),
    }
}

/// What one commit journals: its lines, the outbox rows it consumes, and whether more
/// rows were staged than it took.
struct Built {
    lines: Vec<JournalLine>,
    ids: Vec<i64>,
    more: bool,
}

/// Steps 2-4: the outbox rows, the op's effects, and the lines. An op's lines must follow
/// every row staged before it, so an op whose commit can't take all of them stops here,
/// before its effects, with [`Failure::Backlog`] (unless it is [`Order::MayPrecedeStaged`]).
fn build_lines(
    ctx: &CommitCtx<'_>,
    tx: &Transaction,
    op: Option<&OpCommit<'_>>,
    order: Order,
    coalesce: bool,
) -> Result<Built, Failure> {
    let batch = if is_finalise(op) {
        Batch {
            rows: Vec::new(),
            more: false,
        }
    } else {
        read_staged(tx)?
    };
    if batch.more && op.is_some() && order == Order::AfterEveryStaged {
        return Err(Failure::Backlog);
    }
    let held = !batch.rows.is_empty() && journal_held(ctx.witness_dir, ctx.realm_id)?;
    let mut accepted = Vec::new();
    let mut reasons: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut count = |reason| {
        let n = reasons.entry(reason).or_insert(0);
        *n = n.saturating_add(1);
    };
    let mut ids = Vec::with_capacity(batch.rows.len());
    let mut hold = Held::default();
    for (id, parsed) in batch.rows {
        ids.push(id);
        match parsed {
            Ok(e) => match hold.reason(&e).filter(|_| held) {
                Some(reason) => count(reason),
                None => accepted.push(e),
            },
            Err(r) => count(r.reason()),
        }
    }
    let counts_only = held && op.is_none() && accepted.is_empty();
    if coalesce && counts_only && !batch.more && ids.len() < OUTBOX_BATCH {
        let recent = ctx
            .journal
            .last_at()
            .is_some_and(|at| ctx.clock.now().saturating_sub(at) < HELD_COUNT_EVERY);
        if recent {
            // Nothing but counts: left staged for a later flush's one line.
            return Ok(Built {
                lines: Vec::new(),
                ids: Vec::new(),
                more: false,
            });
        }
    }
    if let Some(op) = op {
        (op.store_effects)(tx)?;
    }
    let mut b = Builder {
        state: ctx.journal.chain_state().clone(),
        realm_id: *ctx.realm_id,
        at: ctx.clock.now(),
        actor: ctx.actor.to_value(),
        lines: Vec::new(),
    };
    for e in accepted {
        let details = e.details();
        b.push(
            Origin::Front,
            e.event,
            e.subject,
            json!({"kind": "front"}),
            details,
        )?;
    }
    let refused: u64 = reasons.values().fold(0, |a, n| a.saturating_add(*n));
    if refused > 0 {
        let subject = json!({"count": refused, "reasons": reasons});
        b.push(
            Origin::Admin,
            Event::JournalRefused,
            subject,
            b.actor.clone(),
            json!({}),
        )?;
    }
    let mut admin_lines = op.map(|o| o.admin_lines.clone()).unwrap_or_default();
    if let Some(f) = op.and_then(|o| o.lines_from_effects) {
        admin_lines.extend(f(tx)?);
    }
    for (event, subject, details) in admin_lines {
        check(Scope::Realm, event, &subject).map_err(|r| {
            internal(
                format!("admin line {}: {r}", event.as_str()),
                "Report this: admin built an invalid journal line; nothing was written.",
            )
        })?;
        b.push(Origin::Admin, event, subject, b.actor.clone(), details)?;
    }
    Ok(Built {
        lines: b.lines,
        ids,
        more: batch.more,
    })
}

/// A failure inside the store transaction: a store error, or anything else.
enum Failure {
    Store(StoreError),
    Other(NbmError),
    /// An op found more staged rows than one commit takes; nothing was written.
    Backlog,
}

impl From<StoreError> for Failure {
    fn from(e: StoreError) -> Self {
        Failure::Store(e)
    }
}

impl From<JournalError> for Failure {
    fn from(e: JournalError) -> Self {
        Failure::Other(e.into())
    }
}

impl From<NbmError> for Failure {
    fn from(e: NbmError) -> Self {
        Failure::Other(e)
    }
}

/// Steps 5-7 (before the store commit): intent, append, store head and outbox.
fn write_through(
    ctx: &mut CommitCtx<'_>,
    tx: &Transaction,
    op: Option<&OpCommit<'_>>,
    lines: Vec<JournalLine>,
    ids: Vec<i64>,
    prior: Option<&IntentRecord>,
) -> Result<(Head, Option<IntentRecord>), Failure> {
    let head_before = ctx.journal.head();
    if lines.is_empty() && op.is_none() {
        // Nothing to journal. Still rewrite the store's head from the file: front may have
        // moved it (spec §4.3 consequences).
        meta::set_journal_head(tx, head_before)?;
        return Ok((head_before, None));
    }
    let extra = op.map(|o| o.intent_extra.clone()).unwrap_or_default();
    let mut intent = IntentRecord {
        op: op.map_or(FLUSH, |o| o.name).to_owned(),
        args_redacted: extra.args_redacted,
        target_config: extra.target_config,
        head_before,
        lines,
        staging_ids: ids,
        step: "lines_built".into(),
        kids: extra.kids,
        rows: extra.rows,
    };
    let intent_path = witness_intent_path(ctx.witness_dir, ctx.realm_id);
    write_intent(ctx.witness_dir, ctx.realm_id, &intent)
        .map_err(|e| io_failed(&intent_path, &e))?;
    fault_point!("commit.intent_written");
    if let Some(hook) = op.and_then(|o| o.after_intent) {
        hook()?;
        // Recovery can tell the hook's effects (config file, signer steps) happened.
        intent.step = "effects_done".into();
        write_intent(ctx.witness_dir, ctx.realm_id, &intent)
            .map_err(|e| io_failed(&intent_path, &e))?;
    }
    if let Err(e) = ctx.journal.append(&intent.lines) {
        let err = io_failed(ctx.journal.path(), &e);
        // Nothing reached the journal or left the store, which rolls back: this record has
        // nothing to recover. The op's own earlier open record goes back; else the file goes.
        let effects_outside = op.and_then(|o| o.after_intent).is_some() || is_finalise(op);
        if !ctx.journal.is_poisoned() && !effects_outside {
            match prior {
                Some(open) => write_intent(ctx.witness_dir, ctx.realm_id, open),
                None => remove_intent(ctx.witness_dir, ctx.realm_id),
            }
            .map_err(|re| io_failed(&intent_path, &re))?;
        }
        return Err(err.into());
    }
    fault_point!("commit.appended");
    intent.step = "appended".into();
    write_intent(ctx.witness_dir, ctx.realm_id, &intent)
        .map_err(|e| io_failed(&intent_path, &e))?;
    let head = ctx.journal.head();
    meta::set_journal_head(tx, head)?;
    outbox::delete(tx, &intent.staging_ids)?;
    Ok((head, Some(intent)))
}

/// Runs the journal commit (spec §4.3 steps 1-9) and returns the new head.
///
/// The outbox is journaled in bounded commits ([`OUTBOX_BATCH`], [`OUTBOX_BATCH_BYTES`]).
/// A plain flush (`op` `None`) commits until the outbox is empty. An op's own commit runs
/// once every row staged before it has been journaled, so its lines always come after them:
/// while more than one batch is staged it first runs plain flush commits.
///
/// The caller holds the realm's op lock; `ctx.journal` holds the journal's `flock`. If
/// anything fails after an intent is written, the intent stays for start-up recovery and
/// every later commit refuses until it has run.
///
/// # Errors
/// An open intent from another op; a store failure (step 1's schema re-check included); an
/// invalid admin line; any journal, intent or witness I/O error; an outbox that keeps
/// refilling for `MAX_COMMITS` commits; an op that wrote its own intent before the commit
/// while more than one batch is staged (drain first with a plain flush).
pub fn commit(
    ctx: &mut CommitCtx<'_>,
    store: &mut Store,
    op: Option<OpCommit<'_>>,
) -> Result<Head, NbmError> {
    commit_ordered(ctx, store, op, Order::AfterEveryStaged, false, None).map(|d| d.head)
}

/// What a plain flush that may stop between commits ([`flush_while`]) did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drained {
    pub head: Head,
    /// It stopped because `go_on` said so, with rows still staged.
    pub stopped: bool,
}

/// A plain flush ([`commit`] with no op, or [`flush_coalescing`] with `coalesce`) that asks
/// `go_on` after each commit that left rows staged whether to carry on. When it answers
/// `false` the flush ends there, between commits, with every journaled row committed and
/// the rest still staged.
///
/// # Errors
/// As [`commit`].
pub fn flush_while(
    ctx: &mut CommitCtx<'_>,
    store: &mut Store,
    coalesce: bool,
    go_on: &mut dyn FnMut() -> bool,
) -> Result<Drained, NbmError> {
    commit_ordered(
        ctx,
        store,
        None,
        Order::AfterEveryStaged,
        coalesce,
        Some(go_on),
    )
}

/// A plain flush ([`commit`] with no op) for the flusher's routine work, which rows `front`
/// stages drive: while the journal is held, rows that would all be counted are left staged
/// until [`HELD_COUNT_EVERY`] has passed since the newest line or a full batch is waiting.
/// Every other caller flushes at once.
///
/// # Errors
/// As [`commit`].
pub fn flush_coalescing(ctx: &mut CommitCtx<'_>, store: &mut Store) -> Result<Head, NbmError> {
    commit_ordered(ctx, store, None, Order::AfterEveryStaged, true, None).map(|d| d.head)
}

/// [`commit`] for an op whose lines and store effects commute with every event `front` can
/// stage (a key change: replay gives its line no store effect, and no staged event reads
/// the realm's keys). Its commit takes at most one batch of staged rows ahead of its own
/// lines and leaves the rest staged for the next flush, so rows staged while the op ran
/// (`front` keeps staging during key generation) can never make it refuse.
///
/// # Errors
/// As [`commit`], except that a large outbox never refuses the op.
pub fn commit_commuting(
    ctx: &mut CommitCtx<'_>,
    store: &mut Store,
    op: OpCommit<'_>,
) -> Result<Head, NbmError> {
    commit_ordered(ctx, store, Some(op), Order::MayPrecedeStaged, false, None).map(|d| d.head)
}

/// Where an op's lines go relative to the staged rows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Order {
    /// After every staged row: a backlog is journaled first.
    AfterEveryStaged,
    /// After at most one batch; rows beyond it are journaled by the next flush.
    MayPrecedeStaged,
}

fn commit_ordered(
    ctx: &mut CommitCtx<'_>,
    store: &mut Store,
    op: Option<OpCommit<'_>>,
    order: Order,
    coalesce: bool,
    mut go_on: Option<&mut dyn FnMut() -> bool>,
) -> Result<Drained, NbmError> {
    if let Some(r) = ctx.journal.realm_id() {
        if r != ctx.realm_id {
            return Err(internal(
                format!(
                    "{} belongs to {r}, not {}",
                    ctx.journal.path().display(),
                    ctx.realm_id
                ),
                "Report this: admin opened the wrong journal file.",
            ));
        }
    }
    if let Some(offset) = ctx.journal.torn_tail() {
        return Err(JournalError::Torn {
            path: ctx.journal.path().to_path_buf(),
            offset,
        }
        .into());
    }
    for _ in 0..MAX_COMMITS {
        match commit_once(ctx, store, op.as_ref(), order, coalesce)? {
            Once::Done { head, more } if !more || op.is_some() => {
                return Ok(Drained {
                    head,
                    stopped: false,
                })
            }
            Once::Done { head, .. } => {
                if go_on.as_mut().is_some_and(|g| !g()) {
                    return Ok(Drained {
                        head,
                        stopped: true,
                    });
                }
            }
            Once::Backlog => {
                refuse_drain_over_own_intent(ctx)?;
                commit_once(ctx, store, None, order, false)?;
            }
        }
    }
    Err(internal(
        format!(
            "the outbox of {} still held staged events after {MAX_COMMITS} journal commits",
            ctx.realm_id
        ),
        "Check health for the realm; front is staging events faster than admin can journal them. Retry once it settles.",
    ))
}

/// An op that wrote its own intent (no lines yet) before the commit can't be preceded by a
/// plain flush, which needs the intent file for its own record.
fn refuse_drain_over_own_intent(ctx: &CommitCtx<'_>) -> Result<(), NbmError> {
    if read_intent(ctx.witness_dir, ctx.realm_id)?.is_none() {
        return Ok(());
    }
    Err(internal(
        format!(
            "more than one batch of staged events is waiting in {}; they must be journaled before this op's intent is written",
            ctx.realm_id
        ),
        "Wait for admin's retry (or restart admin): recovery finishes the open record, then the flush journals the waiting events.",
    ))
}

/// What one commit did.
enum Once {
    Done {
        head: Head,
        more: bool,
    },
    /// An op found more staged rows than one commit takes; nothing was written.
    Backlog,
}

/// One bounded commit.
fn commit_once(
    ctx: &mut CommitCtx<'_>,
    store: &mut Store,
    op: Option<&OpCommit<'_>>,
    order: Order,
    coalesce: bool,
) -> Result<Once, NbmError> {
    let prior = check_open_intent(ctx, op)?;
    check_journal_extends_witness(ctx)?;

    let mut failure = None;
    let mut backlog = false;
    let mut more = false;
    let committed = store.write_tx(|tx| {
        let run = check_store_not_behind(ctx, tx, op)
            .and_then(|()| build_lines(ctx, tx, op, order, coalesce))
            .and_then(|b| {
                more = b.more;
                write_through(ctx, tx, op, b.lines, b.ids, prior.as_ref())
            });
        run.map_err(|f| match f {
            Failure::Store(e) => e,
            Failure::Other(e) => {
                failure = Some(e);
                // Any error rolls the transaction back; the real one is in `failure`.
                StoreError::Migration("journal commit aborted".into())
            }
            Failure::Backlog => {
                backlog = true;
                StoreError::Migration("journal commit deferred".into())
            }
        })
    });
    if backlog {
        return Ok(Once::Backlog);
    }
    let (head, intent) = match (committed, failure) {
        (_, Some(e)) => return Err(e),
        (Err(e), None) => return Err(e.into()),
        (Ok(v), None) => v,
    };
    let Some(mut intent) = intent else {
        return Ok(Once::Done { head, more });
    };
    fault_point!("commit.store_committed");
    let intent_path = witness_intent_path(ctx.witness_dir, ctx.realm_id);
    intent.step = "store_committed".into();
    write_intent(ctx.witness_dir, ctx.realm_id, &intent)
        .map_err(|e| io_failed(&intent_path, &e))?;
    write_head(ctx.witness_dir, ctx.realm_id, head).map_err(|e| io_failed(ctx.witness_dir, &e))?;
    fault_point!("commit.witness_written");
    if is_finalise(op) {
        // Finalise's tail (generation, registry) runs next and removes the intent itself.
        intent.step = "witness_written".into();
        write_intent(ctx.witness_dir, ctx.realm_id, &intent)
            .map_err(|e| io_failed(&intent_path, &e))?;
    } else {
        remove_intent(ctx.witness_dir, ctx.realm_id).map_err(|e| io_failed(&intent_path, &e))?;
    }
    Ok(Once::Done { head, more })
}
