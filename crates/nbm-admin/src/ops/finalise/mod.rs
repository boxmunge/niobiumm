//! `restore.finalise` (contract v2 §6.20, §9.3): the gating, checks 1–3, the intent
//! and a fresh call's start; `steps` runs steps 5–11 for a fresh call and a resume.
mod arrivals;
mod checks;
mod hosts;
mod instance_head;
mod members;
mod own_frames;
mod rebuild;
mod replay;
mod resume;
mod seal;
mod steps;
mod supersede;

pub(crate) use checks::content_detail;
pub(crate) use members::path as members_path;
pub(crate) use steps::run_steps;

use super::apply::refuse_state;
use super::commit_op::{internal, Requester};
use super::read::{inspect_realm, resolve};
use super::realm_op::intent_conflict;
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::fault_point;
use crate::paths::Paths;
use crate::state::RealmState;
use crate::timefmt::stamp;
use checks::Mode;
use nbm_journal::{
    read_intent, remove_intent, witness_intent_path, write_intent, Anchor, IntentRecord,
};
use nbm_proto::SignerRequest;
use nbm_store::invite_token::random_bytes;
use nbm_store::witness::{head_to_value, hex32};
use nbm_store::Head;
use nbm_types::{ErrorCode, NbmError, RealmId, RealmSlug, Sha256Hex};
use replay::Counts;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

#[derive(Deserialize, Serialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct HeadArg {
    seq: u64,
    /// Checked in `restore_finalise`, so a bad hash gets this arg's own copy.
    hash: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Args {
    realm: RealmSlug,
    expected_journal_head: Option<HeadArg>,
    #[serde(default)]
    accept_journal_gap: bool,
    #[serde(default)]
    replay_until_seq: Option<u64>,
    /// Checked before anything else and never recorded in the intent, so an intent stays
    /// in the shape the previous release reads; a resume doesn't compare it.
    #[serde(default, skip_serializing)]
    expected_instance_head: Option<HeadArg>,
}

impl Args {
    /// The arguments an intent records, which a resuming call must repeat.
    fn same_call(&self, other: &Args) -> bool {
        self.realm == other.realm
            && self.expected_journal_head == other.expected_journal_head
            && self.accept_journal_gap == other.accept_journal_gap
            && self.replay_until_seq == other.replay_until_seq
    }
}

fn refuse(code: ErrorCode, field: &str, message: String, fix: &str) -> NbmError {
    NbmError::new(code, Some(field.into()), message, fix)
}

const NOT_MIGRATED_FIX: &str =
    "Check admin's log for the failed start-up migration; finalise runs only on a restore.";
const STORE_TOO_NEW_FIX: &str =
    "Upgrade the identity service, or restore a snapshot taken by this version.";

/// `realm_not_ready` in finalise's words: a too-new store or journal needs an upgrade.
fn not_ready(slug: &str, state: &str) -> NbmError {
    // Contract §9.1's fixes for the too-new states.
    let fix = match state {
        "store_not_migrated" => NOT_MIGRATED_FIX,
        "store_too_new" => STORE_TOO_NEW_FIX,
        _ => "Upgrade the identity service; this journal was written by a newer version.",
    };
    let m = format!("Realm {slug} is {state}, so it can't be finalised.");
    refuse(ErrorCode::RealmNotReady, "/args/realm", m, fix)
}

pub async fn restore_finalise(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    let a: Args = parse_args(&req.args)?;
    if a.replay_until_seq == Some(0) {
        return Err(refuse(
            ErrorCode::InvalidValue,
            "/args/replay_until_seq",
            "replay_until_seq must be at least 1: a cut at 0 would be before the realm existed."
                .into(),
            "Send the seq of the last journal entry to trust, or leave replay_until_seq out.",
        ));
    }
    let heads = [
        (&a.expected_journal_head, "journal", "Send the last_hash journal.export returned for this realm."),
        (&a.expected_instance_head, "instance", "Send the newest instance head the control plane holds (journal.export or realm.tombstone)."),
    ];
    for (h, kind, fix) in heads {
        if matches!(h, Some(h) if Sha256Hex::parse(&h.hash).is_err()) {
            let field = format!("/args/expected_{kind}_head/hash");
            let m = format!("expected_{kind}_head.hash must be 64 lowercase hex digits.");
            return Err(refuse(ErrorCode::InvalidValue, &field, m, fix));
        }
    }
    let slug = a.realm.as_str().to_owned();
    let _config = ctx.config_lock.lock().await;
    let (id, _, too_new) = resolve(ctx, &a.realm)?;
    if too_new {
        return Err(not_ready(&slug, "journal_too_new"));
    }
    if let Some(h) = a.expected_instance_head.clone() {
        pool(ctx, move |p| instance_head::check(p, &h)).await?;
    }
    let (_realm, _running) = (ctx.locks.lock(&id).await, Running::new(ctx, id));
    // An explicit call is what a parked finalise waits for; it parks again if still held.
    ctx.parked.unpark(&id);
    let who = Requester::of(req);
    // An open finalise intent bypasses the state check and is resumed; another op's intent
    // on a realm awaiting finalise is taken over (see `supersede`).
    let mut open = pool(ctx, move |p| Ok(read_intent(&p.witness_dir(), &id)?)).await?;
    // On a realm set aside at start-up nothing retries an open intent. With a snapshot put
    // back again, an interrupted finalise is ended and this call starts from the checks, and
    // another op's intent is taken over as usual; otherwise the record is kept and
    // realm.retry_start_up is the way on. The state is read before anything is removed.
    if let (Some(step), Some(rec)) = (ctx.starting.set_aside(&id), open.as_ref()) {
        let awaiting = inspect_realm(ctx, id, false).await.state == RealmState::AwaitingFinalise;
        let fresh = rec.op == "restore.finalise";
        let taken = if fresh {
            let r = rec.clone();
            awaiting && pool(ctx, move |p| put_back_again(p, &id, &r, false)).await?
        } else {
            awaiting && supersede::takes_over(&rec.op)
        };
        if !taken {
            return Err(crate::set_aside::intent_refusal(&slug, &step, &rec.op));
        }
        if fresh {
            eprintln!("admin: restore.finalise of {slug}: the interrupted finalise of the realm set aside at start-up ({step}) is ended; this call starts from the checks");
            pool(ctx, move |p| remove_rec(p, &id)).await?;
            open = None;
        }
    }
    // New arguments over an open finalise whose store was put back since: its resume would
    // end it on the changed store (`bound`), so it ends now and this call starts from the
    // checks.
    if let Some(rec) = open.clone().filter(|r| r.op == "restore.finalise") {
        if !resume::recorded(&rec)?.same_call(&a)
            && pool(ctx, move |p| put_back_again(p, &id, &rec, true)).await?
        {
            eprintln!("admin: restore.finalise of {slug}: the open finalise with other arguments is ended, its store put back since; this call starts from the checks");
            pool(ctx, move |p| remove_rec(p, &id)).await?;
            open = None;
        }
    }
    match open {
        Some(rec) if rec.op == "restore.finalise" => {
            return resume::resume_call(ctx, id, &slug, &a, who, rec).await
        }
        Some(rec)
            if supersede::takes_over(&rec.op)
                && inspect_realm(ctx, id, false).await.state == RealmState::AwaitingFinalise =>
        {
            let (s, now) = (slug.clone(), ctx.clock.now());
            pool(ctx, move |p| supersede::take_over(p, &id, &s, &rec, now)).await?;
        }
        Some(_) => return Err(intent_conflict(&slug)),
        None => {}
    }
    let found = inspect_realm(ctx, id, false).await;
    match found.state {
        RealmState::AwaitingFinalise => {}
        RealmState::Ready => {
            // Its files read as ready, yet it is still set aside: the release after a
            // finalise or tombstone was cut short, or it was set aside with nothing to restore.
            if let Some(step) = ctx.starting.set_aside(&id) {
                return Err(refuse(
                    ErrorCode::Conflict,
                    "/args/realm",
                    format!("Realm {slug} isn't waiting for a restore to be finalised: its files read as ready, but it is still set aside from start-up (its {step})."),
                    "Run realm.retry_start_up, then restart admin: the next start brings the realm back.",
                ));
            }
            return Err(refuse(
                ErrorCode::Conflict,
                "/args/realm",
                format!("Realm {slug} isn't waiting for a restore to be finalised."),
                "Nothing to finalise: put a snapshot back first, then run restore.finalise.",
            ));
        }
        RealmState::Starting => return Err(refuse_state(found.state, found.unsettled.as_deref())),
        state => return Err(not_ready(&slug, state.as_str())),
    }
    // A snapshot taken by an earlier version is put in WAL mode before any check reads it.
    let s = slug.clone();
    pool(ctx, move |p| {
        crate::to_wal::ensure_wal(p, &id, &checks::store_error(&s))
    })
    .await?;
    let (args, until) = (to_value(&a)?, a.replay_until_seq);
    let s = slug.clone();
    let coverage = pool(ctx, move |p| checks::check(p, &id, &s, &a)).await?;
    // The keys are replaced later, so a signer that is down refuses now, unchanged.
    if let Err(e) = ctx.signer.call(SignerRequest::Ping {}).await {
        eprintln!("admin: restore.finalise of {slug}: the signer: {e}");
        return Err(NbmError::internal("The signer is not reachable, so restore.finalise can't replace the realm's keys; nothing was changed.",
            "Start the signer, then run restore.finalise again.",
        ));
    }
    let now = ctx.clock.now();
    let anchor = match coverage.mode {
        Mode::Complete => None,
        Mode::Gap | Mode::Missing => {
            let actor = who.journal_actor().to_value();
            Some(Anchor::plan(&id, coverage.old, &stamp(now)?, now, actor)?)
        }
    };
    // Accepted unflushed changes are a gap in what the journal covers, but no re-anchor:
    // the journal itself is whole.
    let mode = match coverage.mode {
        Mode::Complete if coverage.unflushed => Mode::Gap,
        m => m,
    };
    let st = FinaliseState {
        mode,
        start: coverage.start.map(head_to_value),
        // Steps 6–7 are recognised by this epoch in the store: it must be new.
        restore_epoch: new_epoch(now, coverage.prior_epoch),
        store_generation: hex32(&coverage.generation),
        generation: hex32(&random_bytes::<32>()?),
        anchor: anchor.as_ref().map(Anchor::to_value),
        requester: who,
        until,
        counts: None,
        sessions_ended: None,
        keys_retired: None,
        rejected: Vec::new(),
        revision: None,
        configuration: None,
    };
    let mut rec = IntentRecord {
        op: "restore.finalise".into(),
        args_redacted: args,
        target_config: None,
        head_before: coverage.old.unwrap_or(ZERO_HEAD),
        lines: Vec::new(),
        staging_ids: Vec::new(),
        step: String::new(),
        kids: Vec::new(),
        rows: None,
    };
    stamp_state(&mut rec, &st, Step::Checked)?;
    let (r, s, name) = (rec.clone(), slug.clone(), anchor.and_then(|a| a.superseded));
    let checked = coverage.members;
    go_on(ctx)?;
    pool(ctx, move |p| {
        name_free(p, name.as_deref(), &s)?;
        members::record_checked(p, &id, &checked)?;
        write_rec(p, &id, &r)
    })
    .await?;
    fault_point!("finalise.intent");
    run_steps(ctx, id, &slug, rec).await
}

/// Whether the store under an open finalise's record is a snapshot put back since: its
/// main file's `meta` row carries neither G′ nor the generation check 2 recorded together
/// with this finalise's restore epoch. A realm reads `awaiting_finalise` for the whole of
/// its own finalise, so the state alone can't tell. A row that can't be read keeps the record;
/// one not read now because admin has a connection open on the store refuses the call for a
/// retry, deciding nothing. With `early`, a record up to `replayed` also owns a store of
/// the generation check 2 recorded: before steps 6–7 reach the main file (a cut-short
/// checkpoint included) its epoch is still the snapshot's, as `bound` allows.
fn put_back_again(
    p: &Paths,
    id: &RealmId,
    rec: &IntentRecord,
    early: bool,
) -> Result<bool, NbmError> {
    let early = early && Step::parse(&rec.step).is_some_and(|s| s <= Step::Replayed);
    let st = state_of(rec)?;
    let m = match nbm_store::cut_checkpoint::main_file_meta(&p.store(id), id) {
        Ok(m) => m,
        Err(e) if nbm_store::is_busy(&e) => {
            return Err(NbmError::new(
                ErrorCode::RealmNotReady,
                Some("/args/realm".into()),
                format!("The store of realm {id} is being read by admin, so whether a snapshot was put back again can't be told now; nothing was changed."),
                "Run restore.finalise again in a few seconds.",
            ));
        }
        Err(e) => {
            eprintln!("admin: restore.finalise of {id}: the store's meta row: {e}");
            return Ok(false);
        }
    };
    let gen = hex32(&m.generation);
    let own = gen == st.generation
        || (gen == st.store_generation && (early || m.restore_epoch == Some(st.restore_epoch)));
    Ok(!own)
}

/// Ends an open `restore.finalise` whose realm reads `ready` on a store of neither its
/// generations (the one check 2 recorded, G′) and holds neither member digest it recorded: the
/// replaced store was put back, and the record would keep it from flushing and outlive it. Its
/// own store carries one of the two generations until the witness holds G′, and its member rows
/// match a recorded digest throughout, so a finalise still under way is never ended. Only a
/// record at or before `keys_listed` is ended: later, the signer may hold only the new keys.
/// The caller holds the realm lock. Returns whether the record was ended.
///
/// # Errors
/// The record can't be removed.
pub(crate) fn end_if_rolled_back(p: &Paths, id: &RealmId, now: i64) -> Result<bool, NbmError> {
    let Ok(Some(rec)) = read_intent(&p.witness_dir(), id) else {
        return Ok(false);
    };
    // Past `keys_listed` the signer may hold only the new keys, which the store put back can't
    // use: the record stays, and the operator's next call decides.
    let keys_kept = Step::parse(&rec.step).is_some_and(|s| s <= Step::KeysListed);
    if rec.op != "restore.finalise" || !keys_kept {
        return Ok(false);
    }
    let gens = state_of(&rec).map(|st| [st.store_generation, st.generation]);
    let found = crate::state::inspect(p, id, false, now);
    let other = match (gens, found.meta.as_ref()) {
        (Ok(g), Some(m)) => !g.contains(&hex32(&m.data_generation)),
        _ => false,
    };
    if !other || found.state != RealmState::Ready || found.tampered || holds_its_members(p, id)? {
        return Ok(false);
    }
    eprintln!("admin: restore.finalise of {id}: the interrupted finalise was ended, since the realm reads ready on another store (the one it replaced, put back); the next call starts from the checks");
    remove_rec(p, id)?;
    Ok(true)
}

/// The store in place holds the member rows the finalise checked or replayed: it is the
/// restored store with another generation and head written into it, not the one it replaced
/// (whose member rows differ), so the record is kept and a resume meets `store_changed`.
fn holds_its_members(p: &Paths, id: &RealmId) -> Result<bool, NbmError> {
    let rec = members::read(p, id)?;
    let d = crate::wal_verdict::open_checked(p, id)?.read_tx(nbm_store::content::member_digest)?;
    Ok(rec.checked == Some(d) || rec.replayed.is_some_and(|(_, r)| r == d))
}

/// The restore epoch: steps 6–7 are recognised by it in the store, so it must
/// differ from the restored store's own; one second on when they collide.
fn new_epoch(now: i64, prior: Option<i64>) -> i64 {
    now.saturating_add(i64::from(prior == Some(now)))
}

/// The superseded name, picked now, must be free.
fn name_free(p: &Paths, name: Option<&str>, slug: &str) -> Result<(), NbmError> {
    match name.filter(|n| p.journal_dir().join(n).symlink_metadata().is_ok()) {
        None => Ok(()),
        Some(n) => Err(refuse(
            ErrorCode::Conflict,
            "/args/realm",
            format!("The superseded journal name {n} of {slug} is taken; try again in a second."),
            "Run restore.finalise again in a second.",
        )),
    }
}

/// The store under an open finalise is no longer the one it checked and reset.
fn store_changed(slug: &str) -> NbmError {
    internal(
        format!("The store of {slug} changed while restore.finalise was open, so that finalise was abandoned before sealing."),
        "Check that the backup to restore is in place, then run restore.finalise again; it starts from the checks.",
    )
}

/// The same on a resume with lines: some of the seal's lines may already be in the journal.
fn seal_abandoned(slug: &str) -> NbmError {
    internal(
        format!("The store of {slug} changed while restore.finalise was sealing, so that finalise was abandoned; any of its seal lines already in the journal stay there, and the next finalise replays over them."),
        "Check that the backup to restore is in place, then run restore.finalise again; it starts from the checks.",
    )
}

/// A journal tail that differs from the recorded seal lines ends the finalise.
fn journal_changed(slug: &str, detail: &str) -> NbmError {
    internal(
        format!("The revocation journal of {slug} was changed while restore.finalise was open: {detail}"),
        "The journal was changed during finalise: restore the journal and the backup, then run restore.finalise again from the start.",
    )
}

const ZERO_HEAD: Head = Head {
    seq: 0,
    hash: [0; 32],
};

/// The finalise intent's `rows`: what a resume needs. G′ is here as hex, as readable
/// to `front` as `.gen` itself; nothing else secret.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct FinaliseState {
    pub mode: Mode,
    pub start: Option<Value>,
    pub restore_epoch: i64,
    /// The restored store's `data_generation` (hex) when checks 1–3 passed.
    pub store_generation: String,
    pub generation: String,
    pub anchor: Option<Value>,
    pub requester: Requester,
    pub until: Option<u64>,
    pub counts: Option<Counts>,
    /// From step 6's reset.
    pub sessions_ended: Option<u64>,
    pub keys_retired: Option<u64>,
    /// The seqs the cut records explicitly, at most `replay::REJECTED_RECORDED`, in the
    /// shape the previous release writes and reads, so that release can still resume an
    /// intent written here.
    pub rejected: Vec<u64>,
    pub revision: Option<u64>,
    pub configuration: Option<String>,
}

/// The last step whose effect is done, as `rec.step` records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Step {
    Checked,
    Migrated,
    Replayed,
    KeysListed,
    KeysMade,
    KeysSet,
    Anchored,
}

impl Step {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Step::Checked => "checked",
            Step::Migrated => "migrated",
            Step::Replayed => "replayed",
            Step::KeysListed => "keys_listed",
            Step::KeysMade => "keys_made",
            Step::KeysSet => "keys_set",
            Step::Anchored => "anchored",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Step> {
        serde_json::from_value(Value::String(s.into())).ok()
    }
}

fn bad_intent(what: &str) -> NbmError {
    internal(
        format!("the restore.finalise intent's {what} is missing or malformed"),
        "Report this: admin wrote an intent it can't read back.",
    )
}

/// The intent's `FinaliseState`.
fn state_of(rec: &IntentRecord) -> Result<FinaliseState, NbmError> {
    let rows = rec.rows.clone().unwrap_or_default();
    serde_json::from_value(rows).map_err(|_| bad_intent("rows"))
}

fn to_value<T: Serialize>(t: &T) -> Result<Value, NbmError> {
    serde_json::to_value(t)
        .map_err(|e| internal(format!("not serialisable: {e}"), "Report this as a bug."))
}

async fn pool<T: Send + 'static>(
    ctx: &Ctx,
    f: impl FnOnce(&Paths) -> Result<T, NbmError> + Send + 'static,
) -> Result<T, NbmError> {
    run(ctx, f).await
}

/// Marks the realm's `restore.finalise` as running while held (`Ctx::finalising`).
struct Running<'a>(&'a Ctx, RealmId);

impl<'a> Running<'a> {
    fn new(ctx: &'a Ctx, id: RealmId) -> Self {
        ctx.finalising.lock().map(|mut f| f.insert(id)).ok();
        Self(ctx, id)
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.finalising.lock().map(|mut f| f.remove(&self.1)).ok();
    }
}

/// Runs `f` on the store pool. Once admin is stopping, its statements and copies stop at
/// their next check, and whatever it then fails with is the stop's refusal.
async fn run<T: Send + 'static, E: From<NbmError> + Send + 'static>(
    ctx: &Ctx,
    f: impl FnOnce(&Paths) -> Result<T, E> + Send + 'static,
) -> Result<T, E> {
    let (paths, ex) = (ctx.paths.clone(), ctx.exports.clone());
    let stop: nbm_store::StopAsked = Arc::new(move || ex.stopping());
    let out = ctx
        .pool
        .run(move || nbm_store::stoppable(stop, || f(&paths)));
    out.await.map_err(|e| {
        if ctx.exports.stopping() {
            stopping().into()
        } else {
            e
        }
    })
}

/// Admin is stopping: no further step starts, and the intent, if written, stays.
fn go_on(ctx: &Ctx) -> Result<(), NbmError> {
    if ctx.exports.stopping() {
        return Err(stopping());
    }
    Ok(())
}

pub(super) fn stopping() -> NbmError {
    internal(
        "admin is stopping, so restore.finalise stopped; every step it finished is kept.".into(),
        "Run restore.finalise again with the same arguments once admin is back; it goes on after its last finished step, or starts from its checks if it had not finished them.",
    )
}

fn intent_io(p: &Paths, id: &RealmId, e: &std::io::Error) -> NbmError {
    let path = witness_intent_path(&p.witness_dir(), id);
    internal(
        format!("{}: {e}", path.display()),
        "Check the witness directory permissions and disk space, then run restore.finalise again.",
    )
}

fn write_rec(p: &Paths, id: &RealmId, rec: &IntentRecord) -> Result<(), NbmError> {
    write_intent(&p.witness_dir(), id, rec).map_err(|e| intent_io(p, id, &e))
}

fn remove_rec(p: &Paths, id: &RealmId) -> Result<(), NbmError> {
    remove_intent(&p.witness_dir(), id).map_err(|e| intent_io(p, id, &e))?;
    members::remove(p, id)
}

/// The refusal of a finalise whose store no longer holds the member rows it last left or
/// checked: the rows changed while it ran. It ends the finalise.
fn members_changed(slug: &str) -> NbmError {
    refuse(
        ErrorCode::SnapshotChanged,
        "/args/realm",
        format!("The restored store of {slug} no longer holds the members, passkeys and roles restore.finalise checked and replayed: it was changed while finalise ran, so that finalise was ended before sealing."),
        "Put the export.snapshot file back as it was exported (contract §9.2 step 3), then run restore.finalise again; it starts from the checks.",
    )
}

fn stamp_state(rec: &mut IntentRecord, st: &FinaliseState, step: Step) -> Result<(), NbmError> {
    rec.step = step.as_str().into();
    rec.rows = Some(to_value(st)?);
    Ok(())
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
