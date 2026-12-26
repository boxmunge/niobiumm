//! Resuming an interrupted `restore.finalise` by the next call with the same arguments
//! (admin never resumes one by itself). The actor is whoever finishes it. A reply lost to
//! a crash stays lost: `realm.status` and the audit record carry the outcome.
use super::seal::{check_bound, finish_recorded};
use super::steps::{drive, reply};
use super::{bad_intent, go_on, pool, refuse, run, state_of, to_value, Args, FinaliseState};
use crate::ctx::Ctx;
use crate::ops::commit_op::Requester;
use crate::recover::forward::{redo_keys, target_config};
use crate::recover::Fail;
use nbm_journal::IntentRecord;
use nbm_proto::SignerRequest;
use nbm_store::RealmConfig;
use nbm_types::{ErrorCode, NbmError, RealmId};
use serde_json::Value;
use std::sync::Arc;

/// The intent with `who` as the requester its remaining steps record.
fn finished_by(mut rec: IntentRecord, who: Requester) -> Result<IntentRecord, NbmError> {
    let mut st = state_of(&rec)?;
    st.requester = who;
    rec.rows = Some(to_value(&st)?);
    Ok(rec)
}

/// Finishes the finalise: `drive` without lines; with them, checks the store is still the bound one before anything is
/// written, redoes the keys (idempotent), then finishes the recorded sealing commit. The
/// caller holds the configuration lock and the realm lock.
async fn finish(
    ctx: &Ctx,
    id: RealmId,
    slug: &str,
    rec: IntentRecord,
) -> Result<(FinaliseState, RealmConfig), Fail> {
    if rec.lines.is_empty() {
        return drive(ctx, id, slug, rec, false).await;
    }
    let (slug, r) = (slug.to_owned(), rec.clone());
    let s = slug.clone();
    run(ctx, move |p| check_bound(p, &id, &s, &r)).await?;
    let target = target_config(&id, &rec)?.ok_or_else(|| bad_intent("target configuration"))?;
    // A resume may find the signer's idle connection closed.
    ctx.signer.call(SignerRequest::Ping {}).await?;
    redo_keys(ctx, &target).await?;
    go_on(ctx)?;
    let (clock, realms) = (Arc::clone(&ctx.clock), ctx.realms.all().0);
    let aside = ctx.starting.aside();
    run(ctx, move |p| {
        finish_recorded(p, &id, &slug, &rec, clock.now())?;
        crate::registry::rebuild_logged(p, &realms, &aside);
        Ok((state_of(&rec)?, target))
    })
    .await
}

/// The arguments an open finalise intent records.
pub(super) fn recorded(rec: &IntentRecord) -> Result<Args, NbmError> {
    serde_json::from_value(rec.args_redacted.clone()).map_err(|_| bad_intent("args"))
}

/// The next call on an open finalise intent: equal parsed arguments resume it, others are
/// refused naming the recorded ones. The one change allowed is adding `accept_journal_gap`,
/// the answer to a resume's unflushed refusal: the intent then records it.
pub(super) async fn resume_call(
    ctx: &Ctx,
    id: RealmId,
    slug: &str,
    args: &Args,
    who: Requester,
    mut rec: IntentRecord,
) -> Result<Value, NbmError> {
    let mut want = recorded(&rec)?;
    want.accept_journal_gap |= args.accept_journal_gap;
    if !want.same_call(args) {
        let recorded = serde_json::to_string(&rec.args_redacted).map_err(|_| bad_intent("args"))?;
        return Err(refuse(
            ErrorCode::Conflict,
            "/args",
            format!(
                "An interrupted finalise of {slug} with other arguments is still open: {recorded}."
            ),
            "Run restore.finalise with those arguments to finish it first (its store is the one it reset), then call again with the new ones.",
        ));
    }
    rec.args_redacted = to_value(&want)?;
    let rec = finished_by(rec, who)?;
    let (st, target) = finish(ctx, id, slug, rec).await.map_err(Fail::into_error)?;
    let now = ctx.clock.now();
    pool(ctx, move |p| reply(p, &id, &st, &target, now)).await
}
