//! Resuming an interrupted `restore.finalise`: by start-up recovery, or by the next
//! call with the same arguments. The actor is whoever finishes it. A reply lost to
//! a crash stays lost: `realm.status` and the audit record carry the outcome.
use super::seal::{check_bound, finish_recorded};
use super::steps::{drive, reply};
use super::{bad_intent, pool, refuse, state_of, to_value, Args, FinaliseState};
use crate::ctx::Ctx;
use crate::ops::commit_op::Requester;
use crate::recover::forward::{redo_keys, target_config};
use crate::recover::{Fail, Outcome};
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
    let (paths, slug, r) = (ctx.paths.clone(), slug.to_owned(), rec.clone());
    let (p, s) = (paths.clone(), slug.clone());
    ctx.pool.run(move || check_bound(&p, &id, &s, &r)).await?;
    let target = target_config(&id, &rec)?.ok_or_else(|| bad_intent("target configuration"))?;
    // A resume may find the signer's idle connection closed.
    ctx.signer.call(SignerRequest::Ping {}).await?;
    redo_keys(ctx, &target).await?;
    let (clock, realms) = (Arc::clone(&ctx.clock), ctx.realms.all().0);
    let aside = ctx.starting.aside();
    ctx.pool
        .run(move || {
            finish_recorded(&paths, &id, &slug, &rec, clock.now())?;
            crate::registry::rebuild_logged(&paths, &realms, &aside);
            Ok((state_of(&rec)?, target))
        })
        .await
}

/// Start-up recovery's first arm, finished as `system`; the reply is not built.
/// A resume that ends the finalise instead returns `Fail::Ended` or `Tamper`.
pub(crate) async fn resume(ctx: &Ctx, id: RealmId, rec: IntentRecord) -> Result<Outcome, Fail> {
    let rec = finished_by(rec, Requester::system())?;
    let entry = ctx.realms.all().0.get(&id).cloned();
    let slug = entry.ok_or_else(|| bad_intent("realm"))?.slug.to_string();
    finish(ctx, id, &slug, rec).await?;
    Ok(Outcome::RolledForward)
}

/// The next call on an open finalise intent: equal parsed arguments resume it, others are
/// refused naming the recorded ones.
pub(super) async fn resume_call(
    ctx: &Ctx,
    id: RealmId,
    slug: &str,
    args: &Args,
    who: Requester,
    rec: IntentRecord,
) -> Result<Value, NbmError> {
    let recorded: Args =
        serde_json::from_value(rec.args_redacted.clone()).map_err(|_| bad_intent("args"))?;
    if !recorded.same_call(args) {
        let recorded = serde_json::to_string(&rec.args_redacted).map_err(|_| bad_intent("args"))?;
        return Err(refuse(
            ErrorCode::Conflict,
            "/args",
            format!(
                "An interrupted finalise of {slug} with other arguments is still open: {recorded}."
            ),
            "Run restore.finalise again with those arguments; it resumes where it stopped.",
        ));
    }
    let rec = finished_by(rec, who)?;
    let (st, target) = finish(ctx, id, slug, rec).await.map_err(Fail::into_error)?;
    let now = ctx.clock.now();
    pool(ctx, move |p| reply(p, &id, &st, &target, now)).await
}
