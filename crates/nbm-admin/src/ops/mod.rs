//! Op dispatch (contract §6.4). Each op parses its own arguments and runs to completion
//! before its reply is written.
pub(crate) mod apply;
mod asset;
mod audit_export;
pub(crate) mod commit_op;
mod export_copy;
mod export_snapshot;
pub(crate) mod families;
pub(crate) mod finalise;
pub(crate) mod health;
mod invite;
mod journal_export;
pub(crate) mod key_change;
pub(crate) mod keys_rotate;
pub(crate) mod member_effects;
mod member_list;
mod member_state;
mod prune;
mod read;
pub(crate) mod realm_op;
mod reinvite;
pub(crate) mod retiring;
mod rotate;
pub(crate) mod signer_ops;
mod status;
pub(crate) mod tombstone;

use crate::ctx::Ctx;
use crate::envelope::{self, Op, Request};
use nbm_types::NbmError;
use serde::Deserialize;
use serde_json::Value;

/// Arguments of an op that takes none: only `{}` is accepted.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NoArgs {}

/// Runs one validated request and returns the response line body.
pub async fn dispatch(ctx: &Ctx, req: Request) -> Value {
    let id = req.id.clone();
    match run(ctx, &req).await {
        Ok(result) => envelope::success(&id, result),
        Err(e) => envelope::refusal(Some(&id), &envelope::with_reference(e)),
    }
}

async fn run(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    // While start-up work on the stores runs, only the reports answer.
    let report = matches!(
        req.op,
        Op::Ping | Op::Health | Op::RealmList | Op::RealmStatus
    );
    if !report && ctx.starting.is_on() {
        return Err(crate::startup::refusal());
    }
    // A realm set aside at start-up takes only the ops that replace or remove it.
    let aside = aside_realm(ctx, req);
    if let Some((id, slug, step)) = &aside {
        let ends_it = matches!(req.op, Op::RestoreFinalise | Op::RealmTombstone);
        if !report && !ends_it {
            return Err(crate::set_aside::refusal(
                slug,
                step,
                ctx.starting.retry_pending(id),
            ));
        }
        let done = run_op(ctx, req).await;
        // A tombstone that failed after its commit has ended the realm all the same: released,
        // the tick finishes its clean-up.
        let gone = req.op == Op::RealmTombstone && !ctx.realms.all().0.contains_key(id);
        if ends_it && (done.is_ok() || gone) {
            crate::startup::release_after(ctx, *id).await;
        }
        return done;
    }
    run_op(ctx, req).await
}

/// The realm the request's `realm` argument names, with its step, when it was set aside at
/// start-up.
fn aside_realm(ctx: &Ctx, req: &Request) -> Option<(nbm_types::RealmId, String, String)> {
    let slug = req.args.get("realm").and_then(Value::as_str)?;
    let (realms, _) = ctx.realms.all();
    let (id, _) = realms.iter().find(|(_, e)| e.slug.as_str() == slug)?;
    let step = ctx.starting.set_aside(id)?;
    Some((*id, slug.to_owned(), step))
}

async fn run_op(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    match req.op {
        Op::Ping => {
            envelope::parse_args::<NoArgs>(&req.args)?;
            Ok(read::ping())
        }
        Op::Health => {
            envelope::parse_args::<NoArgs>(&req.args)?;
            Ok(health::health(ctx).await)
        }
        Op::RealmList => {
            envelope::parse_args::<NoArgs>(&req.args)?;
            read::realm_list(ctx).await
        }
        Op::RealmStatus => status::realm_status(ctx, &req.args).await,
        Op::RealmApply => apply::realm_apply(ctx, req).await,
        Op::AssetPut => asset::asset_put(ctx, req).await,
        Op::RealmPrune => prune::realm_prune(ctx, req).await,
        Op::RealmTombstone => tombstone::realm_tombstone(ctx, req).await,
        Op::ClientRotate => rotate::client_rotate(ctx, req).await,
        Op::KeysRotate => keys_rotate::keys_rotate(ctx, req).await,
        Op::InviteCreate => invite::invite_create(ctx, req).await,
        Op::MemberList => member_list::member_list(ctx, &req.args).await,
        Op::MemberDisable => member_state::member_disable(ctx, req).await,
        Op::MemberEnable => member_state::member_enable(ctx, req).await,
        Op::MemberReinvite => reinvite::member_reinvite(ctx, req).await,
        Op::ExportSnapshot => export_snapshot::export_snapshot(ctx, req).await,
        Op::AuditExport => audit_export::audit_export(ctx, &req.args).await,
        Op::JournalExport => journal_export::journal_export(ctx, req).await,
        Op::RestoreFinalise => finalise::restore_finalise(ctx, req).await,
        Op::RealmRetryStartUp => {
            envelope::parse_args::<NoArgs>(&req.args)?;
            crate::startup::retry(ctx)
        }
    }
}
