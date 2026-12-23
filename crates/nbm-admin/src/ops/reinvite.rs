//! `member.reinvite` (contract §6.14): removes a member's passkeys, ends everything they
//! hold and issues an invite bound to them, shown once as a URL. The token is never
//! stored, logged, audited or journaled: only its SHA-256 reaches the store and intent.
use super::commit_op::internal;
use super::member_effects::{reinvite, ReinviteRows};
use super::member_state::MemberOp;
use super::realm_op::{hold, ready};
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::fault_point;
use crate::invite_token::{invite_ttl, new_invite_id, InviteToken};
use crate::timefmt::rfc3339;
use nbm_journal::Event;
use nbm_store::members::{credential_ids, NewInvite};
use nbm_store::{open_store, OpenMode, StoreError};
use nbm_types::{NbmError, RealmSlug, UserId};
use rusqlite::Transaction;
use serde::Deserialize;
use serde_json::{json, Value};
use std::cell::Cell;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
    user_id: UserId,
    ttl_seconds: Option<i64>,
}

pub async fn member_reinvite(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    let a: Args = parse_args(&req.args)?;
    let ttl = invite_ttl(a.ttl_seconds)?;
    let held = hold(ctx, &a.realm).await?;
    let job = MemberOp::new(ctx, req, held.id, a.user_id);
    let out = ctx.pool.run(move || run(&job, ttl)).await;
    drop(held);
    out
}

fn run(job: &MemberOp, ttl: i64) -> Result<Value, NbmError> {
    let now = job.clock.now();
    let (cfg, _) = ready(&job.paths, &job.realm_id, now)?;
    let user = job.user;
    let (token, token_hash) = InviteToken::generate()?;
    let invite_id = new_invite_id()?;
    let expires_at = now.checked_add(ttl).ok_or_else(|| {
        internal(
            "The invite's expiry time overflows.".into(),
            "Correct the system clock, then retry.",
        )
    })?;
    // The reply's URL and time are ready before the commit, so nothing after it can fail
    // and lose the token.
    let url = token.url(&cfg.realm.issuer);
    let expires = rfc3339(expires_at)?;
    let invite = NewInvite {
        invite_id,
        token_hash,
        roles: Vec::new(),
        realm_admin: false,
        name_hint: None,
        for_user_id: Some(user),
        created_by: job.who.actor.clone(),
        created_at: now,
        expires_at,
    };
    // The intent names the passkeys the commit deletes, so recovery deletes exactly these;
    // the commit refuses if the member enrolled another one in between.
    let store = open_store(
        &job.paths.store(&job.realm_id),
        &job.realm_id,
        OpenMode::Admin,
    )?;
    let creds = store.read_tx(|tx| credential_ids(tx, &user))?;
    drop(store);
    let rows = ReinviteRows::new(invite, &creds);
    let intent_rows = serde_json::to_value(&rows).map_err(|e| {
        internal(
            format!("invite not serialisable: {e}"),
            "Report this as a bug.",
        )
    })?;
    let counts = Cell::new((0u64, 0u64, 0u64));
    let hook = |tx: &Transaction| -> Result<Value, StoreError> {
        let (e, removed) = reinvite(tx, &user, &rows, now)?;
        counts.set((removed, e.sessions_ended, e.families_revoked));
        Ok(json!({
            "sessions_ended": e.sessions_ended,
            "families_revoked": e.families_revoked,
            "invites_voided": e.invites_voided,
            "passkeys_removed": removed,
        }))
    };
    let details = json!({"user_id": user.to_string(), "invite_id": invite_id.to_string()});
    job.commit(
        "member.reinvite",
        Event::UserReinvited,
        "user.reinvited",
        details,
        Some(intent_rows),
        &hook,
    )?;
    fault_point!("member_reinvite.commit");
    let (passkeys, sessions, families) = counts.get();
    Ok(json!({
        "invite_id": invite_id.to_string(),
        "url": url,
        "expires_at": expires,
        "passkeys_removed": passkeys,
        "sessions_ended": sessions,
        "families_revoked": families,
    }))
}
