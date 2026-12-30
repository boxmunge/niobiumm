//! `grant_type=refresh_token` (contract §4.4). The client's secret is checked
//! before the token is looked at, so a wrong secret never burns one. Then one staged
//! transaction runs the refusals in order, the scope check, the rotation and
//! the session touch. Signing follows the commit; if it fails, or the tokens can no longer
//! be handed over (the request stopped waiting), a second transaction undoes the rotation so
//! the client can retry with the same token, or, when the undelivered token was already
//! rotated from, revokes the family `not_delivered`.
use super::claims::{self, TOKEN_TTL};
use super::client_auth::{self, Presented};
use super::grant::broken;
use super::mint::{self, Minted};
use super::refresh_token::{self, Salt, Secret};
use super::{invalid_request, no_store_json, oauth_error, unavailable, Form, ROUTE};
use crate::audit_origin::Origin;
use crate::ceremony::engine::random_ulid;
use crate::http::state::AppState;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::realm_ctx::RealmCtx;
use crate::session::idle_seconds;
use crate::stage::{staged_write_with, ClaimedActor, FrontEvent, RevokeReason, Staged};
use axum::http::StatusCode;
use axum::response::Response;
use nbm_store::families::{self, OFFLINE_IDLE};
use nbm_store::members::{self, UserState};
use nbm_store::refresh::{self, RefreshRow, Rotation, Standing};
use nbm_store::{audit, sessions, StoreError};
use nbm_types::{ClientId, NbmError, RoleName, Ulid, UserId};
use rusqlite::Transaction;
use serde_json::json;

const MISSING: &str = "A refresh_token grant needs refresh_token.";
const BAD_GRANT: &str = "The refresh token is invalid, expired, revoked or already used, or \
                         was not issued to this client.";
const BAD_SCOPE: &str =
    "The requested scope must include openid and may only narrow the original grant.";

/// Why the transaction refused.
enum Refusal {
    Grant,
    Scope,
    /// Admin is removing the member's access.
    Ending,
}

/// What a committed rotation hands to signing.
struct Granted {
    user: UserId,
    /// The new refresh token.
    token: String,
    rotation: Rotation,
    gid: Ulid,
    offline: bool,
    sid: Ulid,
    auth_time: i64,
    amr: Vec<String>,
    roles: Vec<RoleName>,
    name: Option<String>,
    scope: String,
}

type Outcome = Result<Granted, Refusal>;

/// Everything the transaction needs from the request, owned so it can move into the store's
/// blocking pool.
struct Ask {
    presented: refresh::Presented,
    secret: Secret,
    salt: Salt,
    client: ClientId,
    allowed: Vec<RoleName>,
    active: Vec<RoleName>,
    scope: Option<String>,
    epoch: Option<i64>,
    idle: i64,
    origin: Origin,
    ending: crate::admin_busy::Ending,
    label: Option<nbm_types::Label>,
}

/// Runs the grant for the throttled-but-unverified credentials `p`.
pub async fn exchange(
    state: &AppState,
    realm: &RealmCtx,
    ip: &ClientIp,
    rid: &RequestId,
    p: &Presented,
    form: &Form,
) -> Response {
    run(state, realm, ip, rid, p, form)
        .await
        .unwrap_or_else(|r| r)
}

fn invalid_grant() -> Response {
    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", BAD_GRANT)
}

async fn run(
    state: &AppState,
    realm: &RealmCtx,
    ip: &ClientIp,
    rid: &RequestId,
    p: &Presented,
    form: &Form,
) -> Result<Response, Response> {
    let down = |e: NbmError| unavailable(realm, ROUTE, &e);
    let client = client_auth::verify(realm, ip, ROUTE, p).await?;
    let text = form
        .get("refresh_token")
        .ok_or_else(|| invalid_request(MISSING))?;
    let Some((presented, secret)) = refresh_token::parse(text) else {
        return Err(invalid_grant());
    };
    let ending = crate::admin_busy::ending(realm).map_err(down)?;
    if ending.families_of(client.label.as_ref()) {
        return Err(super::removal_pending());
    }
    let salt = refresh_token::new_salt().map_err(down)?;
    // Drawn before the rotation commits: no failure between commit and signing may skip the
    // undo.
    let jti = random_ulid().map_err(down)?;
    let origin = Origin::new(realm, ip, rid);
    let now = origin.at;
    let ask = Ask {
        presented,
        secret,
        salt,
        client: client.client_id,
        allowed: client.allowed_roles.clone(),
        active: claims::active_roles(realm),
        scope: form.get("scope").map(str::to_owned),
        epoch: realm.restore_epoch,
        idle: idle_seconds(realm).map_err(down)?,
        origin,
        ending,
        label: client.label.clone(),
    };
    let (state2, realm2, cid) = (state.clone(), realm.clone(), client.client_id);
    // The rotation and the signing keep the request's deadline in the task; the undo after a
    // stopped request does not, so it always gets to run.
    let deadline = crate::deadline::current();
    let work = async move { rotate_and_sign(&state2, &realm2, ask, cid, jti, now, deadline).await };
    let late = realm.clone();
    // The rotation, the signing and the hand-over run as one detached task, so a request that
    // stops waiting at any point after this never leaves a committed rotation in place: its
    // tokens are undone as if signing had failed, and the client's retry with the same token
    // is not taken for reuse.
    let out = mint::detached(work, move |out| async move {
        if let Ok(Ok(d)) = out {
            let e = mint::not_delivered();
            let e = undo(&late, d.rotation, d.gid, now, e).await;
            mint::undelivered(&late, &e);
        }
    })
    .await
    .map_err(down)?;
    match out.map_err(down)? {
        Ok(d) => Ok(no_store_json(
            StatusCode::OK,
            &json!({
                "access_token": d.minted.access_token, "token_type": "Bearer",
                "expires_in": TOKEN_TTL, "id_token": d.minted.id_token, "refresh_token": d.token,
                "scope": d.scope,
            }),
        )),
        Err(Refusal::Grant) => Err(invalid_grant()),
        Err(Refusal::Ending) => Err(super::removal_pending()),
        Err(Refusal::Scope) => Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            BAD_SCOPE,
        )),
    }
}

/// What a rotation that committed and signed hands back.
struct Delivered {
    token: String,
    rotation: Rotation,
    gid: Ulid,
    scope: String,
    minted: Minted,
}

/// The rotation transaction, then signing, both by `deadline`; a signing failure undoes the
/// rotation (the undo itself is not held to the deadline).
async fn rotate_and_sign(
    state: &AppState,
    realm: &RealmCtx,
    ask: Ask,
    cid: ClientId,
    jti: Ulid,
    now: i64,
    deadline: Option<std::time::Instant>,
) -> Result<Result<Delivered, Refusal>, NbmError> {
    use crate::deadline::carry;
    let rotated = carry(
        deadline,
        staged_write_with(realm, move |tx| decide(tx, &ask)),
    )
    .await?;
    let g = or_return!(rotated, |r| Ok(Err(r)));
    let iss = &realm.config.realm.issuer;
    let id = claims::id_token(
        iss,
        &g.user,
        &cid,
        now,
        g.auth_time,
        &g.amr,
        &g.sid,
        &g.roles,
        None,
        g.name.as_deref(),
    );
    let sid = (!g.offline).then_some(&g.sid);
    let at = claims::access_token(
        iss,
        &g.user,
        &cid,
        now,
        &jti,
        &g.scope,
        g.auth_time,
        &g.roles,
        &g.gid,
        sid,
    );
    match carry(deadline, mint::sign_both(state, realm, id, at)).await {
        Ok(minted) => Ok(Ok(Delivered {
            token: g.token,
            rotation: g.rotation,
            gid: g.gid,
            scope: g.scope,
            minted,
        })),
        Err(e) => Err(undo(realm, g.rotation, g.gid, now, e).await),
    }
}

/// The new token never left the process, so it is taken back: the state before the request
/// is restored, or only the new token goes when a retry's token was delivered beside it.
/// Nothing is written when the new token is already gone or the family is revoked. When the
/// new token was rotated from, or the undo's write fails, the family is revoked
/// `not_delivered` in a transaction of its own, so it never stays rotated and unrevoked.
/// Nothing is staged. Returns the error to answer with.
async fn undo(realm: &RealmCtx, rotation: Rotation, gid: Ulid, now: i64, e: NbmError) -> NbmError {
    let failed = match realm
        .store
        .write(move |tx| refresh::undo_rotation(tx, &rotation))
        .await
    {
        Ok(refresh::Undo::Undone | refresh::Undo::Gone) => return e,
        Ok(refresh::Undo::Stuck) => None,
        Err(u) => Some(u),
    };
    let revoked = realm
        .store
        .write(move |tx| members::revoke_family(tx, &gid.to_string(), "not_delivered", now))
        .await;
    match (failed, revoked) {
        (None, Ok(())) => e,
        (Some(u), Ok(())) => broken(format!(
            "{}; undoing the undelivered rotation failed, so its family was revoked: {}",
            e.message, u.message
        )),
        (failed, Err(r)) => broken(format!(
            "{}; the undelivered rotation was neither undone ({}) nor revoked: {}",
            e.message,
            failed.map_or_else(|| "it was rotated from".to_owned(), |u| u.message),
            r.message
        )),
    }
}

/// The narrowed scope in the family's order, or `None` unless every requested value is in
/// the family's scope and `openid` is among them. No `scope` keeps the family's.
fn narrowed(family: &str, requested: Option<&str>) -> Option<String> {
    let Some(req) = requested else {
        return Some(family.to_owned());
    };
    let want: Vec<&str> = req.split(' ').collect();
    let granted: Vec<&str> = family.split(' ').collect();
    (want.contains(&"openid") && want.iter().all(|w| granted.contains(w))).then(|| {
        let kept: Vec<&str> = granted.into_iter().filter(|g| want.contains(g)).collect();
        kept.join(" ")
    })
}

/// Revokes `row`'s family for `reason`: the `family.revoked` audit row (after
/// `token.reuse_detected` for a reuse) and the staged event, both claimed by the
/// authenticated client. The transaction commits with the refusal.
fn revoke(
    tx: &Transaction,
    row: &RefreshRow,
    reason: RevokeReason,
    ask: &Ask,
) -> Result<(Outcome, Vec<Staged>), StoreError> {
    let gid = row.public_gid.to_string();
    members::revoke_family(tx, &gid, reason.as_str(), ask.origin.at)?;
    let entry =
        |event: &str, details| (ask.origin).client_entry(ask.client, event, gid.clone(), details);
    if reason == RevokeReason::Reuse {
        audit::append(tx, &entry("token.reuse_detected", json!({})))?;
    }
    audit::append(
        tx,
        &entry("family.revoked", json!({"reason": reason.as_str()})),
    )?;
    let staged = Staged {
        event: FrontEvent::FamilyRevoked {
            gid: row.public_gid,
            reason,
        },
        actor: ClaimedActor::Client(ask.client),
    };
    Ok((Err(Refusal::Grant), vec![staged]))
}

fn tampered(row: &RefreshRow, what: &str) -> StoreError {
    StoreError::Tampered(format!("families row {}: {what}", row.public_gid))
}

/// The rotation transaction: the refusals in order, then the scope check, then the rotation.
fn decide(tx: &Transaction, ask: &Ask) -> Result<(Outcome, Vec<Staged>), StoreError> {
    let now = ask.origin.at;
    let refuse = |why| Ok((Err(why), Vec::new()));
    // `find` applies no expiry, revoked or user check: those are checked below.
    // A newer generation, or the current one with another hash, is no token this family
    // issued as it stands: refused, nothing written.
    let row = refresh::find(tx, &ask.presented, now, ask.epoch)?;
    let Some(row) = row.filter(|r| r.standing != Standing::Unrecognised) else {
        return refuse(Refusal::Grant);
    };
    if row.client_id != ask.client {
        if row.revoked {
            return refuse(Refusal::Grant);
        }
        return revoke(tx, &row, RevokeReason::ClientMismatch, ask);
    }
    let expired = row.offline && (now >= row.idle_expires_at || now >= row.absolute_expires_at);
    if row.revoked || expired {
        return refuse(Refusal::Grant);
    }
    if row.standing == Standing::Older {
        return revoke(tx, &row, RevokeReason::Reuse, ask);
    }
    // Within the retry window, a previous-generation token that gets nothing more (the
    // rotated token after its one retry, or the other token of the rotated generation) is
    // refused with nothing written: the family stays live.
    if row.standing == Standing::Contested {
        return refuse(Refusal::Grant);
    }
    // A family whose generation can't grow can't rotate again.
    let Some(next) = row.next_generation() else {
        return refuse(Refusal::Grant);
    };
    let facts = members::user_facts(tx, &row.user_id)?;
    let facts = facts.ok_or_else(|| tampered(&row, "its user does not exist"))?;
    if facts.state != UserState::Active {
        return revoke(tx, &row, RevokeReason::UserDisabled, ask);
    }
    // Admin's removal revokes the family when it finishes; nothing is written here.
    // Read again under the write lock: no removal can open before this commits.
    let ending = ask.ending.reread()?;
    if ending.member(&row.user_id, "refresh") || ending.families_of(ask.label.as_ref()) {
        return refuse(Refusal::Ending);
    }
    // A family that names no credential row has none left to check: fail closed.
    let credential = match row.credential_row {
        Some(c) => refresh::credential_alive(tx, &row.user_id, c)?,
        None => false,
    };
    if !credential {
        return revoke(tx, &row, RevokeReason::CredentialRemoved, ask);
    }
    if !row.offline {
        let live = sessions::live(tx, &row.session_hash, now, ask.epoch)?;
        if !live.is_some_and(|l| l.user_id == row.user_id) {
            return refuse(Refusal::Grant);
        }
    }
    let Some(scope) = narrowed(&row.scope, ask.scope.as_deref()) else {
        return refuse(Refusal::Scope);
    };
    // Purge keeps the session row while the family lives, ended or not.
    // A purge from before that rule can have taken the row of a live offline family. Without it
    // the ID token's `sid` is unknowable, so the family ends: it is revoked and refused,
    // never left answering 503. The audit row is the loud record.
    let Some(origin) = refresh::session_origin(tx, &row.session_hash)? else {
        return revoke(tx, &row, RevokeReason::CredentialRemoved, ask);
    };
    let amr: Vec<String> = serde_json::from_str(&origin.amr)
        .map_err(|_| tampered(&row, "its session's amr is not a JSON list of strings"))?;
    let idle_until = (row.offline).then(|| {
        now.saturating_add(OFFLINE_IDLE)
            .min(row.absolute_expires_at)
    });
    let (token, new) = refresh_token::token(&ask.secret, next, &ask.salt);
    let Some(rotation) = refresh::rotate(tx, &row, &new, now, idle_until)? else {
        // The tokens changed since they were read in this transaction: never expected.
        return Err(tampered(&row, "its tokens changed during the rotation"));
    };
    if !row.offline {
        sessions::touch(tx, &row.session_hash, now, ask.idle)?;
    }
    let profile = scope.split(' ').any(|v| v == "profile");
    let granted = Granted {
        user: row.user_id,
        token,
        rotation,
        gid: row.public_gid,
        offline: row.offline,
        sid: origin.public_sid,
        auth_time: origin.auth_time,
        amr,
        roles: families::token_roles(tx, &row.user_id, &ask.allowed, &ask.active)?,
        name: profile.then_some(facts.display_name),
        scope,
    };
    Ok((Ok(granted), Vec::new()))
}

#[cfg(test)]
#[path = "refresh_tests.rs"]
mod tests;
