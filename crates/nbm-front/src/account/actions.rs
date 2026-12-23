//! The account actions: rename and remove a passkey, sign out, sign out everywhere. Every one
//! is a JSON `POST` guarded by an account form token bound to the session cookie.
use crate::ceremony::api::{self, JsonBody};
use crate::ceremony::bound;
use crate::ceremony::engine::{self, Origin};
use crate::ceremony::rp::tampered;
use crate::cookies::FormPurpose;
use crate::http::api_error::{ApiError, PageCode};
use crate::http::state::AppState;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::rate::{Decision, RateKey, PASSKEY_RENAMES};
use crate::realm_ctx::RealmCtx;
use crate::session::{cookie, SessionCtx};
use crate::stage::{staged_write_with, ClaimedActor, CredentialId, FrontEvent, Staged};
use axum::extract::{Path, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_store::audit;
use nbm_store::credentials::{self, Renamed};
use nbm_store::sessions::{self, EndReason, EndScope, Ended};
use nbm_store::StoreError;
use nbm_types::{text_rule, Ulid, UserId};
use serde::Deserialize;
use serde_json::{json, Value};

const RENAME_ROUTE: &str = "/r/{realm}/account/passkeys/rename";
const REMOVE_ROUTE: &str = "/r/{realm}/account/passkeys/remove";
const SIGN_OUT_ROUTE: &str = "/r/{realm}/account/sign-out";
const EVERYWHERE_ROUTE: &str = "/r/{realm}/account/sign-out-everywhere";

/// The longest passkey name, in characters.
pub(super) const NAME_MAX: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenReq {
    form_token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameReq {
    form_token: String,
    passkey: i64,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveReq {
    form_token: String,
    passkey: i64,
}

/// The origin check and the account token, bound to the session cookie the caller holds.
fn guard(
    state: &AppState,
    realm: &RealmCtx,
    headers: &HeaderMap,
    ctx: &SessionCtx,
    token: &str,
) -> Result<(), Response> {
    let purpose = FormPurpose::Account;
    api::guard(
        state.mac(),
        realm,
        headers,
        purpose,
        Some(&ctx.cookie),
        token,
    )
    .map(|_| ())
}

fn next(realm: &RealmCtx, page: &str) -> Value {
    json!({"next": format!("/r/{}/{page}", realm.slug)})
}

/// `200` with `body`; `signed_out` also removes the session cookie.
fn reply(realm: &RealmCtx, body: &Value, signed_out: bool) -> Response {
    let mut resp = api::ok(body);
    if signed_out {
        resp.headers_mut()
            .append(SET_COOKIE, cookie::clear_session(&realm.slug));
    }
    resp
}

/// Ends the session `hash` of `user` as signed out, in `tx`: the session, its session-bound
/// families and its gate sessions, with the audit rows and staged events. Shared with
/// end-session.
pub(crate) fn end_own_session(
    tx: &rusqlite::Transaction,
    origin: &Origin,
    user: UserId,
    hash: &[u8; 32],
    now: i64,
) -> Result<((), Vec<Staged>), StoreError> {
    let reason = EndReason::SignedOut;
    let ended = sessions::end(tx, EndScope::Session(hash), reason, now)?;
    let audits: Vec<_> = (ended.sids.iter())
        .map(|sid| origin.session_ended(user, sid, reason))
        .collect();
    append_all(tx, &audits)?;
    let events = ended
        .sids
        .iter()
        .map(|sid| session_ended(user, *sid))
        .collect();
    Ok(((), events))
}

fn session_ended(user: UserId, sid: Ulid) -> Staged {
    Staged {
        event: FrontEvent::SessionEnded { user_id: user, sid },
        actor: ClaimedActor::User(user),
    }
}

fn append_all(tx: &rusqlite::Transaction, entries: &[audit::AuditEntry]) -> Result<(), StoreError> {
    for e in entries {
        audit::append(tx, e)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn rename(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: RenameReq = match api::parse(&body.0) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(r) = guard(&state, &realm, &headers, &ctx, &req.form_token) {
        return r;
    }
    let Ok(name) = text_rule(&req.name, 1, NAME_MAX, "/name") else {
        return ApiError::of(PageCode::NameInvalid)
            .at("name")
            .into_response(StatusCode::BAD_REQUEST);
    };
    let (user, row) = (ctx.user_id, req.passkey);
    let key = RateKey::User(user);
    let now = realm.clock.now();
    if let Decision::Throttled { retry_after } =
        (state.volume().passkey_renames).allow(&realm.realm_id, &key, now, PASSKEY_RENAMES)
    {
        return api::throttled(retry_after);
    }
    let origin = Origin::new(&realm, &ip, &rid);
    let entry = origin.entry(
        "credential.renamed",
        Some(user),
        json!({"passkey": row, "name": name}),
    );
    let renamed = realm
        .store
        .write(move |tx| {
            let r = credentials::rename(tx, &user, row, &name)?;
            if r == Renamed::Changed {
                audit::append(tx, &entry)?;
            }
            Ok(r)
        })
        .await;
    match renamed {
        Ok(Renamed::Changed | Renamed::Unchanged) => reply(&realm, &next(&realm, "account"), false),
        Ok(Renamed::NotYours) => {
            ApiError::of(PageCode::BadRequest).into_response(StatusCode::NOT_FOUND)
        }
        Err(e) => engine::unavailable(&realm, RENAME_ROUTE, &rid, &e),
    }
}

/// What a removal decided inside its transaction.
enum Removal {
    NotYours,
    Last,
    Done(Vec<Ulid>),
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn remove(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: RemoveReq = match api::parse(&body.0) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(r) = guard(&state, &realm, &headers, &ctx, &req.form_token) {
        return r;
    }
    let now = realm.clock.now();
    if !ctx.recent(now) {
        return bound::reauth_required();
    }
    let (user, row) = (ctx.user_id, req.passkey);
    let origin = Origin::new(&realm, &ip, &rid);
    let removed = staged_write_with(&realm, move |tx| {
        let held = credentials::list(tx, &user)?;
        if !held.iter().any(|c| c.row == row) {
            return Ok((Removal::NotYours, Vec::new()));
        }
        if held.len() == 1 {
            return Ok((Removal::Last, Vec::new()));
        }
        let Some(raw) = credentials::delete(tx, &user, row)? else {
            return Ok((Removal::NotYours, Vec::new()));
        };
        let credential_id = CredentialId::parse(&URL_SAFE_NO_PAD.encode(raw))
            .map_err(|_| tampered("a stored credential id is out of bounds"))?;
        let reason = EndReason::CredentialRemoved;
        let Ended { sids, .. } =
            sessions::end(tx, EndScope::Credential { user: &user, row }, reason, now)?;
        let mut audits =
            vec![origin.entry("credential.removed", Some(user), json!({"passkey": row}))];
        let mut events = vec![Staged {
            event: FrontEvent::CredentialRemoved {
                user_id: user,
                credential_id,
            },
            actor: ClaimedActor::User(user),
        }];
        for sid in &sids {
            audits.push(origin.session_ended(user, sid, reason));
            events.push(session_ended(user, *sid));
        }
        append_all(tx, &audits)?;
        Ok((Removal::Done(sids), events))
    })
    .await;
    match removed {
        Ok(Removal::Done(sids)) => {
            // Never refused, but counted: a member's adds and removals share one budget.
            state
                .volume()
                .passkey_changes
                .count(&realm.realm_id, &RateKey::User(user), now);
            let own = sids.contains(&ctx.public_sid);
            let page = if own { "sign-in" } else { "account" };
            reply(&realm, &next(&realm, page), own)
        }
        Ok(Removal::Last) => {
            ApiError::of(PageCode::LastPasskey).into_response(StatusCode::CONFLICT)
        }
        Ok(Removal::NotYours) => {
            ApiError::of(PageCode::BadRequest).into_response(StatusCode::NOT_FOUND)
        }
        Err(e) => engine::unavailable(&realm, REMOVE_ROUTE, &rid, &e),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn sign_out(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: TokenReq = match api::parse(&body.0) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(r) = guard(&state, &realm, &headers, &ctx, &req.form_token) {
        return r;
    }
    let (user, hash, now) = (ctx.user_id, ctx.hash, realm.clock.now());
    let origin = Origin::new(&realm, &ip, &rid);
    let ended = staged_write_with(&realm, move |tx| {
        end_own_session(tx, &origin, user, &hash, now)
    })
    .await;
    match ended {
        Ok(()) => reply(&realm, &next(&realm, "sign-in"), true),
        Err(e) => engine::unavailable(&realm, SIGN_OUT_ROUTE, &rid, &e),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn sign_out_everywhere(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: TokenReq = match api::parse(&body.0) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(r) = guard(&state, &realm, &headers, &ctx, &req.form_token) {
        return r;
    }
    let (user, now) = (ctx.user_id, realm.clock.now());
    let origin = Origin::new(&realm, &ip, &rid);
    let ended = staged_write_with(&realm, move |tx| {
        let ended = sessions::end(tx, EndScope::User(&user), EndReason::SignoutEverywhere, now)?;
        let details = json!({
            "sessions_ended": ended.sids.len(),
            "families_revoked": ended.families_revoked,
        });
        audit::append(tx, &origin.entry("signout.everywhere", Some(user), details))?;
        // One event for the whole act: the sessions and families it ends ride along unstaged.
        let events = vec![Staged {
            event: FrontEvent::SignoutEverywhere { user_id: user },
            actor: ClaimedActor::User(user),
        }];
        Ok(((), events))
    })
    .await;
    match ended {
        Ok(()) => reply(&realm, &next(&realm, "sign-in"), true),
        Err(e) => engine::unavailable(&realm, EVERYWHERE_ROUTE, &rid, &e),
    }
}
