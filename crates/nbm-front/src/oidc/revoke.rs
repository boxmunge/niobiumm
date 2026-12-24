//! `POST /r/<realm>/revoke` (RFC 7009; contract §4.7). The client authenticates as at `/token`
//! (the failure buckets are shared), and its requests count towards the same per-client
//! request volume. A refresh token revokes its whole family; a live access token (one
//! userinfo would still accept) goes on the deny list by `jti` until its own `exp`. While the
//! realm's journal is held (`stage::journal_held`), a live access token instead revokes its
//! whole family, as its refresh token would: one journal line per family rather than one per
//! access token, and the token is refused everywhere just the same (RFC 7009 §2.1 allows
//! revoking the refresh token along with an access token). Only a
//! revocation that changes state is written and journaled. Anything else answers `200` with
//! nothing written and nothing said: an unknown, malformed, expired, already revoked, no
//! longer live or foreign-client token is indistinguishable from a revoked one. `token_type_hint` is accepted and ignored: both
//! kinds are recognisable by shape, and a wrong hint must not change the answer (RFC 7009
//! §2.1). Revoking twice is fine, so a token already revoked or denied is not refused.
use super::bearer::{self, Expiry};
use super::token::client_auth;
use super::token::refresh_token;
use super::token::{invalid_client, invalid_request, read_form, unavailable};
use super::userinfo;
use crate::audit_origin::Origin;
use crate::http::state::AppState;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::mw::source_share::ShareTicket;
use crate::realm_ctx::RealmCtx;
use crate::stage::{
    journal_held, staged_write_with, ClaimedActor, FrontEvent, RevokeReason, Staged,
};
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderValue};
use axum::response::Response;
use axum::routing::post;
use axum::{Extension, Router};
use nbm_store::refresh::{Presented, Standing};
use nbm_store::{audit, deny, members, refresh, StoreError};
use nbm_types::{ClientId, RealmId, Ulid};
use rusqlite::Transaction;
use serde_json::json;
use std::path::PathBuf;

/// The route template, for log lines.
pub const ROUTE: &str = "/r/{realm}/revoke";

const MISSING: &str = "A revocation request needs token.";

/// What the request asks to revoke, already narrowed to this client's own tokens.
enum Target {
    Family(Presented),
    Access(Box<bearer::AccessClaims>),
}

/// The refresh token or live access token `text` is, or `None` for anything else, a token of
/// another client included.
fn target(realm: &RealmCtx, client: ClientId, text: &str, now: i64) -> Option<Target> {
    if let Some((presented, _)) = refresh_token::parse(text) {
        return Some(Target::Family(presented));
    }
    let c = bearer::verify_access(realm, text, now, Expiry::Ignore).ok()?;
    // An expired token is already unusable: nothing to deny.
    (c.aud == client && now < c.exp).then(|| Target::Access(Box::new(c)))
}

/// Where the realm's journal state is read, for [`journal_held`].
struct Journal {
    witness_dir: PathBuf,
    realm_id: RealmId,
}

/// One transaction: the revocation and its staged event, or nothing at all.
fn apply(
    tx: &Transaction,
    what: &Target,
    client: ClientId,
    origin: &Origin,
    epoch: Option<i64>,
    journal: &Journal,
) -> Result<Vec<Staged>, StoreError> {
    let actor = ClaimedActor::Client(client);
    match what {
        Target::Access(c) => {
            // A token that is no longer live (its family revoked, its session ended, already
            // denied) is refused everywhere already: denying it changes nothing.
            if userinfo::live(tx, c, origin.at, epoch)?.is_err() {
                return Ok(Vec::new());
            }
            if journal_held(tx, &journal.witness_dir, &journal.realm_id)?.is_some() {
                return Ok(vec![revoke_family(tx, c.gid, client, origin)?]);
            }
            let new = deny::insert(tx, &c.jti, c.exp)?;
            Ok(if new {
                vec![Staged {
                    event: FrontEvent::JtiDenied { jti: c.jti },
                    actor,
                }]
            } else {
                Vec::new()
            })
        }
        Target::Family(presented) => {
            // A token that is unknown, another client's or already revoked changes nothing,
            // nor does one this family never issued as it stands. Any older token of the
            // family revokes it, as the current one does.
            let Some(row) = refresh::find(tx, presented, origin.at, epoch)? else {
                return Ok(Vec::new());
            };
            if row.client_id != client || row.revoked || row.standing == Standing::Unrecognised {
                return Ok(Vec::new());
            }
            Ok(vec![revoke_family(tx, row.public_gid, client, origin)?])
        }
    }
}

/// Revokes the family `gid` at the client's request: the row, its audit entry and the event
/// to stage.
fn revoke_family(
    tx: &Transaction,
    gid: Ulid,
    client: ClientId,
    origin: &Origin,
) -> Result<Staged, StoreError> {
    let reason = RevokeReason::Revoked;
    members::revoke_family(tx, &gid.to_string(), reason.as_str(), origin.at)?;
    let entry = origin.client_entry(
        client,
        "family.revoked",
        gid.to_string(),
        json!({"reason": reason.as_str()}),
    );
    audit::append(tx, &entry)?;
    Ok(Staged {
        event: FrontEvent::FamilyRevoked { gid, reason },
        actor: ClaimedActor::Client(client),
    })
}

async fn revoke(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ip: ClientIp,
    rid: RequestId,
    Extension(ticket): Extension<ShareTicket>,
    req: Request,
) -> Response {
    run(&state, &realm, &ip, &rid, &ticket, req)
        .await
        .unwrap_or_else(|r| r)
}

async fn run(
    state: &AppState,
    realm: &RealmCtx,
    ip: &ClientIp,
    rid: &RequestId,
    ticket: &ShareTicket,
    req: Request,
) -> Result<Response, Response> {
    let (headers, form) = read_form(req).await?;
    let p = client_auth::presented(&headers, &form).map_err(|_| invalid_client(realm, ROUTE))?;
    client_auth::throttle(state, realm, ip, ROUTE, &p).await?;
    let client = client_auth::verify(realm, ip, ROUTE, &p).await?;
    client_auth::to_client_share(realm, ticket, &p).await?;
    let text = form.get("token").ok_or_else(|| invalid_request(MISSING))?;
    let origin = Origin::new(realm, ip, rid);
    let cid = client.client_id;
    if let Some(what) = target(realm, cid, text, origin.at) {
        let epoch = realm.restore_epoch;
        let journal = Journal {
            witness_dir: realm.store.witness_dir(),
            realm_id: realm.realm_id,
        };
        staged_write_with(realm, move |tx| {
            apply(tx, &what, cid, &origin, epoch, &journal).map(|staged| ((), staged))
        })
        .await
        .map_err(|e| unavailable(realm, ROUTE, &e))?;
    }
    Ok(empty_ok())
}

/// The `200` with an empty body and no content type (RFC 7009 §2.2 sets no body), never cached.
fn empty_ok() -> Response {
    let mut resp = Response::new(axum::body::Body::empty());
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/revoke", post(revoke))
}

#[cfg(test)]
#[path = "revoke_tests.rs"]
mod tests;
