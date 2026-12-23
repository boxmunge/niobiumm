//! The admin page's invite actions (spec §9, contract §6.11): invite someone new, and revoke
//! a pending invite. The invite URL is in the one JSON reply and nowhere else: not logged,
//! audited, staged or stored (only its SHA-256 is).
use super::members::{accept, effect, wanted_roles, Form};
use super::write::{self, AuditDraft, Deny};
use crate::ceremony::api::JsonBody;
use crate::http::api_error::{ApiError, PageCode};
use crate::http::state::AppState;
use crate::log::rfc3339;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::pages::format;
use crate::realm_ctx::RealmCtx;
use crate::session::SessionCtx;
use crate::stage::FrontEvent;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use nbm_store::invite_token::{new_invite_id, InviteToken, INVITE_TTL_DEFAULT};
use nbm_store::member_admin;
use nbm_store::member_pages::{self, ADMIN_PAGE_CREATOR};
use nbm_store::members::{insert_invite, NewInvite};
use nbm_store::StoreError;
use nbm_types::{text_rule, ErrorCode, InviteId, NbmError, RoleName};
use serde::Deserialize;
use serde_json::{json, Map, Value};

const INVITE_ROUTE: &str = "/r/{realm}/admin/invites";
const REVOKE_ROUTE: &str = "/r/{realm}/admin/invites/revoke";

/// The longest name hint, in characters.
pub(super) const NAME_HINT_MAX: usize = 64;
/// The most admin-page invitations pending in a realm at once.
pub(crate) const PENDING_PER_REALM: u64 = 1_000;
/// The most pending invitations one admin may have made on the page.
pub(crate) const PENDING_PER_ADMIN: u64 = 250;
/// The most invitations one admin may make in [`MAKE_WINDOW`] seconds.
pub(crate) const MADE_PER_WINDOW: u64 = 60;
/// The window [`MADE_PER_WINDOW`] counts in, in seconds.
pub(crate) const MAKE_WINDOW: i64 = 600;

/// Whether `creator` may make another invitation at `now`: under its pace, its own share of
/// pending invitations and the realm's.
pub(super) fn may_make(
    tx: &rusqlite::Transaction,
    creator: &str,
    now: i64,
) -> Result<Option<Deny>, StoreError> {
    let since = now.saturating_sub(MAKE_WINDOW).saturating_add(1);
    let (made, oldest) = member_pages::invites_created_since(tx, creator, since)?;
    if made >= MADE_PER_WINDOW {
        // `oldest` is set whenever `made` is not zero; it leaves the window at `oldest + 600`.
        let left = oldest.map_or(MAKE_WINDOW, |o| {
            o.saturating_add(MAKE_WINDOW).saturating_sub(now)
        });
        return Ok(Some(Deny::Throttled(
            u64::try_from(left).unwrap_or(1).max(1),
        )));
    }
    let (realm, own) = member_pages::pending_page_invite_counts(tx, now, creator)?;
    if realm >= PENDING_PER_REALM || own >= PENDING_PER_ADMIN {
        return Ok(Some(Deny::InvitesFull));
    }
    Ok(None)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteReq {
    form_token: String,
    roles: Vec<RoleName>,
    realm_admin: bool,
    name_hint: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeReq {
    form_token: String,
    invite_id: InviteId,
}

impl Form for InviteReq {
    fn token(&self) -> &str {
        &self.form_token
    }
}

impl Form for RevokeReq {
    fn token(&self) -> &str {
        &self.form_token
    }
}

fn out_of_range(secs: i64) -> StoreError {
    StoreError::Refused(NbmError::new(
        ErrorCode::Internal,
        None,
        format!("An invite's expiry ({secs}) is outside the years 1970 to 9999."),
        "Correct the system clock, then retry.",
    ))
}

fn admin_page(realm: &RealmCtx) -> String {
    format!("/r/{}/admin", realm.slug)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn invite(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    session: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: InviteReq = match accept(&state, &realm, &session, &headers, &body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let name_hint = match req
        .name_hint
        .map(|h| text_rule(&h, 1, NAME_HINT_MAX, "/name_hint"))
        .transpose()
    {
        Ok(h) => h,
        Err(_) => {
            return ApiError::of(PageCode::NameInvalid)
                .at("name_hint")
                .into_response(StatusCode::BAD_REQUEST)
        }
    };
    let roles = match wanted_roles(&realm, req.roles) {
        Ok((wanted, _)) => wanted.into_iter().collect::<Vec<_>>(),
        Err(d) => return write::refusal(&realm, d),
    };
    // The URL is ready before the write, so nothing after the commit can fail and lose the
    // token.
    let minted =
        InviteToken::generate().and_then(|(token, hash)| Ok((token, hash, new_invite_id()?)));
    let (token, token_hash, invite_id) = match minted {
        Ok(m) => m,
        Err(e) => return write::unavailable(&realm, INVITE_ROUTE, &rid, &e),
    };
    let url = token.url(&realm.config.realm.issuer);
    let realm_admin = req.realm_admin;
    let target = realm.realm_id.to_string();
    let done = write::run(
        &state,
        &realm,
        &session,
        &rid,
        &ip,
        INVITE_ROUTE,
        move |tx, actor, now| {
            let creator = format!("{ADMIN_PAGE_CREATOR}{}", actor.user_id);
            if let Some(deny) = may_make(tx, &creator, now)? {
                return Ok(Err(deny));
            }
            // The contract default; an expiry outside the formatters' years fails the write.
            let expires_at = now.saturating_add(INVITE_TTL_DEFAULT);
            let expires = format::date_time(expires_at).map_err(StoreError::Refused)?;
            let stamp = rfc3339(expires_at).ok_or_else(|| out_of_range(expires_at))?;
            let names: Vec<&str> = roles.iter().map(RoleName::as_str).collect();
            let details = json!({
                "invite_id": invite_id.to_string(),
                "roles": names,
                "realm_admin": realm_admin,
                "expires_at": stamp,
                "for_user_id": null,
            });
            let invite = NewInvite {
                invite_id,
                token_hash,
                roles: roles.clone(),
                realm_admin,
                name_hint,
                for_user_id: None,
                created_by: creator,
                created_at: now,
                expires_at,
            };
            insert_invite(tx, &invite)?;
            let audit = AuditDraft {
                event: "invite.created",
                target,
                details,
            };
            Ok(Ok(effect(expires, Vec::new(), vec![audit])))
        },
    )
    .await;
    match done {
        Ok(e) => {
            let mut body = Map::new();
            body.insert("url".to_owned(), Value::String(url));
            body.insert("expires".to_owned(), Value::String(e.value));
            write::reply_with(&realm, body, admin_page(&realm), e.ended_own_session)
        }
        Err(r) => r,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn revoke(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    session: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: RevokeReq = match accept(&state, &realm, &session, &headers, &body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let id = req.invite_id;
    let done = write::run(
        &state,
        &realm,
        &session,
        &rid,
        &ip,
        REVOKE_ROUTE,
        move |tx, _, now| {
            if !member_admin::revoke_invite(tx, &id, now)? {
                return Ok(Err(Deny::InviteGone));
            }
            let audit = AuditDraft {
                event: "invite.revoked",
                target: id.to_string(),
                details: json!({}),
            };
            Ok(Ok(effect(
                (),
                vec![FrontEvent::InviteVoided { invite_id: id }],
                vec![audit],
            )))
        },
    )
    .await;
    match done {
        Ok(e) => write::reply(&realm, admin_page(&realm), e.ended_own_session),
        Err(r) => r,
    }
}
