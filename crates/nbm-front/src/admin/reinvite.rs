//! The admin page's reinvite (spec §9, contract §6.14): wipes the member's passkeys, ends
//! everything they hold and binds a new invite to them. The invite URL is in the one JSON
//! reply and nowhere else: not logged, audited, staged or stored (only its SHA-256 is).
use super::invites::may_make;
use super::members::{accept, draft, effect, member_page, refused, MemberReq};
use super::write;
use crate::ceremony::api::JsonBody;
use crate::http::state::AppState;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::pages::format;
use crate::realm_ctx::RealmCtx;
use crate::session::SessionCtx;
use crate::stage::{journal_held, FrontEvent};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use nbm_store::invite_token::{new_invite_id, InviteToken, INVITE_TTL_DEFAULT};
use nbm_store::member_admin;
use nbm_store::members::NewInvite;
use nbm_store::StoreError;
use nbm_types::NbmError;
use serde_json::{json, Map, Value};

const REINVITE_ROUTE: &str = "/r/{realm}/admin/members/reinvite";

/// A fresh token's URL and hash, and a fresh invite id.
fn mint(realm: &RealmCtx) -> Result<(String, [u8; 32], nbm_types::InviteId), NbmError> {
    let (token, token_hash) = InviteToken::generate()?;
    let url = token.url(&realm.config.realm.issuer);
    Ok((url, token_hash, new_invite_id()?))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn reinvite(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    session: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: MemberReq = match accept(&state, &realm, &session, &headers, &body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    // The URL is ready before the write, and its expiry text inside it, so nothing after the
    // commit can fail and lose the token.
    let (url, token_hash, invite_id) = match mint(&realm) {
        Ok(m) => m,
        Err(e) => return write::unavailable(&realm, REINVITE_ROUTE, &rid, &e),
    };
    let user = req.user_id;
    let (witness_dir, realm_id) = (state.paths().witness_dir(), realm.realm_id);
    let done = write::run(
        &state,
        &realm,
        &session,
        &rid,
        &ip,
        REINVITE_ROUTE,
        move |tx, actor, now| {
            // The contract default; an expiry outside the formatter's years fails the write.
            let expires_at = now.saturating_add(INVITE_TTL_DEFAULT);
            let expires = format::date_time(expires_at).map_err(StoreError::Refused)?;
            let created_by = format!("admin_page:{}", actor.user_id);
            // The new invitation keeps the pace and shares of any other. Past them the
            // removal of another member's access still happens, with no invitation; an admin
            // reinviting themself is refused instead, as they would be left with no way back.
            let deny = may_make(tx, &created_by, now)?;
            let paced = deny.is_some();
            if let Some(deny) = deny {
                if actor.user_id == user {
                    return Ok(Err(deny));
                }
            }
            let invite = (!paced).then(|| NewInvite {
                invite_id,
                token_hash,
                roles: Vec::new(),
                realm_admin: false,
                name_hint: None,
                for_user_id: Some(user),
                created_by,
                created_at: now,
                expires_at,
            });
            let done = match member_admin::reinvite(tx, &user, invite.as_ref(), now)? {
                Ok(d) => d,
                Err(r) => return refused(tx, &user, r),
            };
            let ended = done.ended;
            // The one `user.reinvited` stands for every holding it ended, as the socket's
            // line does. While the journal is held, a reinvite that removed no passkey stages
            // nothing: replaying it would remove nothing an earlier line did not.
            let noop =
                done.passkeys_removed == 0 && journal_held(tx, &witness_dir, &realm_id)?.is_some();
            let events = if noop {
                Vec::new()
            } else {
                vec![FrontEvent::UserReinvited { user_id: user }]
            };
            let details = json!({
                "invite_id": invite.as_ref().map(|i| i.invite_id.to_string()),
                "passkeys_removed": done.passkeys_removed,
                "sessions_ended": ended.sessions,
                "families_revoked": ended.families,
            });
            let audit = draft("user.reinvited", &user, details);
            let mut e = effect(invite.is_some().then_some(expires), events, vec![audit]);
            // Every session of the member ended, the actor's own among them when it is theirs.
            e.ended_own_session = actor.user_id == user && ended.sessions > 0;
            Ok(Ok(e))
        },
    )
    .await;
    match done {
        Ok(e) => {
            let mut body = Map::new();
            match e.value {
                Some(expires) => {
                    body.insert("url".to_owned(), Value::String(url));
                    body.insert("expires".to_owned(), Value::String(expires));
                }
                None => {
                    body.insert("withheld".to_owned(), Value::Bool(true));
                }
            }
            write::reply_with(
                &realm,
                body,
                member_page(&realm, &user),
                e.ended_own_session,
            )
        }
        Err(r) => r,
    }
}
