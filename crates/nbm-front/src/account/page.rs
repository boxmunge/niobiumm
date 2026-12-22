//! The minimal account page: the member's passkeys with rename and remove, add a passkey,
//! sign out, sign out everywhere, and the way back to the app. The forms carry their endpoints,
//! tokens (all bound to the session cookie) and copy for the ceremony script.
use super::actions::NAME_MAX;
use crate::ceremony::{CLIENT_JS, CORE_MSGS};
use crate::cookies::{BoundCookie, FormPurpose, FormToken};
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::pages::{respond, AccountTokens, AccountView, AppLink, Page, PageCtx, PasskeyView};
use crate::realm_ctx::RealmCtx;
use crate::session::SessionCtx;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use nbm_store::config::{ClientKind, RealmConfig};
use nbm_store::credentials::{self, View};
use nbm_store::members::{self, UserState};
use nbm_types::NbmError;
use webauthn_rs::prelude::Url;

/// Where "Go to <app>" leads and what it is called: the realm's only app client, when it has
/// exactly one redirect URI. The link is that URI's origin and `/`; an app with no label is
/// named by its host.
pub(super) fn app_link(config: &RealmConfig) -> Option<(String, String)> {
    let mut apps = config.clients.iter().filter(|c| c.kind == ClientKind::App);
    let (app, None) = (apps.next()?, apps.next()) else {
        return None;
    };
    let [uri] = app.redirect_uris.as_slice() else {
        return None;
    };
    let url = Url::parse(uri.as_str()).ok()?;
    let host = url.host_str()?.to_owned();
    let label = app.label.as_ref().map_or(host, ToString::to_string);
    Some((label, format!("{}/", url.origin().ascii_serialization())))
}

fn issue_tokens(
    state: &AppState,
    realm: &RealmCtx,
    cookie: &str,
) -> Result<AccountTokens, NbmError> {
    let bound = BoundCookie::new(cookie)?;
    let of = |purpose| {
        FormToken::issue(
            state.mac(),
            purpose,
            &realm.realm_id,
            bound,
            realm.clock.now(),
        )
    };
    Ok(AccountTokens {
        account: of(FormPurpose::Account),
        add_start: of(FormPurpose::AddStart),
        add_finish: of(FormPurpose::AddFinish),
        reauth_start: of(FormPurpose::ReauthStart),
        reauth_finish: of(FormPurpose::ReauthFinish),
    })
}

fn unavailable(realm: &RealmCtx, e: &NbmError, ctx: &PageCtx) -> Response {
    realm.logger.emit(
        Line::new(
            Level::Error,
            "account_page_unavailable",
            format!("the account page could not be built: {}", e.message),
        )
        .route("/r/{realm}/account")
        .realm(&realm.slug),
    );
    respond(
        &Page::Error(StatusCode::SERVICE_UNAVAILABLE),
        ctx,
        &realm.logger,
    )
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    ctx: SessionCtx,
    page_ctx: PageCtx,
) -> Response {
    let user = ctx.user_id;
    let read = realm
        .store
        .read(move |tx| {
            let admin = members::user_facts(tx, &user)?
                .is_some_and(|f| f.state == UserState::Active && f.realm_admin);
            Ok((credentials::list(tx, &user)?, admin))
        })
        .await;
    let (passkeys, realm_admin) = match read {
        Ok(p) => p,
        Err(e) => return unavailable(&realm, &e, &page_ctx),
    };
    let tokens = match issue_tokens(&state, &realm, &ctx.cookie) {
        Ok(t) => t,
        Err(e) => return unavailable(&realm, &e, &page_ctx),
    };
    let view = AccountView {
        tokens,
        passkeys: passkeys.iter().map(passkey_view).collect(),
        app: app_link(&realm.config).map(|(label, url)| AppLink { label, url }),
        name_max: NAME_MAX,
        realm_admin,
        recent_until: ctx.recent_until(),
        script: Some(CLIENT_JS),
        script_msgs: CORE_MSGS,
    };
    respond(&Page::Account(view), &page_ctx, &realm.logger)
}

fn passkey_view(c: &View) -> PasskeyView {
    PasskeyView {
        row: c.row,
        name: c.name.clone(),
        created_at: c.created_at,
        last_used_at: c.last_used_at,
        flagged: c.flagged,
    }
}
