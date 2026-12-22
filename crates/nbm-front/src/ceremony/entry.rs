//! What an anonymous ceremony page (invite, sign-in) hands the browser: the pre-session
//! cookie, reused when well formed or minted, and the two form tokens bound to it.
use crate::cookies::{BoundCookie, FormPurpose, FormToken};
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::pages::{respond, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use crate::session::cookie;
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use nbm_types::{ErrorCode, NbmError};

/// The cookie value and tokens a ceremony page embeds.
pub struct Entry {
    pre: String,
    pub start: String,
    pub finish: String,
}

fn issue(state: &AppState, realm: &RealmCtx, purpose: FormPurpose, pre: &str) -> Option<String> {
    let bound = BoundCookie::new(pre).ok()?;
    Some(FormToken::issue(
        state.mac(),
        purpose,
        &realm.realm_id,
        bound,
        realm.clock.now(),
    ))
}

impl Entry {
    /// Reuses a well-formed pre cookie or mints one, and issues both tokens for it. A page
    /// that can't (no randomness) logs under `event` and answers `503`.
    ///
    /// # Errors
    /// The `503` page.
    pub fn open(
        state: &AppState,
        realm: &RealmCtx,
        headers: &HeaderMap,
        route: &'static str,
        event: &'static str,
        ctx: &PageCtx,
    ) -> Result<Self, Response> {
        let pre = match cookie::pre_value(headers).map(str::to_owned) {
            Some(v) => Ok(v),
            None => cookie::new_secret(),
        };
        let tokens = pre.as_deref().ok().and_then(|p| {
            Some((
                issue(state, realm, FormPurpose::CeremonyStart, p)?,
                issue(state, realm, FormPurpose::CeremonyFinish, p)?,
            ))
        });
        let (Ok(pre), Some((start, finish))) = (pre, tokens) else {
            let e = NbmError::new(
                ErrorCode::Internal,
                None,
                "the page could not mint its cookie or tokens",
                "Check the host's random source.",
            );
            realm.logger.emit(
                Line::new(Level::Error, event, e.message)
                    .route(route)
                    .realm(&realm.slug),
            );
            return Err(respond(
                &Page::Error(StatusCode::SERVICE_UNAVAILABLE),
                ctx,
                &realm.logger,
            ));
        };
        Ok(Self { pre, start, finish })
    }

    /// `resp` with the pre cookie (re)set.
    #[must_use]
    pub fn seal(&self, mut resp: Response) -> Response {
        resp.headers_mut()
            .append(SET_COOKIE, cookie::set_pre(&self.pre));
        resp
    }
}
