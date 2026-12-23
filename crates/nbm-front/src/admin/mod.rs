//! The realm admin pages and their actions (spec §9). Every write goes through
//! [`write::run`].
mod invites;
mod members;
mod page;
mod reinvite;
pub mod write;

pub(crate) use page::SEARCH_MAX;
#[cfg(test)]
pub(crate) use page::PAGE_ROWS;

use crate::http::state::AppState;
use axum::routing::{get, post};
use axum::Router;

/// The admin endpoints, mounted in the realm tree.
pub fn routes() -> Router<AppState> {
    let routes = Router::new()
        .route("/admin", get(page::page))
        .route("/admin/members/{user_id}", get(page::member_page))
        .route("/admin/members/roles", post(members::roles))
        .route("/admin/members/admin", post(members::admin_flag))
        .route("/admin/members/state", post(members::member_state))
        .route(
            "/admin/members/sign-out-everywhere",
            post(members::sign_out_everywhere),
        )
        .route("/admin/members/reinvite", post(reinvite::reinvite))
        .route("/admin/invites", post(invites::invite))
        .route("/admin/invites/revoke", post(invites::revoke));
    #[cfg(test)]
    let routes = routes.merge(write::tests::probe_routes());
    routes
}

#[cfg(test)]
#[path = "page_tests.rs"]
mod page_tests;

#[cfg(test)]
#[path = "script_tests.rs"]
mod script_tests;

#[cfg(test)]
#[path = "members_tests.rs"]
mod members_tests;

#[cfg(test)]
#[path = "members_effects_tests.rs"]
mod members_effects_tests;

#[cfg(test)]
#[path = "invites_tests.rs"]
mod invites_tests;
