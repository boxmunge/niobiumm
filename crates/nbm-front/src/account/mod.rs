//! The signed-in member's own account: the page and its actions.
pub(crate) mod actions;
mod page;

use crate::http::state::AppState;
use axum::routing::{get, post};
use axum::Router;

/// The account endpoints, mounted in the realm tree.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/account", get(page::page))
        .route("/account/passkeys/rename", post(actions::rename))
        .route("/account/passkeys/remove", post(actions::remove))
        .route("/account/sign-out", post(actions::sign_out))
        .route(
            "/account/sign-out-everywhere",
            post(actions::sign_out_everywhere),
        )
}

#[cfg(test)]
#[path = "actions_tests.rs"]
mod actions_tests;

#[cfg(test)]
#[path = "page_tests.rs"]
mod page_tests;
