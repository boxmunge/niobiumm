//! WebAuthn ceremonies.
pub mod add;
pub mod api;
pub mod bound;
pub mod engine;
pub mod entry;
pub mod failure_audit;
pub mod fresh;
pub mod invite;
pub mod reauth;
pub mod redeem;
pub mod rp;
pub mod signin;

use crate::http::state::AppState;
use crate::pages::msg::Msg;
use axum::Router;

/// One page script: its parts in order, inside one function (no globals), then every
/// `[data-mode]` element set up by `client.js`'s `setup`. Built at compile time.
macro_rules! page_script {
    ($($part:expr),+) => {
        concat!(
            "(() => {\n",
            $($part,)+
            "document.querySelectorAll(\"[data-mode]\").forEach(setup);\n})();\n"
        )
    };
}

/// The ceremony script every ceremony and account page carries. All its copy comes from the
/// page's `data-msgs` attribute.
pub(crate) const CLIENT_JS: &str =
    page_script!(include_str!("client.js"), include_str!("ceremonies.js"));

/// The admin pages' script: the ceremony script with the admin modes after it.
pub(crate) const ADMIN_JS: &str = page_script!(
    include_str!("client.js"),
    include_str!("ceremonies.js"),
    include_str!("admin.js")
);

/// The messages the script itself shows on every page, then `more`: `msg.unexpected` is also
/// what it says for an id the page did not carry.
macro_rules! script_msgs {
    ($($more:expr),*) => {
        &[
            Msg::MsgNetwork,
            Msg::MsgUnexpected,
            Msg::MsgUnsupported,
            Msg::MsgCancelled,
            Msg::MsgReauthConfirmed,
            Msg::MsgPressAgain,
            Msg::MsgAlreadyOnDevice
            $(, $more)*
        ]
    };
}

/// The messages every ceremony form carries.
pub(crate) const CORE_MSGS: &[Msg] = script_msgs!();
/// The invite page also carries the uniform refusal.
pub(crate) const INVITE_MSGS: &[Msg] = script_msgs!(Msg::InviteInvalid);

/// Where a finished sign-in continues a pending authorization, under `/r/{realm}/`.
pub const AUTHZ_CONTINUE: &str = "authorize/continue";

/// The ceremony endpoints, mounted in the realm tree.
pub fn routes() -> Router<AppState> {
    let routes = Router::new()
        .merge(invite::routes())
        .merge(signin::routes())
        .merge(add::routes())
        .merge(reauth::routes());
    #[cfg(test)]
    let routes = routes.merge(engine::tests::probe_routes());
    routes
}

#[cfg(test)]
#[path = "script_tests.rs"]
pub(crate) mod script_tests;

#[cfg(test)]
#[path = "harness_tests.rs"]
pub(crate) mod harness;

#[cfg(test)]
#[path = "shared_ip_tests.rs"]
mod shared_ip_tests;

#[cfg(test)]
#[path = "negative_tests.rs"]
mod negative_tests;
