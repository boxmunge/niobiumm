//! The JWKS (contract §4): the public keys a verifier may still meet.
use crate::http::state::AppState;
use crate::oidc::json_response;
use crate::realm_ctx::RealmCtx;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use nbm_jws::PublicJwk;
use nbm_store::{KeyState, RealmConfig};
use serde_json::{json, Value};

/// The verification key set: keys in state `next`, `active` and `retiring`, in that order and
/// then by `kid`. A `retired` key is never listed, so it never verifies.
#[must_use]
pub fn listed(cfg: &RealmConfig) -> Vec<PublicJwk> {
    let mut ranked: Vec<_> = cfg
        .keys
        .iter()
        .filter_map(|k| {
            let rank = match k.state {
                KeyState::Next => 0u8,
                KeyState::Active => 1,
                KeyState::Retiring => 2,
                KeyState::Retired => return None,
            };
            Some((rank, &k.kid, &k.public_jwk))
        })
        .collect();
    ranked.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    ranked.into_iter().map(|(_, _, j)| j.clone()).collect()
}

/// `{"keys":[…]}`: exactly the [`listed`] keys.
#[must_use]
pub fn keys(cfg: &RealmConfig) -> Value {
    json!({ "keys": listed(cfg) })
}

async fn serve(ctx: RealmCtx) -> Response {
    json_response(&keys(&ctx.config))
}

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/jwks", get(serve))
}
