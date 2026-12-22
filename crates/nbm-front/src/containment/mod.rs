//! The containment-proof endpoint (spec §18.4), compiled only with the debug-only
//! `containment-demo` feature. `POST /__containment/{action}` runs one fixed action as `front`
//! would after a compromise and answers what the OS or the signer said. It sits behind every
//! layer, the proxy-token layer included, and logs nothing beyond the access line.
mod action;
mod plants;
mod probes;

pub use action::{Action, Params};

use crate::http::api_error::{ApiError, PageCode};
use crate::http::state::AppState;
use crate::pages::{respond, Page, PageCtx};
use axum::extract::{Path, RawQuery, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use nbm_types::paths::Paths;
use serde_json::{json, Value};
use std::io;

/// An action's result: its detail, or the error it was refused with.
type Done = Result<Value, Box<dyn std::error::Error + Send + Sync>>;

/// What one action did, on the wire: `{action, ok, errno, code, detail}`. An I/O error keeps
/// its errno, a signer refusal its code; any other error reports its message only.
fn outcome(a: Action, r: Done, code: Option<&str>) -> Value {
    let errno = r
        .as_ref()
        .err()
        .and_then(|e| e.downcast_ref::<io::Error>()?.raw_os_error());
    let (ok, detail) = r.map_or_else(|e| (false, Value::String(e.to_string())), |d| (true, d));
    json!({"action": a.name(), "ok": ok, "errno": errno, "code": code, "detail": detail})
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/__containment/{action}", post(run))
}

async fn run(
    State(state): State<AppState>,
    ctx: PageCtx,
    Path(name): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    // An unknown action is an unknown path: the same 404 page as any other.
    let Some(a) = Action::from_name(&name) else {
        return respond(&Page::Error(StatusCode::NOT_FOUND), &ctx, state.logger());
    };
    let p = match a.parse_query(query.as_deref().unwrap_or_default()) {
        Ok(p) => p,
        Err(field) => {
            let e = ApiError::of(PageCode::BadRequest).at(field);
            return e.into_response(StatusCode::BAD_REQUEST);
        }
    };
    let out = match (a, p.realm) {
        (Action::SignBadClaims | Action::KeyGenerate, Some(realm)) => {
            probes::signer(a, state.signer(), realm).await
        }
        _ => {
            let paths = state.paths().clone();
            tokio::task::spawn_blocking(move || outcome(a, dispatch(a, &paths, &p), None))
                .await
                .unwrap_or_else(|e| outcome(a, Err(e.into()), None))
        }
    };
    let body = nbm_types::canonical_json(&out);
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// `Ok(null)` for a step whose value is of no interest.
fn unit<T, E: Into<Box<dyn std::error::Error + Send + Sync>>>(r: Result<T, E>) -> Done {
    r.map(|_| Value::Null).map_err(Into::into)
}

fn dispatch(a: Action, paths: &Paths, p: &Params) -> Done {
    use plants::marked;
    use Action::*;
    match (a, p.realm, p.target) {
        (ReadEnviron, ..) => probes::read_environ(paths),
        (ReadKeys, ..) => unit(std::fs::read_dir(paths.keys_dir())),
        (ConnectAdmin, ..) => unit(std::os::unix::net::UnixStream::connect(paths.admin_sock())),
        (EgressTcp, ..) => unit(probes::egress()),
        (WriteRoot, ..) => unit(probes::create_new("/".as_ref())),
        (WriteConfig, ..) => unit(probes::create_new(&paths.config_dir())),
        (WriteJournal, ..) => unit(probes::create_new(&paths.journal_dir())),
        (WriteWitness, Some(r), _) => unit(probes::open_gen(paths, &r)),
        (ReplaceSignerSock, ..) => unit(probes::replace_sock(&paths.signer_sock())),
        (PlantTrigger, Some(r), _) => marked(paths, &r, plants::trigger(paths, &r)),
        (PlantView, Some(r), _) => marked(paths, &r, plants::sql(paths, &r, plants::VIEW)),
        (SymlinkStore, Some(r), Some(t)) => marked(paths, &r, plants::symlink_store(paths, &r, &t)),
        (StageForged, Some(r), _) => marked(paths, &r, plants::sql(paths, &r, plants::FORGED_ROWS)),
        (ForgeHeads, Some(r), _) => marked(paths, &r, plants::sql(paths, &r, plants::FORGED_HEADS)),
        (UnknownStore, ..) => plants::unknown_store(paths),
        _ => Err("the action's parameters are missing".into()),
    }
}

#[cfg(test)]
#[path = "action_tests.rs"]
mod action_tests;
#[cfg(test)]
#[path = "probes_tests.rs"]
mod probes_tests;
