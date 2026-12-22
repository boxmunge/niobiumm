//! `GET /healthz`: 200 `ok` when the signer answers and the data directory opens, else 503
//! with a one-line reason. No proxy token, and no other path.
use crate::http::state::AppState;
use crate::log::{Level, Line};
use axum::extract::State;
use axum::http::StatusCode;
use nbm_proto::{SignerClient, SignerRequest};
use std::time::Duration;

const PROBE_WINDOW: Duration = Duration::from_secs(1);
const PROBE_CALL: Duration = Duration::from_secs(2);
pub const CALL: Duration = PROBE_CALL;

pub async fn healthz(State(state): State<AppState>) -> (StatusCode, String) {
    let signer = state.signer();
    let mut client = match SignerClient::connect_with_timeouts(
        &signer.sock,
        signer.uid,
        PROBE_WINDOW,
        PROBE_CALL,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return unhealthy(&state, "signer unreachable", &e.message),
    };
    if let Err(e) = client.call(SignerRequest::Ping {}).await {
        let e = nbm_types::NbmError::from(e);
        return unhealthy(&state, "signer unreachable", &e.message);
    }
    let data = state.paths().data_dir();
    if let Err(e) = std::fs::read_dir(&data) {
        let detail = format!("{}: {e}", data.display());
        return unhealthy(&state, "data directory unavailable", &detail);
    }
    (StatusCode::OK, "ok".to_owned())
}

/// A 503 with a fixed one-line reason; the detail goes to the log only, once a minute per
/// reason while the condition lasts.
fn unhealthy(state: &AppState, reason: &'static str, detail: &str) -> (StatusCode, String) {
    state.logger().emit_coalesced(
        &format!("healthz_unhealthy {reason}"),
        Line::new(
            Level::Error,
            "healthz_unhealthy",
            format!("/healthz unhealthy: {reason}: {detail}"),
        ),
    );
    (StatusCode::SERVICE_UNAVAILABLE, reason.to_owned())
}
