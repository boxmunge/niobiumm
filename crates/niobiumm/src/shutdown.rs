//! The one stop signal every role serves until: SIGTERM (`docker stop`) or SIGINT.
use nbm_types::{ErrorCode, NbmError};
use std::future::Future;
use tokio::signal::unix::{signal, SignalKind};

/// Hooks SIGTERM and SIGINT now, so either is caught from here on, and returns a future that
/// resolves on the first of them.
///
/// # Errors
/// `internal` when a hook can't be installed.
pub fn on_signal(role: &str) -> Result<impl Future<Output = ()> + Send + 'static, NbmError> {
    let hook = |kind| {
        signal(kind).map_err(|e| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                format!("cannot listen for shutdown signals: {e}"),
                format!("Restart {role}."),
            )
        })
    };
    let (mut term, mut int) = (
        hook(SignalKind::terminate())?,
        hook(SignalKind::interrupt())?,
    );
    Ok(async move {
        tokio::select! { _ = term.recv() => (), _ = int.recv() => () }
    })
}
