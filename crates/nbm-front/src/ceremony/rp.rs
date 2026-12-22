//! The per-realm WebAuthn relying party. A realm's relying-party id and origin are exactly its
//! auth host, so a credential made for one realm is useless on another.
use crate::ceremony::engine::FailReason;
use crate::http::api_error::{ApiError, PageCode};
use crate::log::{Level, Line, Logger};
use crate::pages::msg::Msg;
use crate::realm_ctx::RealmCtx;
use axum::http::StatusCode;
use axum::response::Response;
use nbm_store::RealmSettings;
use nbm_types::{ErrorCode, NbmError, RealmSlug};
use webauthn_rs::prelude::{CreationChallengeResponse, Url, WebauthnError};
use webauthn_rs::{Webauthn, WebauthnBuilder};
use webauthn_rs_proto::ResidentKeyRequirement;

/// How long an authenticator may take to answer a ceremony.
const CEREMONY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

pub(crate) fn internal(message: String) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        message,
        "check the realm's auth host and display name",
    )
}

/// A stored value that doesn't parse.
pub(crate) fn tampered(what: &str) -> nbm_store::StoreError {
    nbm_store::StoreError::Tampered(what.into())
}

/// The name a new passkey gets until its owner renames it: `Passkey <n>`.
pub(crate) fn default_passkey_name(
    n: impl std::fmt::Display,
) -> Result<String, nbm_store::StoreError> {
    Msg::PasskeyDefaultName
        .fill(&[("n", &n.to_string())])
        .map_err(|e| tampered(&e.message))
}

/// The relying party for `realm`: id and origin `https://<auth_host>`, named by its display
/// name.
///
/// # Errors
/// `internal` when the library refuses the host or origin; handlers answer `503`.
pub fn webauthn_for(realm: &RealmSettings) -> Result<Webauthn, NbmError> {
    let host = realm.auth_host.as_str();
    let origin = Url::parse(&format!("https://{host}"))
        .map_err(|e| internal(format!("auth host {host} is not a valid origin: {e}")))?;
    WebauthnBuilder::new(host, &origin)
        .map(|b| b.rp_name(&realm.display_name).timeout(CEREMONY_TIMEOUT))
        .and_then(WebauthnBuilder::build)
        .map_err(|e| internal(format!("cannot build the relying party for {host}: {e}")))
}

/// Asks the authenticator for a discoverable credential, so sign-in needs no username.
/// The library always sets a selection; its absence is a library change and fails loudly.
pub fn require_resident_key(ccr: &mut CreationChallengeResponse) -> Result<(), NbmError> {
    let sel = ccr
        .public_key
        .authenticator_selection
        .as_mut()
        .ok_or_else(|| internal("registration options carry no authenticator selection".into()))?;
    sel.resident_key = Some(ResidentKeyRequirement::Required);
    sel.require_resident_key = true;
    Ok(())
}

/// Which check refused a registration, as the audit record and the log name it.
#[must_use]
pub fn registration_failure(e: &WebauthnError) -> &'static str {
    use WebauthnError::*;
    match e {
        InvalidRPOrigin | CredentialCrossOrigin => "origin",
        InvalidRPIDHash => "rp_id",
        MismatchedChallenge | ChallengeNotFound => "challenge",
        InvalidClientDataType => "client_data_type",
        UserNotPresent => "user_not_present",
        UserNotVerified => "user_not_verified",
        ParseBase64Failure(_)
        | ParseCBORFailure(_)
        | ParseJSONFailure(_)
        | ParseNOMFailure
        | ParseInsufficientBytesAvailable => "malformed",
        _ => "rejected",
    }
}

#[cfg(test)]
#[path = "rp_tests.rs"]
mod tests;

/// The one answer to every sign-in, added passkey or recent authentication that doesn't verify.
pub(crate) fn passkey_failed(realm: &RealmCtx) -> Response {
    let vars = [("realm", realm.config.realm.display_name.as_str())];
    ApiError::new(PageCode::PasskeyFailed, &vars).into_response(StatusCode::BAD_REQUEST)
}

/// Which check refused an authentication, as the audit record and the log name it.
pub(crate) fn failure_name(e: &WebauthnError) -> &'static str {
    use WebauthnError::*;
    match e {
        UserNotVerified => "UserNotVerified",
        UserNotPresent => "UserNotPresent",
        MismatchedChallenge | ChallengeNotFound => "MismatchedChallenge",
        InvalidRPOrigin | CredentialCrossOrigin => "InvalidRPOrigin",
        InvalidRPIDHash => "InvalidRPIDHash",
        InvalidClientDataType => "InvalidClientDataType",
        AuthenticationFailure => "AuthenticationFailure",
        InvalidUserUniqueId => "InvalidUserUniqueId",
        ParseBase64Failure(_)
        | ParseCBORFailure(_)
        | ParseJSONFailure(_)
        | ParseNOMFailure
        | ParseInsufficientBytesAvailable => "Malformed",
        _ => "Rejected",
    }
}

/// The name of the library error's variant, without its payload: some variants carry text
/// taken from the browser's answer, which never goes into a log line.
pub(crate) fn variant_name(e: &WebauthnError) -> String {
    let debug = format!("{e:?}");
    debug
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// The refusal for an authentication that did not verify. A catch-all refusal also logs which
/// library check it was, as `event`.
pub(crate) fn verify_refusal(
    e: &WebauthnError,
    logger: &Logger,
    slug: &RealmSlug,
    event: &'static str,
) -> FailReason {
    let name = failure_name(e);
    if name == "Rejected" {
        let msg = format!("rejected:{}", variant_name(e));
        logger.emit(Line::new(Level::Warn, event, msg).realm(slug));
    }
    FailReason::Verify(name)
}
