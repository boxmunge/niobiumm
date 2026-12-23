//! The JSON refusal every ceremony, account and fallback endpoint answers with:
//! `{"error":{"code","field","message","fix"}}` in canonical JSON. An error body never carries
//! a request id or anything taken from the request beyond a field name the service itself
//! defines.
use crate::log::{Level, Line, Logger};
use crate::pages::msg::Msg;
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use nbm_types::SystemClock;
use serde::Serialize;
use serde_json::json;
use std::sync::Arc;

/// What went wrong, for the page script to act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PageCode {
    BadRequest,
    Forbidden,
    NotSignedIn,
    Throttled,
    Unavailable,
    InviteInvalid,
    /// Every app enrolment the enrolment page can't complete.
    EnrolmentInvalid,
    PasskeyFailed,
    SigninReplaced,
    SigninStale,
    ReauthRequired,
    LastPasskey,
    TooManyPasskeys,
    NameInvalid,
    PasskeyNotResident,
    /// Never on the wire (non-admins get `Forbidden`); it names the refusal in logs.
    NotAdmin,
    LastAdmin,
    LastSignableAdmin,
    MemberDisabled,
    NoSuchMember,
    RoleInvalid,
    InviteGone,
    InvitesFull,
    /// 503, retryable: an admin socket intent is open for the realm.
    AdminBusy,
}

impl PageCode {
    /// The code's message and its fix.
    pub(crate) fn msgs(self) -> (Msg, Msg) {
        use PageCode::*;
        match self {
            BadRequest => (Msg::ApiBadRequest, Msg::ApiBadRequestFix),
            Forbidden => (Msg::ApiForbidden, Msg::ApiForbiddenFix),
            NotSignedIn => (Msg::ApiNotSignedIn, Msg::ApiNotSignedInFix),
            Throttled => (Msg::ApiThrottled, Msg::ApiThrottledFix),
            Unavailable => (Msg::ApiUnavailable, Msg::ApiUnavailableFix),
            InviteInvalid => (Msg::InviteInvalid, Msg::ApiInviteInvalidFix),
            EnrolmentInvalid => (Msg::EnrolmentInvalid, Msg::ApiEnrolmentInvalidFix),
            PasskeyFailed => (Msg::SignInFailed, Msg::ApiPasskeyFailedFix),
            SigninReplaced => (Msg::SignInReplaced, Msg::ApiSigninFix),
            SigninStale => (Msg::SigninStale, Msg::ApiSigninFix),
            ReauthRequired => (Msg::ApiReauthRequired, Msg::ApiReauthRequiredFix),
            LastPasskey => (Msg::PasskeyLast, Msg::ApiLastPasskeyFix),
            TooManyPasskeys => (Msg::ApiTooManyPasskeys, Msg::ApiTooManyPasskeysFix),
            NameInvalid => (Msg::ApiNameInvalid, Msg::ApiNameInvalidFix),
            PasskeyNotResident => (Msg::PasskeyNotResident, Msg::ApiNotResidentFix),
            NotAdmin => (Msg::AdminNotAdminText, Msg::AdminRefusedNotAdminFix),
            LastAdmin => (Msg::AdminRefusedLastAdmin, Msg::AdminRefusedLastAdminFix),
            LastSignableAdmin => (
                Msg::AdminRefusedLastSignableAdmin,
                Msg::AdminRefusedLastSignableAdminFix,
            ),
            MemberDisabled => (
                Msg::AdminRefusedMemberDisabled,
                Msg::AdminRefusedMemberDisabledFix,
            ),
            NoSuchMember => (
                Msg::AdminRefusedNoSuchMember,
                Msg::AdminRefusedNoSuchMemberFix,
            ),
            RoleInvalid => (
                Msg::AdminRefusedRoleInvalid,
                Msg::AdminRefusedRoleInvalidFix,
            ),
            InviteGone => (Msg::AdminRefusedInviteGone, Msg::AdminRefusedInviteGoneFix),
            InvitesFull => (
                Msg::AdminRefusedInvitesFull,
                Msg::AdminRefusedInvitesFullFix,
            ),
            AdminBusy => (Msg::AdminRefusedAdminBusy, Msg::AdminRefusedAdminBusyFix),
        }
    }
}

/// `msg` with the values of `vars` it names. A message and `vars` that disagree is a bug: it
/// fails debug builds, and a release build logs it as an error and shows the message's id.
fn fill(msg: Msg, vars: &[(&str, &str)]) -> String {
    let own: Vec<(&str, &str)> = vars
        .iter()
        .copied()
        .filter(|(k, _)| msg.placeholders().contains(k))
        .collect();
    msg.fill(&own).unwrap_or_else(|e| {
        debug_assert!(false, "{}", e.message);
        Logger::stdout_with(Arc::new(SystemClock)).emit(Line::new(
            Level::Error,
            "copy_fill_failed",
            format!("an error message could not be filled: {}", e.message),
        ));
        msg.id().to_owned()
    })
}

/// One refusal, as the page script receives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub code: PageCode,
    pub field: Option<&'static str>,
    pub message: String,
    pub fix: String,
}

impl ApiError {
    /// The code's own copy, its placeholders filled from `vars`.
    #[must_use]
    pub fn new(code: PageCode, vars: &[(&str, &str)]) -> Self {
        let (message, fix) = code.msgs();
        Self {
            code,
            field: None,
            message: fill(message, vars),
            fix: fill(fix, vars),
        }
    }

    /// The code's own copy, for a code whose copy has no placeholders.
    #[must_use]
    pub fn of(code: PageCode) -> Self {
        Self::new(code, &[])
    }

    #[must_use]
    pub fn at(mut self, field: &'static str) -> Self {
        self.field = Some(field);
        self
    }

    /// `status` with the canonical JSON body.
    #[must_use]
    pub fn into_response(self, status: StatusCode) -> Response {
        let body = nbm_types::canonical_json(&json!({"error": {
            "code": self.code,
            "field": self.field,
            "message": self.message,
            "fix": self.fix,
        }}));
        let mut resp = (status, body).into_response();
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        resp
    }
}

pub(crate) fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
}

/// Whether the caller speaks JSON: a JSON `Content-Type`, or `application/json` among the
/// media ranges it accepts.
pub(crate) fn wants_json(headers: &HeaderMap) -> bool {
    is_json(headers)
        || headers
            .get_all(ACCEPT)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .filter_map(|r| r.split(';').next())
            .any(|m| m.trim().eq_ignore_ascii_case("application/json"))
}

#[cfg(test)]
#[path = "api_error_tests.rs"]
mod tests;
