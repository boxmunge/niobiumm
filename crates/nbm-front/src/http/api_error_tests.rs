#![allow(clippy::unwrap_used)]
use super::*;
use crate::http::test_env::body;
use serde_json::json;

#[tokio::test]
async fn api_error_body_exact() {
    let resp = ApiError::of(PageCode::InviteInvalid).into_response(StatusCode::BAD_REQUEST);
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(resp.headers()["content-type"], "application/json");
    let text = body(resp).await;
    let want = json!({"error": {
        "code": "invite_invalid",
        "field": null,
        "message": "This invitation link isn't valid any more. Ask whoever sent it for a new one.",
        "fix": "If you were sent more than one link, use the newest.",
    }});
    assert_eq!(text.as_bytes(), nbm_types::canonical_json(&want).as_slice());
}

/// Every code, by an exhaustive match, so a new code can't skip the copy check.
const ALL_CODES: [PageCode; 24] = [
    PageCode::BadRequest,
    PageCode::Forbidden,
    PageCode::NotSignedIn,
    PageCode::Throttled,
    PageCode::Unavailable,
    PageCode::InviteInvalid,
    PageCode::EnrolmentInvalid,
    PageCode::PasskeyFailed,
    PageCode::SigninReplaced,
    PageCode::SigninStale,
    PageCode::ReauthRequired,
    PageCode::LastPasskey,
    PageCode::TooManyPasskeys,
    PageCode::NameInvalid,
    PageCode::PasskeyNotResident,
    PageCode::NotAdmin,
    PageCode::LastAdmin,
    PageCode::LastSignableAdmin,
    PageCode::MemberDisabled,
    PageCode::NoSuchMember,
    PageCode::RoleInvalid,
    PageCode::InviteGone,
    PageCode::InvitesFull,
    PageCode::AdminBusy,
];

#[allow(dead_code)]
fn exhaustive(c: PageCode) -> usize {
    use PageCode::*;
    match c {
        BadRequest | Forbidden | NotSignedIn | Throttled | Unavailable | InviteInvalid
        | PasskeyFailed | SigninReplaced | SigninStale | ReauthRequired | LastPasskey
        | TooManyPasskeys | NameInvalid | PasskeyNotResident | NotAdmin | LastAdmin
        | LastSignableAdmin | MemberDisabled | NoSuchMember | RoleInvalid | InviteGone
        | InvitesFull | AdminBusy | EnrolmentInvalid => ALL_CODES.len(),
    }
}

#[test]
fn every_code_has_complementary_copy() {
    for code in ALL_CODES {
        // `ApiError::new` takes the values each message names and ignores the rest.
        let e = ApiError::new(code, &[("realm", "Shop"), ("member", "Sam")]);
        assert!(!e.message.contains(&e.fix), "{code:?} repeats its fix");
        assert!(!e.message.contains('{') && !e.fix.contains('{'), "{code:?}");
        // No sentence of the fix is already in the message.
        for sentence in e.fix.split(". ") {
            let s = sentence.trim_end_matches('.');
            assert!(!e.message.contains(s), "{code:?}: {s}");
        }
    }
    assert!(ApiError::of(PageCode::NameInvalid)
        .fix
        .contains("control characters"));
}

#[test]
fn single_pass_fill_never_rescans_values() {
    let e = ApiError::new(PageCode::PasskeyFailed, &[("realm", "{realm} Shop")]);
    assert_eq!(
        e.message,
        "That passkey didn't work for {realm} Shop. If you've lost access, ask an \
         administrator of {realm} Shop to send you a new invitation."
    );
}

#[test]
fn wants_json_by_content_type_or_accept() {
    let mut h = HeaderMap::new();
    assert!(!wants_json(&h));
    h.insert(
        ACCEPT,
        HeaderValue::from_static("text/html, application/json;q=0.9"),
    );
    assert!(wants_json(&h));
    let mut h = HeaderMap::new();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("Application/JSON; charset=utf-8"),
    );
    assert!(wants_json(&h) && is_json(&h));
}

async fn refusal(code: PageCode, status: StatusCode) -> serde_json::Value {
    let resp = ApiError::new(code, &[("member", "Sam"), ("realm", "Shop")]).into_response(status);
    serde_json::from_str(&body(resp).await).unwrap()
}

#[tokio::test]
async fn refusal_bodies_exact() {
    let cases = [
        (
            PageCode::LastSignableAdmin,
            "last_signable_admin",
            "Sam is the only admin of Shop who can sign in, and a new invitation would remove their passkeys. Invite another admin first.",
        ),
        (
            PageCode::MemberDisabled,
            "member_disabled",
            "Sam is disabled. Enable them first, then send the new invitation.",
        ),
        (
            PageCode::LastAdmin,
            "last_admin",
            "Sam is the only active admin of Shop. Make someone else an admin first.",
        ),
        (
            PageCode::AdminBusy,
            "admin_busy",
            "The control plane is finishing a change for this realm. Try again in a moment.",
        ),
    ];
    for (code, wire, message) in cases {
        let v = refusal(code, StatusCode::CONFLICT).await;
        assert_eq!(v["error"]["code"], wire);
        assert_eq!(v["error"]["field"], serde_json::Value::Null);
        assert_eq!(v["error"]["message"], message);
        assert!(!v["error"]["fix"].as_str().unwrap().is_empty());
    }
}
