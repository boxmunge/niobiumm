//! The authorization transaction cookie (spec §7): a validated authorize request that needs a
//! ceremony is sealed into `__Host-nbm-authz-<slug>` for 600 seconds, never stored.
use super::params::{Request, Scope};
use crate::cookies::{TxnPayload, TxnPurpose};
use crate::http::state::AppState;
use crate::realm_ctx::RealmCtx;
use axum::http::HeaderValue;
use nbm_types::{ClientId, InviteId, NbmError, RealmSlug, RedirectUri};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How long a pending authorize request lives, in seconds.
pub const LIFETIME: i64 = 600;

const ATTRS: &str = "Secure; HttpOnly; SameSite=Lax; Path=/";

/// An authorize request waiting for a ceremony.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub client: ClientId,
    pub redirect_uri: RedirectUri,
    pub scope: Scope,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub challenge: String,
    /// The request needs a fresh ceremony: `prompt=login`, or `max_age` exceeded.
    pub fresh: bool,
    pub max_age: Option<u64>,
    /// With `fresh`, the earliest `auth_time` that counts: one second after the live session's
    /// own, so the ceremony is newer than the authentication the request refused even within
    /// one second. `None` when no session was live.
    pub min_auth: Option<i64>,
    /// The app enrolment this request redeems.
    pub enrolment: Option<InviteId>,
}

/// The cookie payload's `data`: compact keys, every one checked on the way back.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    c: ClientId,
    u: RedirectUri,
    /// Scope `profile` and `offline_access`.
    sp: bool,
    so: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    s: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    n: Option<String>,
    x: String,
    f: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    m: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    a: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    e: Option<InviteId>,
}

impl Pending {
    /// The pending form of a validated request. `fresh` is the session decision, and
    /// `min_auth` the earliest `auth_time` it accepts. The request's enrolment token is not
    /// carried: the caller sets `enrolment` once it has resolved the token to its invite.
    #[must_use]
    pub fn new(r: Request, fresh: bool, min_auth: Option<i64>) -> Self {
        Self {
            client: r.client,
            redirect_uri: r.redirect_uri,
            scope: r.scope,
            state: r.state,
            nonce: r.nonce,
            challenge: r.challenge,
            fresh,
            max_age: r.max_age,
            min_auth,
            enrolment: None,
        }
    }

    /// Whether a session authenticated at `auth_time` is too old for this request, begun at
    /// `created_at`, when it completes at `now`.
    ///
    /// With `fresh`, a ceremony newer than both the transaction and the authentication it
    /// refused is needed. A session authenticated in a later second than the request began
    /// was authenticated for it, and satisfies it whenever it completes. One authenticated in
    /// the request's own second may predate it, so `max_age` is judged again at completion
    /// (a session that aged past it while the request waited needs a ceremony too), except
    /// `max_age=0`, which `fresh` already stands for.
    #[must_use]
    pub fn needs_ceremony(&self, created_at: i64, auth_time: i64, now: i64) -> bool {
        if auth_time < created_at.max(self.min_auth.unwrap_or(i64::MIN)) {
            return self.fresh || self.past_max_age(auth_time, now);
        }
        auth_time == created_at && self.max_age != Some(0) && self.past_max_age(auth_time, now)
    }

    /// Whether a session authenticated at `auth_time` is more than `max_age` seconds old at
    /// `now`.
    #[must_use]
    pub fn past_max_age(&self, auth_time: i64, now: i64) -> bool {
        self.max_age.is_some_and(|max| {
            u64::try_from(now.saturating_sub(auth_time)).is_ok_and(|age| age > max)
        })
    }

    // Strings, bools and integers under string keys always serialise.
    #[allow(clippy::expect_used)]
    #[must_use]
    pub fn to_data(&self) -> Value {
        let w = Wire {
            c: self.client,
            u: self.redirect_uri.clone(),
            sp: self.scope.profile,
            so: self.scope.offline,
            s: self.state.clone(),
            n: self.nonce.clone(),
            x: self.challenge.clone(),
            f: self.fresh,
            m: self.max_age,
            a: self.min_auth,
            e: self.enrolment,
        };
        serde_json::to_value(w).expect("a pending request always serialises")
    }

    /// The pending request in a payload's `data`; `None` when it does not parse.
    #[must_use]
    pub fn from_data(v: &Value) -> Option<Self> {
        let w = Wire::deserialize(v).ok()?;
        Some(Self {
            client: w.c,
            redirect_uri: w.u,
            scope: Scope {
                profile: w.sp,
                offline: w.so,
            },
            state: w.s,
            nonce: w.n,
            challenge: w.x,
            fresh: w.f,
            max_age: w.m,
            min_auth: w.a,
            enrolment: w.e,
        })
    }
}

/// The sealed request would exceed the cookie limit (`MAX_COOKIE_VALUE`).
#[derive(Debug)]
pub struct TooLarge;

/// Seals `p` for this realm and auth host, created `now`. Returns the `Set-Cookie` value.
///
/// # Errors
/// `internal` when no transaction id can be drawn or the payload breaks the seal's rules.
pub fn seal(
    state: &AppState,
    realm: &RealmCtx,
    p: &Pending,
    now: i64,
) -> Result<Result<String, TooLarge>, NbmError> {
    let purpose = TxnPurpose::Authz;
    let payload = TxnPayload {
        purpose,
        realm_id: realm.realm_id,
        host: realm.host.clone(),
        id: TxnPayload::new_id()?,
        created_at: now,
        expires_at: now.saturating_add(LIFETIME),
        data: p.to_data(),
    };
    Ok(match state.mac().seal_bounded(purpose, &payload)? {
        Some(v) => Ok(format!(
            "{}={v}; {ATTRS}; Max-Age={LIFETIME}",
            purpose.cookie_name(&realm.slug)
        )),
        None => Err(TooLarge),
    })
}

/// The `Set-Cookie` value that removes `slug`'s transaction cookie.
// A validated slug is lowercase letters, digits and hyphens, so the value is visible ASCII.
#[allow(clippy::expect_used)]
#[must_use]
pub fn clear(slug: &RealmSlug) -> HeaderValue {
    let v = format!(
        "{}=; {ATTRS}; Max-Age=0",
        TxnPurpose::Authz.cookie_name(slug)
    );
    HeaderValue::try_from(v).expect("a validated slug makes a valid header value")
}
