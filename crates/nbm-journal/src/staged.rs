//! Staged events: `front`'s untrusted `journal_outbox` rows (spec §4.3 step 2).
//!
//! A row is `{event, subject, claimed_at, claimed_actor}`, at most 4 KiB. Anything else is
//! refused with a short fixed reason and recorded by `journal.refused`.
use crate::line::Event;
use crate::subject::{check, Scope};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nbm_types::{ClientId, Ulid};
use serde_json::{json, Value};

/// The largest staged row `admin` will parse.
pub const MAX_STAGED_BYTES: usize = 4096;

/// Why a staged row was discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refusal {
    TooLarge,
    /// Not UTF-8 JSON.
    BadJson,
    /// Not exactly `{event, subject, claimed_at, claimed_actor}` with the right types.
    BadShape,
    UnknownEvent,
    /// An event only `admin` may write (spec §4.2).
    AdminOnlyEvent,
    BadSubject,
    /// `claimed_actor` isn't one of the actor shapes `front` may claim.
    BadClaim,
}

impl Refusal {
    /// The reason as counted in `journal.refused`.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Refusal::TooLarge => "too_large",
            Refusal::BadJson => "bad_json",
            Refusal::BadShape => "bad_shape",
            Refusal::UnknownEvent => "unknown_event",
            Refusal::AdminOnlyEvent => "admin_only_event",
            Refusal::BadSubject => "bad_subject",
            Refusal::BadClaim => "bad_claim",
        }
    }
}

/// An accepted staged event. Its claims are kept, but only ever as `details.claimed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedEvent {
    pub event: Event,
    pub subject: Value,
    pub claimed_at: i64,
    pub claimed_actor: Value,
}

/// The actors `front` may claim: a signed-in user, a client (at `/revoke` or the token
/// endpoint), or `system` (front's own housekeeping).
fn valid_claimed_actor(v: &Value) -> bool {
    let Some(m) = v.as_object() else {
        return false;
    };
    let id = m.get("id").and_then(Value::as_str);
    match (m.get("kind").and_then(Value::as_str), m.len()) {
        (Some("user"), 2) => id.is_some_and(|s| Ulid::parse(s).is_ok()),
        (Some("client"), 2) => id.is_some_and(|s| ClientId::parse(s).is_ok()),
        (Some("system"), 1) => true,
        _ => false,
    }
}

/// A staged `credential_id` must be what replay can decode: canonical base64url without
/// padding of a 1-1023 byte WebAuthn id. The chain check stays at the contract's alphabet
/// and length rule, so a journal that already holds a looser id still opens.
fn canonical_credential_id(subject: &Value) -> bool {
    let id = subject.get("credential_id").and_then(Value::as_str);
    id.and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
        .is_some_and(|b| (1..=1023).contains(&b.len()))
}

const ENVELOPE: [&str; 4] = ["event", "subject", "claimed_at", "claimed_actor"];

impl StagedEvent {
    /// Parses one untrusted row.
    ///
    /// # Errors
    /// The [`Refusal`] that names the first problem found.
    pub fn parse(bytes: &[u8]) -> Result<StagedEvent, Refusal> {
        if bytes.len() > MAX_STAGED_BYTES {
            return Err(Refusal::TooLarge);
        }
        let v: Value = serde_json::from_slice(bytes).map_err(|_| Refusal::BadJson)?;
        let m = v.as_object().ok_or(Refusal::BadShape)?;
        if m.len() != ENVELOPE.len() || !ENVELOPE.iter().all(|k| m.contains_key(*k)) {
            return Err(Refusal::BadShape);
        }
        let name = m
            .get("event")
            .and_then(Value::as_str)
            .ok_or(Refusal::BadShape)?;
        let claimed_at = m
            .get("claimed_at")
            .and_then(Value::as_i64)
            .ok_or(Refusal::BadShape)?;
        let event = Event::parse(name).ok_or(Refusal::UnknownEvent)?;
        if !event.front_may_stage() {
            return Err(Refusal::AdminOnlyEvent);
        }
        let subject = m.get("subject").cloned().unwrap_or(Value::Null);
        check(Scope::Realm, event, &subject).map_err(|_| Refusal::BadSubject)?;
        let credential = matches!(event, Event::CredentialAdded | Event::CredentialRemoved);
        if credential && !canonical_credential_id(&subject) {
            return Err(Refusal::BadSubject);
        }
        let claimed_actor = m.get("claimed_actor").cloned().unwrap_or(Value::Null);
        if !valid_claimed_actor(&claimed_actor) {
            return Err(Refusal::BadClaim);
        }
        Ok(StagedEvent {
            event,
            subject,
            claimed_at,
            claimed_actor,
        })
    }

    /// The `details` of the `front`-origin line: the claims, and nothing else.
    #[must_use]
    pub fn details(&self) -> Value {
        json!({"claimed": {"at": self.claimed_at, "actor": self.claimed_actor}})
    }
}
