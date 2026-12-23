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
use std::collections::BTreeSet;

/// The largest staged row `admin` will parse.
pub const MAX_STAGED_BYTES: usize = 4096;

/// The prefix of every reason [`StagedEvent::held_reason`] gives.
pub const HELD_PREFIX: &str = "held_";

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

    /// The reason this event is counted under in `journal.refused`, rather than journaled
    /// as a line of its own, while the realm's journal is held (its filesystem low on space,
    /// or the realm over its quota): the detection-only events, which replay gives no
    /// effect. `None` for an event that is always journaled.
    #[must_use]
    pub fn held_reason(&self) -> Option<&'static str> {
        Some(match self.event {
            Event::SessionEnded => "held_session_ended",
            Event::SignoutEverywhere => "held_signout_everywhere",
            Event::FamilyRevoked => "held_family_revoked",
            Event::JtiDenied => "held_jti_denied",
            Event::InviteVoided => "held_invite_voided",
            _ => return None,
        })
    }

    /// The `details` of the `front`-origin line: the claims, and nothing else.
    #[must_use]
    pub fn details(&self) -> Value {
        json!({"claimed": {"at": self.claimed_at, "actor": self.claimed_actor}})
    }
}

/// Decides, for one commit while the realm's journal is held, which staged events are
/// counted in `journal.refused` rather than journaled one by one: the detection-only events
/// ([`StagedEvent::held_reason`]), and a `user.reinvited` of a member already reinvited
/// earlier in the commit with no `credential.added` for them since. Replaying such a repeat
/// would remove nothing the first did not, so what a realm admin can repeat at will adds no
/// line of its own. Bounded by one commit's rows.
#[derive(Debug, Default)]
pub(crate) struct Held {
    reinvited: BTreeSet<String>,
}

impl Held {
    /// The reason `e` is counted under, or `None` when it is journaled as it is.
    pub(crate) fn reason(&mut self, e: &StagedEvent) -> Option<&'static str> {
        if let Some(r) = e.held_reason() {
            return Some(r);
        }
        let user = e.subject.get("user_id").and_then(Value::as_str)?;
        match e.event {
            Event::UserReinvited if !self.reinvited.insert(user.to_owned()) => {
                Some("held_user_reinvited")
            }
            Event::CredentialAdded => {
                self.reinvited.remove(user);
                None
            }
            _ => None,
        }
    }
}

/// Whether the realm's journal is held: `admin` has marked the journal's filesystem low on
/// space, or the realm's journal over its quota. While it is, the commit counts the
/// detection-only events `front` stages in `journal.refused` instead of journaling them one
/// by one ([`StagedEvent::held_reason`]), so what a member can repeat at will adds at most
/// one line per commit. Every event with a replay effect is still journaled as it is.
pub(crate) fn journal_held(
    witness_dir: &std::path::Path,
    realm_id: &nbm_types::RealmId,
) -> Result<bool, nbm_types::NbmError> {
    let read = |r: Result<bool, nbm_store::witness::WitnessError>| {
        r.map_err(|e| {
            nbm_types::NbmError::new(
                nbm_types::ErrorCode::Internal,
                None,
                format!("the journal's hold markers can't be read: {e}"),
                "Check the witness directory permissions; admin retries.",
            )
        })
    };
    Ok(read(nbm_store::witness::space_low(witness_dir))?
        || read(nbm_store::witness::journal_full(witness_dir, realm_id))?)
}
