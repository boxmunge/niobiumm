//! The exact subject schema of every event (spec §4.2). A subject must be an object holding
//! exactly the listed fields, each well-formed.
//!
//! Public ids are ULIDs everywhere (`nbm_types::Ulid`): `user_id`, and the session's
//! `sid` (`public_sid`), the refresh family's `gid` (`public_gid`) and an access token's
//! `jti`.
use crate::line::{parse_hex32, Event};
use nbm_types::{ClientId, Host, InviteId, RealmId, RealmSlug, RoleName, Ulid};
use serde_json::Value;

/// Which journal a line belongs to; `realm.created` has a different subject in each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    Realm,
    Instance,
}

#[derive(Debug, Clone, Copy)]
enum Field {
    Ulid,
    Role,
    CredentialId,
    Reason,
    InviteId,
    ClientId,
    RealmId,
    Slug,
    Host,
    /// An integer `>= 1`.
    Positive,
    /// An integer `>= 0`.
    Count,
    /// Integer Unix seconds.
    Time,
    Object,
    Kid,
    Sha256,
    Head,
    Reasons,
    SeqList,
    /// The `journal.started` link fields: all null (no old journal) or all set.
    NullableFile,
    NullableSeq,
    NullableSha256,
}

use Field as F;

fn schema(scope: Scope, event: Event) -> Option<&'static [(&'static str, Field)]> {
    use Event::*;
    Some(match (scope, event) {
        (Scope::Instance, RealmCreated) => &[
            ("realm_id", F::RealmId),
            ("slug", F::Slug),
            ("auth_host", F::Host),
        ],
        (Scope::Instance, RealmTombstoned) => &[("realm_id", F::RealmId), ("slug", F::Slug)],
        (Scope::Instance, _) | (Scope::Realm, RealmTombstoned) => return None,
        (Scope::Realm, RealmCreated) => &[("slug", F::Slug), ("auth_host", F::Host)],
        (Scope::Realm, RealmApplied) => &[("revision", F::Positive), ("config", F::Object)],
        (
            Scope::Realm,
            UserCreated | UserDisabled | UserEnabled | UserReinvited | RealmAdminGranted
            | RealmAdminRevoked | SignoutEverywhere,
        ) => &[("user_id", F::Ulid)],
        (Scope::Realm, CredentialAdded | CredentialRemoved) => {
            &[("user_id", F::Ulid), ("credential_id", F::CredentialId)]
        }
        (Scope::Realm, RoleAssigned | RoleUnassigned) => &[("user_id", F::Ulid), ("role", F::Role)],
        (Scope::Realm, RolePurged) => &[("role", F::Role)],
        (Scope::Realm, SessionEnded) => &[("user_id", F::Ulid), ("sid", F::Ulid)],
        (Scope::Realm, FamilyRevoked) => &[("gid", F::Ulid), ("reason", F::Reason)],
        (Scope::Realm, JtiDenied) => &[("jti", F::Ulid)],
        (Scope::Realm, InviteVoided) => &[("invite_id", F::InviteId)],
        (Scope::Realm, ClientSecretRotated) => &[("client_id", F::ClientId)],
        (Scope::Realm, KeysRotated) => &[("active_kid", F::Kid)],
        (Scope::Realm, SnapshotTaken) => &[("generation_sha256", F::Sha256), ("head", F::Head)],
        (Scope::Realm, JournalRefused) => &[("count", F::Positive), ("reasons", F::Reasons)],
        (Scope::Realm, RestoreFinalised) => {
            &[("restore_epoch", F::Time), ("snapshot_head", F::Head)]
        }
        (Scope::Realm, JournalRejected) => &[("after_seq", F::Count), ("rejected", F::SeqList)],
        (Scope::Realm, JournalStarted) => &[
            ("superseded_file", F::NullableFile),
            ("superseded_last_seq", F::NullableSeq),
            ("superseded_last_hash", F::NullableSha256),
        ],
    })
}

fn is_b64url(s: &str) -> bool {
    s.bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// A refusal reason or family-revocation reason: `^[a-z][a-z0-9_]{0,31}$`.
pub(crate) fn is_reason(s: &str) -> bool {
    let mut b = s.bytes();
    b.next().is_some_and(|c| c.is_ascii_lowercase())
        && s.len() <= 32
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// WebAuthn credential ids are 1-1023 bytes; base64url without padding is at most 1364
/// characters, and a length of 1 mod 4 never occurs.
const MAX_CREDENTIAL_ID_CHARS: usize = 1364;

fn is_head(v: &Value) -> bool {
    match v.as_object() {
        Some(m) if m.len() == 2 => {
            m.get("seq").is_some_and(Value::is_u64)
                && m.get("hash")
                    .and_then(Value::as_str)
                    .and_then(parse_hex32)
                    .is_some()
        }
        _ => false,
    }
}

fn valid(field: Field, v: &Value) -> bool {
    let s = v.as_str();
    match field {
        F::Ulid => s.is_some_and(|s| Ulid::parse(s).is_ok()),
        F::Role => s.is_some_and(|s| RoleName::parse(s).is_ok()),
        F::CredentialId => s.is_some_and(|s| {
            (1..=MAX_CREDENTIAL_ID_CHARS).contains(&s.len()) && s.len() % 4 != 1 && is_b64url(s)
        }),
        F::Reason => s.is_some_and(is_reason),
        F::InviteId => s.is_some_and(|s| InviteId::parse(s).is_ok()),
        F::ClientId => s.is_some_and(|s| ClientId::parse(s).is_ok()),
        F::RealmId => s.is_some_and(|s| RealmId::parse(s).is_ok()),
        F::Slug => s.is_some_and(|s| RealmSlug::parse(s).is_ok()),
        F::Host => s.is_some_and(|s| Host::parse(s).is_ok()),
        F::Positive => v.as_u64().is_some_and(|n| n >= 1),
        F::Count => v.is_u64(),
        F::Time => v.is_i64(),
        F::Object => v.is_object(),
        // RFC 7638 SHA-256 thumbprint: 32 bytes, base64url without padding.
        F::Kid => s.is_some_and(|s| s.len() == 43 && is_b64url(s)),
        F::Sha256 => s.and_then(parse_hex32).is_some(),
        F::Head => is_head(v),
        F::Reasons => v.as_object().is_some_and(|m| {
            !m.is_empty()
                && m.iter()
                    .all(|(k, n)| is_reason(k) && n.as_u64().is_some_and(|n| n >= 1))
        }),
        F::SeqList => v.as_array().is_some_and(|a| a.iter().all(Value::is_u64)),
        F::NullableFile => {
            v.is_null()
                || s.is_some_and(|s| {
                    !s.is_empty() && s.len() <= 255 && !s.contains('/') && s != "." && s != ".."
                })
        }
        F::NullableSeq => v.is_null() || v.is_u64(),
        F::NullableSha256 => v.is_null() || s.and_then(parse_hex32).is_some(),
    }
}

/// Checks `subject` against the event's schema: exactly its fields, each well-formed.
pub(crate) fn check(scope: Scope, event: Event, subject: &Value) -> Result<(), String> {
    let fields = schema(scope, event)
        .ok_or_else(|| format!("{} is not an event of this journal", event.as_str()))?;
    let map = subject
        .as_object()
        .ok_or_else(|| format!("the {} subject is not an object", event.as_str()))?;
    if map.len() != fields.len() {
        return Err(format!(
            "the {} subject must hold exactly {}",
            event.as_str(),
            fields
                .iter()
                .map(|(n, _)| *n)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    for (name, kind) in fields {
        let ok = map.get(*name).is_some_and(|v| valid(*kind, v));
        if !ok {
            return Err(format!(
                "the {} subject's {name} is missing or malformed",
                event.as_str()
            ));
        }
    }
    if event == Event::JournalStarted {
        let nulls = fields
            .iter()
            .filter(|(n, _)| map.get(*n).is_some_and(Value::is_null))
            .count();
        if nulls != 0 && nulls != fields.len() {
            return Err("journal.started links must be all null or all set".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_event_has_a_schema_in_exactly_its_journals() {
        for e in Event::ALL {
            let realm = schema(Scope::Realm, *e).is_some();
            let instance = schema(Scope::Instance, *e).is_some();
            match e {
                Event::RealmCreated => assert!(realm && instance),
                Event::RealmTombstoned => assert!(!realm && instance),
                _ => assert!(realm && !instance, "{}", e.as_str()),
            }
        }
    }

    #[test]
    fn admin_subjects() {
        let h = "a".repeat(64);
        let ok = [
            (Event::RealmApplied, json!({"revision": 1, "config": {}})),
            (
                Event::SnapshotTaken,
                json!({"generation_sha256": h, "head": {"seq": 3, "hash": h}}),
            ),
            (
                Event::JournalRefused,
                json!({"count": 2, "reasons": {"bad_json": 2}}),
            ),
            (
                Event::JournalRejected,
                json!({"after_seq": 4, "rejected": [5, 7]}),
            ),
            (
                Event::RestoreFinalised,
                json!({"restore_epoch": 1, "snapshot_head": {"seq": 0, "hash": h}}),
            ),
            (
                Event::JournalStarted,
                json!({"superseded_file": null, "superseded_last_seq": null, "superseded_last_hash": null}),
            ),
            (
                Event::JournalStarted,
                json!({"superseded_file": "x.jsonl.superseded-1", "superseded_last_seq": 9, "superseded_last_hash": h}),
            ),
            (
                Event::ClientSecretRotated,
                json!({"client_id": "cl_01jf0000000000000000000000"}),
            ),
            (Event::RolePurged, json!({"role": "member"})),
        ];
        for (e, s) in ok {
            assert_eq!(check(Scope::Realm, e, &s), Ok(()), "{}", e.as_str());
        }
        let bad = [
            (Event::RealmApplied, json!({"revision": 0, "config": {}})),
            (Event::JournalRefused, json!({"count": 1, "reasons": {}})),
            (
                Event::JournalStarted,
                json!({"superseded_file": null, "superseded_last_seq": 9, "superseded_last_hash": null}),
            ),
            (
                Event::SnapshotTaken,
                json!({"generation_sha256": h, "head": {"seq": 3}}),
            ),
        ];
        for (e, s) in bad {
            assert!(check(Scope::Realm, e, &s).is_err(), "{}", e.as_str());
        }
    }
}
