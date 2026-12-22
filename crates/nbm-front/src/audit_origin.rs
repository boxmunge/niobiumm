//! Who and where a request's audit records come from. Every endpoint that writes audit rows
//! (ceremonies, account and admin actions) fills `at`, `source_ip` and `request_id` here, so
//! they are filled the same way everywhere.
use crate::mw::request_id::{ClientIp, RequestId};
use crate::realm_ctx::RealmCtx;
use nbm_store::audit::AuditEntry;
use nbm_store::sessions::EndReason;
use nbm_types::{ClientId, Ulid, UserId};
use serde_json::json;

#[derive(Clone)]
pub(crate) struct Origin {
    pub(crate) at: i64,
    pub(crate) ip: String,
    pub(crate) request_id: String,
}

impl Origin {
    pub(crate) fn new(realm: &RealmCtx, ip: &ClientIp, rid: &RequestId) -> Self {
        Self {
            at: realm.clock.now(),
            ip: ip.0.to_string(),
            request_id: rid.0.to_string(),
        }
    }

    /// A user actor's record about `target`.
    pub(crate) fn entry_for(
        &self,
        actor: Option<UserId>,
        event: &str,
        target: Option<String>,
        details: serde_json::Value,
    ) -> AuditEntry {
        AuditEntry {
            at: self.at,
            actor_kind: "user".into(),
            actor_id: actor.map(|u| u.to_string()),
            event: event.into(),
            target,
            source_ip: Some(self.ip.clone()),
            request_id: Some(self.request_id.clone()),
            details,
        }
    }

    /// An app's record about `target` (actor kind `client`, contract §6.19).
    pub(crate) fn client_entry(
        &self,
        client: ClientId,
        event: &str,
        target: String,
        details: serde_json::Value,
    ) -> AuditEntry {
        AuditEntry {
            actor_kind: "client".into(),
            actor_id: Some(client.to_string()),
            ..self.entry_for(None, event, Some(target), details)
        }
    }

    /// A user's record about themselves.
    pub(crate) fn entry(
        &self,
        event: &str,
        user: Option<UserId>,
        details: serde_json::Value,
    ) -> AuditEntry {
        self.entry_for(user, event, user.map(|u| u.to_string()), details)
    }

    /// A record about `target` from a request that only claimed to be them (an anonymous
    /// sign-in): the actor is a user with no id.
    pub(crate) fn claimed(
        &self,
        event: &str,
        target: Option<UserId>,
        details: serde_json::Value,
    ) -> AuditEntry {
        self.entry_for(None, event, target.map(|u| u.to_string()), details)
    }

    /// The audit record of an explicitly ended session.
    pub(crate) fn session_ended(&self, user: UserId, sid: &Ulid, reason: EndReason) -> AuditEntry {
        let details = json!({"reason": reason.as_str(), "sid": sid.to_string()});
        self.entry("session.ended", Some(user), details)
    }
}
