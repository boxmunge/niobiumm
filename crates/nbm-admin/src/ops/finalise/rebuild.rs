//! Finalise step 8: the configuration rebuilt from the journal. Keys are added at
//! step 9, once the signer has made them.
use crate::ops::apply::plan::{gate_callbacks, skeleton_for};
use nbm_journal::RealmEntry;
use nbm_store::{ClientKind, RealmConfig};
use nbm_types::{ErrorCode, NbmError, RealmId};
use serde_json::Value;

/// The last `realm.applied` view with every app secret invalidated and the gate callbacks
/// re-derived, or (`final_config` `None`: `requires_apply`) the skeleton of the realm's
/// `realm.created`. Either way at `revision`, with no keys.
///
/// # Errors
/// `internal` when the view doesn't parse or names another realm, or a callback is invalid.
pub(crate) fn rebuild(
    final_config: Option<&Value>,
    entry: &RealmEntry,
    realm_id: RealmId,
    revision: u64,
) -> Result<RealmConfig, NbmError> {
    let bad = |m: String| NbmError::new(ErrorCode::Internal, None, m, "Report this as a bug.");
    let mut cfg = match final_config {
        None => {
            let created = u64::try_from(entry.created_at)
                .map_err(|_| bad(format!("realm {realm_id} was created before 1970")))?;
            let (slug, host) = (entry.slug.clone(), entry.auth_host.clone());
            skeleton_for(realm_id, slug, host, entry.slug.to_string(), created)?
        }
        Some(v) => RealmConfig::from_journal_view(v)?,
    };
    if cfg.realm.realm_id != realm_id {
        let other = cfg.realm.realm_id;
        return Err(bad(format!(
            "the journal of {realm_id} holds the configuration of {other}"
        )));
    }
    let callbacks = gate_callbacks(&cfg.gate_routes)?;
    for c in &mut cfg.clients {
        match c.kind {
            ClientKind::Gate => c.redirect_uris.clone_from(&callbacks),
            ClientKind::App => {
                (c.secret_hash, c.prev_secret_hash, c.prev_valid_until) = (None, None, None);
                c.secrets_invalidated = true;
            }
        }
    }
    cfg.realm.revision = revision;
    Ok(cfg)
}
