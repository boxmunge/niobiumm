//! Step 8's configuration against the other realms' hosts: a gate host belongs to one realm
//! and is never an auth host, as `realm.apply` and recovery hold. A journal older than the
//! box's other realms (an off-box copy, an accepted gap) can name a host another realm took
//! since; such a configuration is not written, and the finalise stays open until the other
//! realm lets the host go.
use crate::paths::Paths;
use crate::registry::other_claims;
use nbm_journal::RealmEntry;
use nbm_store::RealmConfig;
use nbm_types::{ErrorCode, NbmError, RealmId};
use std::collections::BTreeMap;

/// Refuses `cfg` while another realm holds one of its gate hosts or uses its auth host as a
/// gate host.
///
/// # Errors
/// `conflict` naming the host and the realm that holds it; whatever reading the other
/// realms' hosts refuses.
pub(super) fn check_hosts(
    paths: &Paths,
    realms: &BTreeMap<RealmId, RealmEntry>,
    cfg: &RealmConfig,
) -> Result<(), NbmError> {
    let id = cfg.realm.realm_id;
    let slug = &cfg.realm.slug;
    let claims = other_claims(paths, realms, Some(&id))?;
    let own = &cfg.realm.auth_host;
    let held = |why: String, host: &nbm_types::Host| {
        NbmError::new(
            ErrorCode::Conflict,
            Some("/args/realm".into()),
            format!("The configuration restore.finalise rebuilt for {slug} from its journal can't be written: {why} The finalise stays open."),
            format!("Free {host} in the realm that holds it (realm.apply), then run restore.finalise again with the same arguments; it resumes where it stopped."),
        )
    };
    if let Some(other) = claims.gate.get(own) {
        let why = format!("its auth host {own} has gate routes in realm {other}.");
        return Err(held(why, own));
    }
    for r in &cfg.gate_routes {
        if let Some(why) = claims.gate_host_refusal(&r.host, own) {
            return Err(held(why, &r.host));
        }
    }
    Ok(())
}
