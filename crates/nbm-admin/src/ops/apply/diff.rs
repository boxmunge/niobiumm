//! The `diff` of a `realm.apply` result (contract §6.5). Every category is always present.
use nbm_store::{ClientEntry, RealmConfig};
use nbm_types::{ClientId, Label, RoleName};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// `display_name`, `session`, `brand` and `limits` entries; empty when unchanged.
    pub realm: Map<String, Value>,
    pub roles_created: Vec<RoleName>,
    pub roles_reenabled: Vec<(RoleName, u64)>,
    pub roles_retired: Vec<(RoleName, u64)>,
    pub roles_existing: Vec<(RoleName, u64)>,
    pub clients_created: Vec<(Label, ClientId)>,
    pub clients_updated: Vec<(Label, ClientId, Vec<&'static str>)>,
    pub clients_removed: Vec<(Label, ClientId)>,
}

fn counted(v: &[(RoleName, u64)]) -> Value {
    v.iter()
        .map(|(n, c)| json!({"name": n, "assigned_users": c}))
        .collect()
}

fn pairs(v: &[(Label, ClientId)]) -> Value {
    v.iter()
        .map(|(l, id)| json!({"label": l, "client_id": id}))
        .collect()
}

impl Diff {
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "realm": self.realm,
            "roles_created": self.roles_created,
            "roles_reenabled": counted(&self.roles_reenabled),
            "roles_retired": counted(&self.roles_retired),
            "roles_existing": counted(&self.roles_existing),
            "clients_created": pairs(&self.clients_created),
            "clients_updated": self.clients_updated.iter()
                .map(|(l, id, f)| json!({"label": l, "client_id": id, "fields": f}))
                .collect::<Vec<_>>(),
            "clients_removed": pairs(&self.clients_removed),
        })
    }
}

/// The fields of a listed client whose values change, in contract order.
fn set<T: Ord + Clone>(v: &[T]) -> BTreeSet<T> {
    v.iter().cloned().collect()
}

#[must_use]
pub fn changed_client_fields(
    old_cfg: &RealmConfig,
    new_cfg: &RealmConfig,
    old: &ClientEntry,
    new: &ClientEntry,
) -> Vec<&'static str> {
    // Order never matters: every list is compared as a set.
    let routes = |cfg: &RealmConfig| -> BTreeSet<_> {
        cfg.gate_routes
            .iter()
            .filter(|r| r.client_id == old.client_id)
            .map(|r| (r.host.clone(), r.route_id.clone(), set(&r.roles)))
            .collect()
    };
    let mut out = Vec::new();
    if set(&old.redirect_uris) != set(&new.redirect_uris) {
        out.push("redirect_uris");
    }
    if set(&old.post_logout_redirect_uris) != set(&new.post_logout_redirect_uris) {
        out.push("post_logout_redirect_uris");
    }
    if set(&old.allowed_roles) != set(&new.allowed_roles) {
        out.push("allowed_roles");
    }
    if routes(old_cfg) != routes(new_cfg) {
        out.push("gate_routes");
    }
    let enrol = |c: &ClientEntry| c.enrolment.as_ref().map(|e| (set(&e.roles), e.name_hint));
    if enrol(old) != enrol(new) {
        out.push("enrolment");
    }
    out
}

/// The configuration with everything an apply's revision doesn't cover blanked: the
/// revision itself, secrets and their times, and keys (contract §6.5 "Revision").
#[must_use]
pub fn spec_view(cfg: &RealmConfig) -> RealmConfig {
    let mut v = cfg.clone();
    v.realm.revision = 0;
    v.keys.clear();
    // Lists are order-insensitive (stored sorted by every apply).
    v.gate_routes
        .sort_by(|a, b| (&a.host, &a.route_id).cmp(&(&b.host, &b.route_id)));
    for r in &mut v.gate_routes {
        r.roles = set(&r.roles).into_iter().collect();
    }
    for c in &mut v.clients {
        c.redirect_uris = set(&c.redirect_uris).into_iter().collect();
        c.post_logout_redirect_uris = set(&c.post_logout_redirect_uris).into_iter().collect();
        c.allowed_roles = set(&c.allowed_roles).into_iter().collect();
        if let Some(e) = &mut c.enrolment {
            e.roles = set(&e.roles).into_iter().collect();
        }
        c.secret_hash = None;
        c.prev_secret_hash = None;
        c.prev_valid_until = None;
        c.secret_rotated_at = None;
        c.secrets_invalidated = false;
    }
    v
}
