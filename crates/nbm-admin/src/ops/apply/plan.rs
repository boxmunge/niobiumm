//! From a validated request and the current configuration to the target configuration, its
//! diff, and the minted secret (spec §10 step 4).
use super::diff::{changed_client_fields, spec_view, Diff};
use super::validate::{ValidatedApply, DEFAULT_ABSOLUTE, DEFAULT_IDLE};
use crate::secret::{new_client_id, ClientSecret};
use nbm_store::limits::Limits;
use nbm_store::{
    ClientEntry, ClientKind, EnrolmentCfg, GateRouteEntry, RealmConfig, RoleEntry, RoleState,
};
use nbm_types::{Brand, ClientId, Label, NbmError, RedirectUri, Warning};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

/// The previous secret stays valid this long after a rotation (contract §6.5 `mint_for`).
pub const PREVIOUS_SECRET_SECS: u64 = 3_600;

#[derive(Debug)]
pub struct Minted {
    pub label: Label,
    pub client_id: ClientId,
    pub secret: ClientSecret,
}

#[derive(Debug)]
pub struct ApplyPlan {
    pub target: RealmConfig,
    pub diff: Diff,
    pub minted: Option<Minted>,
    /// Clients whose families the store effects revoke.
    pub removed_clients: Vec<ClientId>,
    /// Listed clients left with no redirect URI: gate-only from now on, so their secrets
    /// are removed and the store effects revoke their families.
    pub secrets_removed: Vec<ClientId>,
    /// Clients that had `enrolment` and lost it, or were removed: the store effects void
    /// their outstanding enrolments, so restoring `enrolment` later revives none of them.
    pub enrolment_ended: Vec<ClientId>,
    pub revision_bumped: bool,
    pub warnings: Vec<Warning>,
}

/// The gate client's callback on one gate host (contract §5.3).
fn gate_callback(host: &nbm_types::Host) -> Result<RedirectUri, NbmError> {
    RedirectUri::parse(&format!("https://{host}/__boxmunge/gate/callback"))
}

/// The gate client's callbacks: one per distinct gate host of `routes`, sorted.
pub(crate) fn gate_callbacks(routes: &[GateRouteEntry]) -> Result<Vec<RedirectUri>, NbmError> {
    let hosts: BTreeSet<_> = routes.iter().map(|r| &r.host).collect();
    hosts.into_iter().map(gate_callback).collect()
}

fn realm_part(v: &ValidatedApply, t: &mut RealmConfig, diff: &mut Diff) {
    let r = &mut t.realm;
    if r.display_name != v.display_name {
        diff.realm.insert(
            "display_name".into(),
            json!({"from": r.display_name, "to": v.display_name}),
        );
        r.display_name.clone_from(&v.display_name);
    }
    if let Some(s) = v.session {
        if (r.idle_seconds, r.absolute_seconds) != (s.idle_seconds, s.absolute_seconds) {
            diff.realm.insert(
                "session".into(),
                json!({"from": {"idle_seconds": r.idle_seconds, "absolute_seconds": r.absolute_seconds},
                       "to": {"idle_seconds": s.idle_seconds, "absolute_seconds": s.absolute_seconds}}),
            );
            r.idle_seconds = s.idle_seconds;
            r.absolute_seconds = s.absolute_seconds;
        }
    }
    if let Some(l) = &v.limits {
        let new = Some(l.clone()).filter(|l| !l.is_empty());
        if r.limits != new {
            let view = |x: &Option<Limits>| json!(x.clone().unwrap_or_default());
            diff.realm.insert(
                "limits".into(),
                json!({"from": view(&r.limits), "to": view(&new)}),
            );
            r.limits = new;
        }
    }
    if let Some(b) = &v.brand {
        let changed = Brand::changed_paths(&r.brand, b);
        if !changed.is_empty() {
            diff.realm
                .insert("brand".into(), json!({"changed": changed}));
        }
        r.brand = b.clone();
    }
}

fn roles_part(
    v: &ValidatedApply,
    t: &mut RealmConfig,
    diff: &mut Diff,
    now: u64,
    counts: &BTreeMap<String, u64>,
) {
    let count = |n: &nbm_types::RoleName| counts.get(n.as_str()).copied().unwrap_or(0);
    for name in &v.roles {
        match t.roles.iter_mut().find(|r| &r.name == name) {
            Some(r) if r.state == RoleState::Active => {
                diff.roles_existing.push((name.clone(), count(name)));
            }
            Some(r) => {
                r.state = RoleState::Active;
                r.disabled_at = None;
                diff.roles_reenabled.push((name.clone(), count(name)));
            }
            None => {
                t.roles.push(RoleEntry {
                    name: name.clone(),
                    state: RoleState::Active,
                    disabled_at: None,
                    created_at: now,
                });
                diff.roles_created.push(name.clone());
            }
        }
    }
    for name in &v.retire_roles {
        if let Some(r) = t
            .roles
            .iter_mut()
            .find(|r| &r.name == name && r.state == RoleState::Active)
        {
            r.state = RoleState::Disabled;
            r.disabled_at = Some(now);
            diff.roles_retired.push((name.clone(), count(name)));
        }
    }
}

/// A gate-only app client holds no secret (contract §6.5): removes any it still has.
/// Returns whether there was one.
fn drop_secrets(e: &mut ClientEntry) -> bool {
    let had = e.secret_hash.is_some() || e.prev_secret_hash.is_some();
    e.secret_hash = None;
    e.prev_secret_hash = None;
    e.prev_valid_until = None;
    e.secret_rotated_at = None;
    e.secrets_invalidated = false;
    had
}

/// Clients of `base` with `enrolment` that `target` no longer has, or has without it.
fn enrolment_ended(base: &RealmConfig, target: &RealmConfig) -> Vec<ClientId> {
    base.clients
        .iter()
        .filter(|c| c.enrolment.is_some())
        .filter(|c| {
            !target
                .clients
                .iter()
                .any(|n| n.client_id == c.client_id && n.enrolment.is_some())
        })
        .map(|c| c.client_id)
        .collect()
}

/// Returns the clients whose secrets were removed (see [`ApplyPlan::secrets_removed`]).
fn clients_part(
    v: &ValidatedApply,
    base: &RealmConfig,
    t: &mut RealmConfig,
    diff: &mut Diff,
) -> Result<Vec<ClientId>, NbmError> {
    let mut secrets_removed = Vec::new();
    for id in &v.remove_clients {
        if let Some(pos) = t.clients.iter().position(|c| &c.client_id == id) {
            let gone = t.clients.remove(pos);
            if let Some(label) = gone.label {
                diff.clients_removed.push((label, *id));
            }
        }
    }
    t.gate_routes
        .retain(|r| !v.remove_clients.contains(&r.client_id));
    for c in &v.clients {
        let id = match t
            .clients
            .iter()
            .find(|e| e.label.as_ref() == Some(&c.label))
        {
            Some(e) => e.client_id,
            None => {
                let id = new_client_id()?;
                t.clients.push(ClientEntry {
                    client_id: id,
                    label: Some(c.label.clone()),
                    kind: ClientKind::App,
                    secret_hash: None,
                    prev_secret_hash: None,
                    prev_valid_until: None,
                    secret_rotated_at: None,
                    secrets_invalidated: false,
                    redirect_uris: Vec::new(),
                    post_logout_redirect_uris: Vec::new(),
                    allowed_roles: Vec::new(),
                    enrolment: None,
                });
                diff.clients_created.push((c.label.clone(), id));
                id
            }
        };
        if let Some(e) = t.clients.iter_mut().find(|e| e.client_id == id) {
            // Stored sorted and de-duplicated, so a reordered list is not a change.
            e.redirect_uris = sorted(&c.redirect_uris.0);
            e.post_logout_redirect_uris = sorted(&c.post_logout_redirect_uris.0);
            e.allowed_roles = sorted(&c.allowed_roles);
            e.enrolment = c.enrolment.as_ref().map(|x| EnrolmentCfg {
                roles: sorted(&x.roles.0),
                name_hint: x.name_hint,
            });
            if e.redirect_uris.is_empty() && drop_secrets(e) {
                secrets_removed.push(id);
            }
        }
        t.gate_routes.retain(|r| r.client_id != id);
        t.gate_routes
            .extend(c.gate_routes.0.iter().map(|r| GateRouteEntry {
                host: r.host.clone(),
                route_id: r.route_id.clone(),
                client_id: id,
                roles: sorted(&r.roles),
            }));
    }
    t.gate_routes
        .sort_by(|a, b| (&a.host, &a.route_id).cmp(&(&b.host, &b.route_id)));
    let callbacks = gate_callbacks(&t.gate_routes)?;
    for g in t.clients.iter_mut().filter(|c| c.kind == ClientKind::Gate) {
        g.redirect_uris.clone_from(&callbacks);
    }
    for c in &v.clients {
        let (Some(old), Some(new)) = (
            base.clients
                .iter()
                .find(|e| e.label.as_ref() == Some(&c.label)),
            t.clients
                .iter()
                .find(|e| e.label.as_ref() == Some(&c.label)),
        ) else {
            continue;
        };
        let fields = changed_client_fields(base, t, old, new);
        if !fields.is_empty() {
            diff.clients_updated
                .push((c.label.clone(), new.client_id, fields));
        }
    }
    Ok(secrets_removed)
}

fn sorted<T: Ord + Clone>(v: &[T]) -> Vec<T> {
    let set: BTreeSet<&T> = v.iter().collect();
    set.into_iter().cloned().collect()
}

/// Gives `client` a new secret and returns it. The old one stays valid for
/// [`PREVIOUS_SECRET_SECS`] when `keep_previous`; a secret invalidated by a restore never
/// comes back as the previous one.
///
/// # Errors
/// `internal` when the OS can't provide randomness.
pub(crate) fn rotate_secret(
    client: &mut ClientEntry,
    now: u64,
    keep_previous: bool,
) -> Result<ClientSecret, NbmError> {
    let (secret, hash) = ClientSecret::generate()?;
    let replaced = client.secret_hash.replace(hash);
    let previous = replaced.filter(|_| keep_previous && !client.secrets_invalidated);
    client.prev_valid_until = previous
        .as_ref()
        .map(|_| now.saturating_add(PREVIOUS_SECRET_SECS));
    client.prev_secret_hash = previous;
    client.secret_rotated_at = Some(now);
    client.secrets_invalidated = false;
    Ok(secret)
}

fn mint(t: &mut RealmConfig, label: &Label, now: u64) -> Result<Minted, NbmError> {
    let client = t
        .clients
        .iter_mut()
        .find(|c| c.label.as_ref() == Some(label))
        .ok_or_else(|| {
            NbmError::new(
                nbm_types::ErrorCode::Internal,
                Some("/args/mint_for".into()),
                "mint_for passed validation but names no client in the target configuration.",
                "Report this as a bug.",
            )
        })?;
    let secret = rotate_secret(client, now, true)?;
    Ok(Minted {
        label: label.clone(),
        client_id: client.client_id,
        secret,
    })
}

/// Builds the target configuration. `created` is true for a new realm, whose `base` is the
/// skeleton configuration (gate client, defaults, revision 0). `counts` are the role
/// assignment counts read from the store, for the diff only.
///
/// # Errors
/// `internal` when the OS can't provide randomness, or a derived URI is invalid.
pub fn plan_apply(
    v: &ValidatedApply,
    base: &RealmConfig,
    created: bool,
    now: u64,
    counts: &BTreeMap<String, u64>,
) -> Result<ApplyPlan, NbmError> {
    let mut t = base.clone();
    let mut diff = Diff::default();
    realm_part(v, &mut t, &mut diff);
    roles_part(v, &mut t, &mut diff, now, counts);
    let secrets_removed = clients_part(v, base, &mut t, &mut diff)?;
    // Removing a secret is a change to commit even when the spec is otherwise unchanged.
    let revision_bumped =
        created || spec_view(base) != spec_view(&t) || !secrets_removed.is_empty();
    if created {
        t.realm.revision = 1;
        diff.realm.clear();
    } else if revision_bumped {
        t.realm.revision = base.realm.revision.saturating_add(1);
    }
    let minted = v
        .mint_for
        .as_ref()
        .map(|l| mint(&mut t, l, now))
        .transpose()?;
    let enrolment_ended = enrolment_ended(base, &t);
    Ok(ApplyPlan {
        target: t,
        diff,
        minted,
        removed_clients: v.remove_clients.clone(),
        secrets_removed,
        enrolment_ended,
        revision_bumped,
        warnings: v.warnings.clone(),
    })
}

/// The skeleton a new realm's plan starts from: defaults, the gate client, no keys yet.
///
/// # Errors
/// `internal` when the OS can't provide randomness.
pub fn skeleton(
    v: &ValidatedApply,
    realm_id: nbm_types::RealmId,
    now: u64,
) -> Result<RealmConfig, NbmError> {
    let mut c = skeleton_for(
        realm_id,
        v.slug.clone(),
        v.auth_host.clone(),
        v.display_name.clone(),
        now,
    )?;
    if let Some(s) = v.session {
        (c.realm.idle_seconds, c.realm.absolute_seconds) = (s.idle_seconds, s.absolute_seconds);
    }
    Ok(c)
}

/// A skeleton with the default session lengths (also finalise's `requires_apply` base).
///
/// # Errors
/// `internal` when the OS can't provide randomness.
pub(crate) fn skeleton_for(
    realm_id: nbm_types::RealmId,
    slug: nbm_types::RealmSlug,
    auth_host: nbm_types::Host,
    display_name: String,
    created_at: u64,
) -> Result<RealmConfig, NbmError> {
    Ok(RealmConfig {
        realm: nbm_store::RealmSettings {
            realm_id,
            issuer: format!("https://{auth_host}/r/{slug}"),
            slug,
            auth_host,
            display_name,
            idle_seconds: DEFAULT_IDLE,
            absolute_seconds: DEFAULT_ABSOLUTE,
            brand: Brand::default(),
            revision: 0,
            created_at,
            limits: None,
        },
        roles: Vec::new(),
        clients: vec![ClientEntry {
            client_id: new_client_id()?,
            label: None,
            kind: ClientKind::Gate,
            secret_hash: None,
            prev_secret_hash: None,
            prev_valid_until: None,
            secret_rotated_at: None,
            secrets_invalidated: false,
            redirect_uris: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            allowed_roles: Vec::new(),
            enrolment: None,
        }],
        gate_routes: Vec::new(),
        keys: Vec::new(),
    })
}
