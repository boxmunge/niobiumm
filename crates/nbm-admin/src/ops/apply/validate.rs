//! Every rule of contract §6.5 and §6.21 that the argument types can't express, checked
//! against the state as it would be after the apply (spec §10 step 1).
use super::args::{ApplyArgs, ClientArgs, SessionArgs};
use crate::registry::Claims;
use nbm_store::limits::Limits;
use nbm_store::{ClientKind, RealmConfig, RoleState};
use nbm_types::{
    pointer_push, text_rule, Brand, ClientId, ErrorCode, Host, Label, NbmError, RealmSlug,
    RoleName, RouteId, Sha256Hex, Warning,
};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_CLIENTS: usize = 32;
pub const MAX_ROUTES: usize = 256;
pub const MAX_ROLES: usize = 64;
pub const MIN_SESSION: u64 = 3_600;
pub const MAX_SESSION: u64 = 7_776_000;
pub const DEFAULT_IDLE: u64 = 864_000;
pub const DEFAULT_ABSOLUTE: u64 = 2_592_000;

const SPEC: &str = "/args/spec";

/// A request that passed every rule, normalised (NFC text, de-duplicated lists).
#[derive(Debug, Clone)]
pub struct ValidatedApply {
    pub slug: RealmSlug,
    pub auth_host: Host,
    pub display_name: String,
    pub session: Option<SessionArgs>,
    /// `Some` when `spec.brand` was given: it replaces the stored brand.
    pub brand: Option<Brand>,
    pub roles: Vec<RoleName>,
    pub clients: Vec<ClientArgs>,
    pub remove_clients: Vec<ClientId>,
    pub retire_roles: Vec<RoleName>,
    pub mint_for: Option<Label>,
    /// `Some` when `spec.limits` was given: it replaces the stored block.
    pub limits: Option<Limits>,
    pub warnings: Vec<Warning>,
}

fn at(path: &[&str]) -> String {
    path.iter()
        .fold(SPEC.to_owned(), |p, k| pointer_push(&p, k))
}

fn conflict(field: String, message: String, fix: &str) -> NbmError {
    NbmError::new(ErrorCode::Conflict, Some(field), message, fix)
}

fn cap(field: &str, message: String) -> NbmError {
    NbmError::new(
        ErrorCode::CapExceeded,
        Some(field.to_owned()),
        message,
        "Remove entries first; the caps are in contract section 6.5.",
    )
}

fn dedup<T: Ord + Clone>(v: &[T]) -> Vec<T> {
    let mut seen = BTreeSet::new();
    v.iter()
        .filter(|x| seen.insert((*x).clone()))
        .cloned()
        .collect()
}

fn check_session(s: SessionArgs) -> Result<(), NbmError> {
    let ok = (MIN_SESSION..=MAX_SESSION).contains(&s.idle_seconds)
        && (MIN_SESSION..=MAX_SESSION).contains(&s.absolute_seconds)
        && s.idle_seconds <= s.absolute_seconds;
    if ok {
        return Ok(());
    }
    Err(NbmError::invalid(
        format!(
            "The session times must satisfy 3600 <= idle_seconds <= absolute_seconds <= 7776000; these are {} and {}.",
            s.idle_seconds, s.absolute_seconds
        ),
        "Choose times within those bounds, with idle no longer than absolute.",
    )
    .at(at(&["session"])))
}

fn check_brand(raw: &serde_json::Value, stored: &BTreeSet<Sha256Hex>) -> Result<Brand, NbmError> {
    let brand = Brand::from_value(raw, &at(&["brand"]))?;
    let images = [
        ("logo", brand.logo.as_ref().map(|l| &l.sha256)),
        ("favicon", brand.favicon.as_ref().map(|f| &f.sha256)),
    ];
    for (member, hash) in images {
        if let Some(h) = hash.filter(|h| !stored.contains(*h)) {
            return Err(conflict(
                at(&["brand", member, "sha256"]),
                format!("The image {h} named by the brand's {member} isn't stored for this realm."),
                "Store the image with asset.put first.",
            ));
        }
    }
    Ok(brand)
}

/// The realm's roles after the apply: `(active, total)`.
fn roles_after(
    a: &ApplyArgs,
    current: Option<&RealmConfig>,
) -> Result<(BTreeSet<RoleName>, usize), NbmError> {
    let existing: BTreeMap<&RoleName, RoleState> = current
        .map(|c| c.roles.iter().map(|r| (&r.name, r.state)).collect())
        .unwrap_or_default();
    let listed: BTreeSet<&RoleName> = a.spec.roles.0.iter().collect();
    for (i, r) in a.spec.retire_roles.iter().enumerate() {
        let field = at(&["retire_roles", &i.to_string()]);
        if listed.contains(r) {
            return Err(conflict(
                field,
                format!("The role {r} is both listed in roles and retired."),
                "Either keep the role in roles or retire it, not both.",
            ));
        }
        if !existing.contains_key(r) {
            return Err(conflict(
                field,
                format!("There is no role named {r} to retire."),
                "Check the role name with realm.status.",
            ));
        }
    }
    let total = existing
        .len()
        .saturating_add(listed.iter().filter(|r| !existing.contains_key(*r)).count());
    if total > MAX_ROLES {
        return Err(cap(
            &at(&["roles"]),
            format!("The realm would have {total} roles, active and disabled together; the cap is {MAX_ROLES}."),
        ));
    }
    let retire: BTreeSet<&RoleName> = a.spec.retire_roles.iter().collect();
    let active = existing
        .iter()
        .filter(|(n, s)| **s == RoleState::Active && !retire.contains(*n))
        .map(|(n, _)| (*n).clone())
        .chain(listed.into_iter().cloned())
        .collect();
    Ok((active, total))
}

/// One app client as it will be after the apply, and where its fields came from.
struct After<'a> {
    label: &'a Label,
    allowed: &'a [RoleName],
    /// `Some(index)` when listed in `spec.clients`.
    listed: Option<usize>,
}

fn clients_after<'a>(
    a: &'a ApplyArgs,
    current: Option<&'a RealmConfig>,
) -> Result<Vec<After<'a>>, NbmError> {
    let mut labels = BTreeSet::new();
    for (i, c) in a.spec.clients.0.iter().enumerate() {
        if !labels.insert(&c.label) {
            return Err(NbmError::invalid(
                format!("The label {} appears twice in clients.", c.label),
                "List each client once.",
            )
            .at(at(&["clients", &i.to_string(), "label"])));
        }
    }
    let apps: Vec<_> = current
        .map(|c| {
            c.clients
                .iter()
                .filter(|c| c.kind == ClientKind::App)
                .collect()
        })
        .unwrap_or_default();
    for (i, id) in a.spec.remove_clients.iter().enumerate() {
        let field = at(&["remove_clients", &i.to_string()]);
        let Some(found) = apps.iter().find(|c| &c.client_id == id) else {
            return Err(conflict(
                field,
                format!("There is no client {id} in this realm to remove."),
                "Check the client_id with realm.status.",
            ));
        };
        if found.label.as_ref().is_some_and(|l| labels.contains(l)) {
            return Err(conflict(
                field,
                format!("The client {id} is removed but its label is also listed in clients."),
                "Either list the client or remove it, not both.",
            ));
        }
    }
    let removed: BTreeSet<&ClientId> = a.spec.remove_clients.iter().collect();
    let mut out: Vec<After<'a>> = Vec::new();
    for c in apps.iter().filter(|c| !removed.contains(&c.client_id)) {
        let Some(label) = c.label.as_ref() else {
            continue;
        };
        if !labels.contains(label) {
            out.push(After {
                label,
                allowed: &c.allowed_roles,
                listed: None,
            });
        }
    }
    for (i, c) in a.spec.clients.0.iter().enumerate() {
        out.push(After {
            label: &c.label,
            allowed: &c.allowed_roles,
            listed: Some(i),
        });
    }
    if out.len() > MAX_CLIENTS {
        return Err(cap(
            &at(&["clients"]),
            format!("The realm would have {} clients; the cap is {MAX_CLIENTS}, not counting the gate client.", out.len()),
        ));
    }
    Ok(out)
}

fn check_roles_of_clients(
    a: &ApplyArgs,
    clients: &[After<'_>],
    active: &BTreeSet<RoleName>,
) -> Result<(), NbmError> {
    for (i, r) in a.spec.retire_roles.iter().enumerate() {
        if let Some(c) = clients.iter().find(|c| c.allowed.contains(r)) {
            return Err(conflict(
                at(&["retire_roles", &i.to_string()]),
                format!("The role {r} can't be retired: the client {} still allows it.", c.label),
                "Remove the role from that client's allowed_roles in the same apply, then retire it.",
            ));
        }
    }
    for c in clients {
        let Some(i) = c.listed else { continue };
        let ci = i.to_string();
        for (j, r) in c.allowed.iter().enumerate() {
            if !active.contains(r) {
                return Err(NbmError::invalid(
                    format!(
                        "The client {} allows the role {r}, which won't be active.",
                        c.label
                    ),
                    "Add the role to roles, or remove it from allowed_roles.",
                )
                .at(at(&["clients", &ci, "allowed_roles", &j.to_string()])));
            }
        }
    }
    Ok(())
}

fn check_routes(
    a: &ApplyArgs,
    current: Option<&RealmConfig>,
    clients: &[After<'_>],
    others: &Claims,
) -> Result<(), NbmError> {
    // Routes of clients that stay as they are.
    let kept_ids: BTreeSet<&ClientId> = current
        .map(|c| {
            c.clients
                .iter()
                .filter(|e| {
                    e.label
                        .as_ref()
                        .is_some_and(|l| clients.iter().any(|x| x.label == l && x.listed.is_none()))
                })
                .map(|e| &e.client_id)
                .collect()
        })
        .unwrap_or_default();
    let mut seen: BTreeMap<(&Host, &RouteId), Option<usize>> = current
        .map(|c| {
            c.gate_routes
                .iter()
                .filter(|r| kept_ids.contains(&r.client_id))
                .map(|r| ((&r.host, &r.route_id), None))
                .collect()
        })
        .unwrap_or_default();
    let mut total = seen.len();
    for (i, c) in a.spec.clients.0.iter().enumerate() {
        let ci = i.to_string();
        for (j, r) in c.gate_routes.0.iter().enumerate() {
            let rj = j.to_string();
            if let Some(why) = others.gate_host_refusal(&r.host, &a.spec.auth_host) {
                return Err(conflict(
                    at(&["clients", &ci, "gate_routes", &rj, "host"]),
                    why,
                    "Use a different host, or remove the routes from the other realm first.",
                ));
            }
            for (k, role) in r.roles.iter().enumerate() {
                if !c.allowed_roles.contains(role) {
                    return Err(NbmError::invalid(
                        format!("The route {} on {} requires the role {role}, which the client {} doesn't allow.", r.route_id, r.host, c.label),
                        "Add the role to the client's allowed_roles, or remove it from the route.",
                    )
                    .at(at(&["clients", &ci, "gate_routes", &rj, "roles", &k.to_string()])));
                }
            }
            let field = at(&["clients", &ci, "gate_routes", &rj]);
            match seen.insert((&r.host, &r.route_id), Some(i)) {
                None => total = total.saturating_add(1),
                Some(None) => {
                    return Err(conflict(
                        field,
                        format!(
                            "The route {} on {} already belongs to another client of this realm.",
                            r.route_id, r.host
                        ),
                        "Use a different route_id, or move the route in the same apply.",
                    ))
                }
                Some(Some(_)) => {
                    return Err(NbmError::invalid(
                        format!("The route {} on {} is listed twice.", r.route_id, r.host),
                        "Each (host, route_id) may appear once in the realm.",
                    )
                    .at(field))
                }
            }
        }
    }
    if total > MAX_ROUTES {
        return Err(cap(
            &at(&["clients"]),
            format!("The realm would have {total} gate routes; the cap is {MAX_ROUTES}."),
        ));
    }
    Ok(())
}

fn check_uris(a: &ApplyArgs) -> Result<(), NbmError> {
    for (i, c) in a.spec.clients.0.iter().enumerate() {
        for (member, list) in [
            ("redirect_uris", &c.redirect_uris.0),
            ("post_logout_redirect_uris", &c.post_logout_redirect_uris.0),
        ] {
            let mut seen = BTreeSet::new();
            for (j, u) in list.iter().enumerate() {
                if !seen.insert(u.as_str()) {
                    return Err(NbmError::invalid(
                        format!("The URI {u} appears twice in {member}."),
                        "List each URI once.",
                    )
                    .at(at(&[
                        "clients",
                        &i.to_string(),
                        member,
                        &j.to_string(),
                    ])));
                }
            }
        }
    }
    Ok(())
}

/// `enrolment` needs a redirect URI, and may grant only roles the same client may be given.
fn check_enrolment(a: &ApplyArgs) -> Result<(), NbmError> {
    for (i, c) in a.spec.clients.0.iter().enumerate() {
        let Some(e) = &c.enrolment else { continue };
        let ci = i.to_string();
        if c.redirect_uris.0.is_empty() {
            return Err(NbmError::invalid(
                "Only a client with a redirect URI can create enrolments.",
                "Add a redirect URI to the client, or remove its enrolment.",
            )
            .at(at(&["clients", &ci, "enrolment"])));
        }
        let mut seen = BTreeSet::new();
        for (j, role) in e.roles.0.iter().enumerate() {
            let field = at(&["clients", &ci, "enrolment", "roles", &j.to_string()]);
            if !seen.insert(role) {
                return Err(NbmError::invalid(
                    format!("The role {role} appears twice in enrolment.roles."),
                    "List each role once.",
                )
                .at(field));
            }
            if !c.allowed_roles.contains(role) {
                return Err(NbmError::invalid(
                    format!("The role {role} is not in this client's allowed_roles."),
                    "Add the role to the client's allowed_roles, or remove it from enrolment.roles.",
                )
                .at(field));
            }
        }
    }
    Ok(())
}

fn check_mint(a: &ApplyArgs, current: Option<&RealmConfig>) -> Result<(), NbmError> {
    let is_new =
        |l: &Label| !current.is_some_and(|c| c.clients.iter().any(|e| e.label.as_ref() == Some(l)));
    let field = "/args/mint_for".to_owned();
    if let Some(m) = &a.mint_for {
        let listed = a.spec.clients.0.iter().find(|c| &c.label == m);
        let existing = current.and_then(|c| {
            c.clients.iter().find(|e| {
                e.label.as_ref() == Some(m) && !a.spec.remove_clients.contains(&e.client_id)
            })
        });
        let redirects = match (listed, existing) {
            (Some(c), _) => c.redirect_uris.0.len(),
            (None, Some(e)) => e.redirect_uris.len(),
            (None, None) => {
                return Err(conflict(
                    field,
                    format!("There is no client labelled {m} to mint a secret for."),
                    "Name a client listed in spec.clients or already in the realm.",
                ))
            }
        };
        if redirects == 0 {
            return Err(conflict(
                field,
                format!("The client {m} has no redirect_uris: it is gate-only and has no secret."),
                "Mint only for a client with at least one redirect URI.",
            ));
        }
    }
    let unminted = a.spec.clients.0.iter().find(|c| {
        is_new(&c.label) && !c.redirect_uris.0.is_empty() && a.mint_for.as_ref() != Some(&c.label)
    });
    if let Some(c) = unminted {
        return Err(NbmError::new(
            ErrorCode::MissingField,
            Some(field),
            format!(
                "The new client {} has redirect URIs, so it needs a secret.",
                c.label
            ),
            format!(
                "Set mint_for to {}; a confidential client is never left without a secret.",
                c.label
            ),
        ));
    }
    Ok(())
}

/// Checks the request against the realm's current configuration (`None` when creating),
/// the gate hosts of every other realm, and the images stored for this realm.
///
/// # Errors
/// `invalid_value`, `missing_field`, `conflict` or `cap_exceeded` with a pointer into the
/// request.
pub fn validate_apply(
    a: &ApplyArgs,
    current: Option<&RealmConfig>,
    others: &Claims,
    stored_assets: &BTreeSet<Sha256Hex>,
) -> Result<ValidatedApply, NbmError> {
    if let Some(c) = current.filter(|c| c.realm.auth_host != a.spec.auth_host) {
        return Err(conflict(
            at(&["auth_host"]),
            format!(
                "The auth host of realm {} is {} and can't change; changing it would invalidate every passkey.",
                c.realm.slug, c.realm.auth_host
            ),
            "Send the realm's current auth host.",
        ));
    }
    if let Some(slug) = others.gate.get(&a.spec.auth_host) {
        return Err(conflict(
            at(&["auth_host"]),
            format!(
                "The host {} already has gate routes in realm {slug}; an auth host never carries gate routes.",
                a.spec.auth_host
            ),
            "Choose a different auth host.",
        ));
    }
    let display_name = text_rule(&a.spec.display_name, 1, 64, &at(&["display_name"]))?;
    if let Some(s) = a.spec.session {
        check_session(s)?;
    }
    let brand = a
        .spec
        .brand
        .as_ref()
        .map(|b| check_brand(b, stored_assets))
        .transpose()?;
    let (active, _) = roles_after(a, current)?;
    let clients = clients_after(a, current)?;
    check_roles_of_clients(a, &clients, &active)?;
    check_uris(a)?;
    check_enrolment(a)?;
    if let Some(l) = &a.spec.limits {
        l.check(&at(&["limits"]))?;
    }
    check_routes(a, current, &clients, others)?;
    check_mint(a, current)?;
    Ok(ValidatedApply {
        slug: a.realm.clone(),
        auth_host: a.spec.auth_host.clone(),
        display_name,
        session: a.spec.session,
        warnings: brand
            .as_ref()
            .map(Brand::contrast_warnings)
            .unwrap_or_default(),
        brand,
        roles: dedup(&a.spec.roles.0),
        clients: a.spec.clients.0.clone(),
        remove_clients: dedup(&a.spec.remove_clients),
        retire_roles: dedup(&a.spec.retire_roles),
        mint_for: a.mint_for.clone(),
        limits: a.spec.limits.clone(),
    })
}
