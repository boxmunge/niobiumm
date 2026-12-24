//! `realm.status` (contract §6.6).
use super::read::{report_realm, resolve, starting_reason};
use crate::ctx::Ctx;
use crate::envelope::parse_args;
use crate::keys::key_info;
use crate::state::{Inspection, RealmState};
use crate::timefmt::{rfc3339, rfc3339_u64};
use nbm_store::{ClientEntry, ClientKind, RealmConfig, RoleState};
use nbm_types::{NbmError, RealmSlug};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
}

fn opt_time(secs: Option<u64>) -> Result<Value, NbmError> {
    Ok(secs
        .map(rfc3339_u64)
        .transpose()?
        .map_or(Value::Null, Value::String))
}

fn client_json(cfg: &RealmConfig, c: &ClientEntry, now: i64) -> Result<Value, NbmError> {
    let routes: Vec<Value> = cfg
        .gate_routes
        .iter()
        .filter(|r| r.client_id == c.client_id)
        .map(|r| json!({"host": r.host, "route_id": r.route_id, "roles": r.roles}))
        .collect();
    let prev_valid = c
        .prev_secret_hash
        .as_ref()
        .and(c.prev_valid_until)
        .filter(|until| i64::try_from(*until).is_ok_and(|u| u > now));
    Ok(json!({
        "label": c.label, "client_id": c.client_id,
        "redirect_uris": c.redirect_uris,
        "post_logout_redirect_uris": c.post_logout_redirect_uris,
        "allowed_roles": c.allowed_roles,
        "gate_routes": routes,
        "has_secret": c.secret_hash.is_some(),
        "secret_rotated_at": opt_time(c.secret_rotated_at)?,
        "previous_secret_valid_until": opt_time(prev_valid)?,
    }))
}

fn config_part(f: &Inspection, cfg: &RealmConfig, now: i64) -> Result<Value, NbmError> {
    // The gate client is internal: status lists the app clients (contract §6.6).
    let clients = cfg
        .clients
        .iter()
        .filter(|c| c.kind == ClientKind::App)
        .map(|c| client_json(cfg, c, now))
        .collect::<Result<Vec<_>, _>>()?;
    let roles = f
        .stats
        .as_ref()
        .map(|s| {
            cfg.roles
                .iter()
                .map(|r| {
                    Ok(json!({
                        "name": r.name,
                        "state": if r.state == RoleState::Active { "active" } else { "disabled" },
                        "disabled_at": opt_time(r.disabled_at)?,
                        "assigned_users": s.role_assignments.get(r.name.as_str()).copied().unwrap_or(0),
                    }))
                })
                .collect::<Result<Vec<_>, NbmError>>()
        })
        .transpose()?;
    // A realm whose configuration lacks its keys is never `ready` (see `state::inspect`).
    let keys = match key_info(cfg) {
        Ok(k) => json!({"active_kid": k.active_kid, "next_kid": k.next_kid,
                        "active_since": rfc3339_u64(k.active_since)?}),
        Err(_) => Value::Null,
    };
    Ok(json!({
        "display_name": cfg.realm.display_name,
        "revision": cfg.realm.revision,
        "session": {"idle_seconds": cfg.realm.idle_seconds, "absolute_seconds": cfg.realm.absolute_seconds},
        "brand": cfg.realm.brand,
        "brand_assets_missing": f.missing_assets,
        "roles": roles,
        "clients": clients,
        "keys": keys,
        "created_at": rfc3339_u64(cfg.realm.created_at)?,
    }))
}

pub async fn realm_status(ctx: &Ctx, args: &Value) -> Result<Value, NbmError> {
    let Args { realm } = parse_args(args)?;
    let (id, entry, too_new) = resolve(ctx, &realm)?;
    // Taken before the read: a read made while start-up work runs may predate it.
    let starting = ctx.starting.is_on();
    let f = report_realm(ctx, id, too_new, starting, super::read::report_end()).await;
    let (now, shown) = (
        ctx.clock.now(),
        crate::startup::shown(&ctx.starting, &id, starting, f.state),
    );
    let issuer = f.config.as_ref().map_or_else(
        || format!("https://{}/r/{}", entry.auth_host, entry.slug),
        |c| c.realm.issuer.clone(),
    );
    let mut out = json!({
        "realm_id": id, "realm": entry.slug, "issuer": issuer, "auth_host": entry.auth_host,
        "state": shown, "starting_reason": starting_reason(shown, starting, &f),
        "display_name": null, "revision": null, "session": null, "brand": null,
        "brand_assets_missing": null, "roles": null, "clients": null, "keys": null,
        "created_at": null,
        "users": f.stats.as_ref().map(|s| json!({
            "active": s.users_active, "disabled": s.users_disabled, "invited": s.invited})),
        "realm_admins": f.stats.as_ref().map(|s| s.realm_admins),
        "realm_admins_signable": f.stats.as_ref().map(|s| s.realm_admins_signable),
        // An epoch from steps 6–7 alone isn't a finalise until the realm is ready.
        "finalised_at": f.meta.as_ref().filter(|_| f.state == RealmState::Ready)
            .and_then(|m| m.restore_epoch).map(rfc3339).transpose()?,
    });
    if let (Some(cfg), Some(dst)) = (&f.config, out.as_object_mut()) {
        if let Some(part) = config_part(&f, cfg, now)?.as_object() {
            dst.extend(part.clone());
        }
    }
    Ok(out)
}
