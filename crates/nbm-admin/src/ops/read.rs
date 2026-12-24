//! `ping`, `realm.list` and the realm lookup shared by the read ops.
use crate::ctx::{Ctx, Lookup};
use crate::state::{for_report, inspect, Inspection, RealmState};
use nbm_journal::RealmEntry;
use nbm_types::{ErrorCode, NbmError, RealmId, RealmSlug};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::time::Instant;

pub fn ping() -> Value {
    json!({"pong": true})
}

/// Reads one realm on the store pool.
pub async fn inspect_realm(ctx: &Ctx, id: RealmId, instance_too_new: bool) -> Inspection {
    let paths = ctx.paths.clone();
    let now = ctx.clock.now();
    ctx.pool
        .run_read(move || inspect(&paths, &id, instance_too_new, now))
        .await
}

/// How long one report (`health`, `realm.list`, `realm.status`) spends on the realms' stores
/// together, so it answers within 8 s whatever holds a store.
pub const REPORT_BUDGET: Duration = Duration::from_secs(6);

/// When a report starting now must be done with the stores.
pub fn report_end() -> Instant {
    let now = Instant::now();
    now.checked_add(REPORT_BUDGET).unwrap_or(now)
}

/// What a report reads of one realm by `end`: nothing while start-up work runs (`starting`,
/// taken before the read), so that work is the only thing on the stores then, and nothing
/// of a realm set aside, which admin no longer opens. A realm not read by `end` reads as
/// `starting` and `late` (see [`starting_reason`]); the read itself stops then too, and
/// keeps its read slot until it has.
pub async fn report_realm(
    ctx: &Ctx,
    id: RealmId,
    too_new: bool,
    starting: bool,
    end: Instant,
) -> Inspection {
    if starting || ctx.starting.set_aside(&id).is_some() {
        return Inspection::unread(RealmState::Starting);
    }
    let (paths, now, until) = (ctx.paths.clone(), ctx.clock.now(), end.into_std());
    let read = ctx
        .pool
        .run_read(move || for_report(until, || inspect(&paths, &id, too_new, now)));
    let left = end.saturating_duration_since(Instant::now());
    match tokio::time::timeout(left, read).await {
        Ok(Some(found)) => found,
        _ => Inspection {
            late: true,
            ..Inspection::unread(RealmState::Starting)
        },
    }
}

/// Why a report shows a realm as `starting`: `admin`'s start-up work runs, its store was not
/// read within the report's time, or the store could not be read for now.
pub fn starting_reason(shown: &str, starting: bool, f: &Inspection) -> Option<&'static str> {
    match (shown, starting) {
        ("starting", true) => Some("admin_starting"),
        ("starting", false) if f.late => Some("store_not_read_in_time"),
        ("starting", false) => Some("store_unsettled"),
        _ => None,
    }
}

/// Every realm with its report inspection ([`report_realm`]), sorted by slug, all read
/// within [`REPORT_BUDGET`]. Each realm gets an even share of the time still left, so a
/// slow store early in the order can't leave the later realms unread.
pub async fn inspect_all(ctx: &Ctx, starting: bool) -> Vec<(RealmId, RealmEntry, Inspection)> {
    let (realms, too_new) = ctx.realms.all();
    let mut rows: Vec<_> = realms.into_iter().collect();
    rows.sort_by(|a, b| a.1.slug.cmp(&b.1.slug));
    let (end, mut left) = (report_end(), u32::try_from(rows.len()).unwrap_or(u32::MAX));
    let mut out = Vec::with_capacity(rows.len());
    for (id, entry) in rows {
        let now = Instant::now();
        let share = end.saturating_duration_since(now).checked_div(left);
        left = left.saturating_sub(1);
        let until = share.and_then(|s| now.checked_add(s)).unwrap_or(end);
        let found = report_realm(ctx, id, too_new, starting, until).await;
        out.push((id, entry, found));
    }
    out
}

/// Resolves `args.realm` to a live realm.
///
/// # Errors
/// `realm_tombstoned` or `realm_not_found`, both at `/args/realm`.
pub fn resolve(ctx: &Ctx, slug: &RealmSlug) -> Result<(RealmId, RealmEntry, bool), NbmError> {
    match ctx.realms.by_slug(slug) {
        (Lookup::Found(id, entry), too_new) => Ok((id, entry, too_new)),
        (Lookup::Tombstoned, _) => Err(NbmError::new(
            ErrorCode::RealmTombstoned,
            Some("/args/realm".into()),
            format!("The realm `{slug}` was retired and its name can never be used again."),
            "Choose a different realm name.",
        )),
        (Lookup::Unknown, _) => Err(NbmError::new(
            ErrorCode::RealmNotFound,
            Some("/args/realm".into()),
            format!("There is no realm named `{slug}`."),
            "Check the name with realm.list, or create the realm with realm.apply.",
        )),
    }
}

pub async fn realm_list(ctx: &Ctx) -> Result<Value, NbmError> {
    let starting = ctx.starting.is_on();
    let mut rows = Vec::new();
    for (id, entry, found) in inspect_all(ctx, starting).await {
        let shown = crate::startup::shown(&ctx.starting, &id, starting, found.state);
        rows.push(json!({
            "realm_id": id,
            "realm": entry.slug,
            "auth_host": entry.auth_host,
            "display_name": found.config.as_ref().map(|c| c.realm.display_name.clone()),
            "state": shown,
            "starting_reason": starting_reason(shown, starting, &found),
            "revision": found.config.as_ref().map(|c| c.realm.revision),
            "clients": found.config.as_ref()
                .map(|c| c.clients.iter().filter(|c| c.kind == nbm_store::ClientKind::App).count()),
            "users_active": found.stats.as_ref().map(|s| s.users_active),
        }));
    }
    Ok(json!({"realms": rows}))
}
