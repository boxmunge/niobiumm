//! `health` (contract §6.16). It never refuses: whatever can't be checked is reported as
//! `null` or as a warning.
use super::read::inspect_all;
use super::signer_ops::key_list;
use crate::ctx::Ctx;
use crate::keys::{key_info, ROTATE_AFTER_SECS};
use crate::paths::Paths;
use crate::state::{Inspection, RealmState};
use crate::timefmt::{rfc3339, rfc3339_u64};
use nbm_proto::SignerRequest;
use nbm_store::{KeyState, RealmConfig, STORE_SCHEMA};
use nbm_types::{NbmError, RealmId};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn warning(code: &str, message: impl Into<String>) -> Value {
    json!({"code": code, "message": message.into()})
}

/// The signer's ping answer.
struct Ping {
    throttled: bool,
    realms: BTreeSet<String>,
    audit_counts_only: bool,
}

fn parse_ping(v: &Value) -> Option<Ping> {
    let realms = v
        .get("throttled_realms")?
        .as_array()?
        .iter()
        .map(|r| r.as_str().map(str::to_owned))
        .collect::<Option<_>>()?;
    Some(Ping {
        throttled: v.get("throttled")?.as_bool()?,
        realms,
        audit_counts_only: v.get("audit_counts_only")?.as_bool()?,
    })
}

/// `ok` / `throttled` / `unreachable`, the realms the signer is throttling, and the
/// instance warning for a signer audit that counts rather than records each signature.
async fn signer_status(ctx: &Ctx) -> (&'static str, BTreeSet<String>, Option<Value>) {
    let reply = match ctx.signer.call(SignerRequest::Ping {}).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("admin: health: the signer is unreachable: {e}");
            return ("unreachable", BTreeSet::new(), None);
        }
    };
    match parse_ping(&reply) {
        Some(p) => (
            if p.throttled { "throttled" } else { "ok" },
            p.realms,
            p.audit_counts_only.then(audit_warning),
        ),
        None => {
            eprintln!("admin: health: the signer's ping answer is malformed: {reply}");
            ("unreachable", BTreeSet::new(), None)
        }
    }
}

fn audit_warning() -> Value {
    warning(
        "signer_audit_counts_only",
        "The signer audit holds its full 7 days of records, so it now counts signatures per realm, key and kind instead of recording each one. Signing continues. Per-signature records resume as the oldest records pass 7 days; check which realm signs so much.",
    )
}

/// Whether the non-retired public keys in the configuration are the signer's keys.
/// `None` when the signer can't say.
pub(crate) async fn keys_consistent(ctx: &Ctx, id: RealmId, cfg: &RealmConfig) -> Option<bool> {
    let held = key_list(ctx, id)
        .await
        .map_err(|e| eprintln!("admin: health: key.list for {id} failed: {e}"))
        .ok()?;
    let configured: BTreeSet<String> = cfg
        .keys
        .iter()
        .filter(|k| k.state != KeyState::Retired)
        .map(|k| k.kid.clone())
        .collect();
    Some(held == configured)
}

/// A refusal stays in `journal_refused` for 24 hours of admin's clock.
const REFUSED_WINDOW_SECS: i64 = 86_400;

fn realm_warnings(
    id: &RealmId,
    f: &Inspection,
    throttled: bool,
    now: i64,
    starting: bool,
) -> Vec<Value> {
    let mut w = Vec::new();
    if f.journal
        .as_ref()
        .and_then(|j| j.last_refused_at)
        .is_some_and(|at| now.saturating_sub(at) < REFUSED_WINDOW_SECS)
    {
        w.push(warning(
            "journal_refused",
            "Staged journal events were refused in the last 24 hours; they were discarded and recorded.",
        ));
    }
    if f.tampered {
        w.push(warning(
            "store_schema_tampered",
            "The realm's store failed its checks (a damaged store, or a -wal that doesn't belong to it; restore.finalise names which), so the realm is awaiting finalise.",
        ));
    }
    match (&f.unsettled, f.unreadable) {
        (Some(why), true) => w.push(warning(
            "store_unreadable",
            format!(
                "Admin has not been able to read the realm's store for over {} s, so the realm reports starting and its ops are refused for a retry. It returns to its usual state by itself once a read succeeds; check the store file and its disk: {why}",
                crate::wal_verdict::UNSETTLED_LIMIT.as_secs()
            ),
        )),
        (Some(why), false) => w.push(warning(
            "store_unsettled",
            format!(
                "Admin could not read the realm's store for now, so the realm reports starting and its ops are refused for a retry until a read succeeds: {why}"
            ),
        )),
        (None, _) if f.late => w.push(warning(
            "store_not_read_in_time",
            format!("The realm's store was not read within the {} s this report spends on stores, so the realm shows as starting in this report only; this says nothing about the store, and its ops are not affected.{}", super::read::REPORT_BUDGET.as_secs(), if f.intent == crate::state::Intent::Unchecked { " Its intent record was not read in time either, so this report does not show whether an operation is open." } else { "" }),
        )),
        (None, _) => {}
    }
    // Start-up migrates the stores: one below the schema before then has not failed.
    if f.state == RealmState::StoreNotMigrated && !starting {
        w.push(migration_failed(id, f));
    }
    match &f.intent {
        crate::state::Intent::None | crate::state::Intent::Unchecked => {}
        crate::state::Intent::Open(op) => w.push(warning(
            "intent_open",
            format!("An interrupted {op} is being resumed."),
        )),
        crate::state::Intent::Unreadable { why, fix } => w.push(warning(
            "intent_unreadable",
            format!("Admin's record of an operation in progress can't be read, so whether one is open is unknown: front refuses sign-ins, sessions and token grants in this realm, and admin can't finish the operation, until it can be read ({why}). {fix}"),
        )),
    }
    if throttled {
        w.push(warning(
            "signer_throttled",
            "The signer is rate-limiting signing for this realm.",
        ));
    }
    if f.stats
        .as_ref()
        .is_some_and(|s| s.realm_admins_signable == 0)
    {
        w.push(warning(
            "no_signable_admin",
            "No active realm admin has a passkey, so nobody can administer this realm from its admin page.",
        ));
    }
    let quota = f
        .config
        .as_ref()
        .map(|c| crate::quota::quota_bytes(&c.realm.effective_limits()));
    if let Some(q) = f
        .journal_bytes
        .zip(quota)
        .and_then(|(b, q)| quota_warning(b, q))
    {
        w.push(q);
    }
    w.extend(
        f.stats
            .as_ref()
            .and_then(|s| export_limit_warning(s.store_bytes)),
    );
    if !f.missing_assets.is_empty() {
        w.push(warning(
            "brand_asset_missing",
            format!(
                "The brand names {} image(s) that are not stored; pages render without them.",
                f.missing_assets.len()
            ),
        ));
    }
    w
}

/// `journal_near_quota` from three quarters of the quota, `journal_over_quota` past it.
fn quota_warning(bytes: u64, quota: u64) -> Option<Value> {
    use crate::quota::{standing, Standing};
    match standing(bytes, quota) {
        Standing::Under => None,
        Standing::Near => Some(warning(
            "journal_near_quota",
            format!("The realm journal holds {bytes} bytes of its {quota}-byte quota. Past the quota, changes that grant access are paused. Raise journal_quota_mib with realm.apply if the growth is expected."),
        )),
        Standing::Over => Some(warning(
            "journal_over_quota",
            format!("The realm journal holds {bytes} bytes, over its {quota}-byte quota: changes that grant access (sign-ups, new passkeys, role grants) are paused. Changes that remove access still work. Raise journal_quota_mib with realm.apply; grants resume at once."),
        )),
    }
}

/// `store_near_export_limit` from three quarters of the size `export.snapshot` copies up to.
fn export_limit_warning(bytes: u64) -> Option<Value> {
    const CAP: u64 = nbm_store::snapshot::STORE_CAP_BYTES;
    const NEAR: u64 = CAP / 4 * 3;
    let cap = CAP;
    (bytes >= NEAR).then(|| warning(
        "store_near_export_limit",
        format!("The realm's store holds {bytes} bytes; export.snapshot copies a store of at most {cap} bytes and refuses a larger one with store_too_large. The audit history is what grows: plan a backup of the data volume as a whole for this realm."),
    ))
}

/// The migration that has not run: the one to the version after the store's own.
fn migration_failed(id: &RealmId, f: &Inspection) -> Value {
    let to = f
        .meta
        .as_ref()
        .map_or(0, |m| m.store_schema)
        .saturating_add(1);
    let name = nbm_store::compiled_migrations()
        .iter()
        .find(|m| m.to == to)
        .map_or("unknown", |m| m.name);
    warning(
        "migration_failed",
        format!(
            "The migration of realm {id} to store schema {to} ({name}) failed. The store is unchanged and the realm is not ready; admin retries at every start."
        ),
    )
}

fn unknown_stores(paths: &Paths, known: &BTreeSet<String>) -> Vec<Value> {
    let found = crate::stray_stores::scan(paths, known);
    let mut out: Vec<Value> = found
        .names
        .iter()
        .map(|n| {
            warning(
                "unknown_store",
                format!(
                    "The file {n} in the data directory belongs to no known realm and is ignored."
                ),
            )
        })
        .collect();
    if found.more > 0 || found.incomplete {
        let counted = if found.incomplete { "at least " } else { "" };
        out.push(warning(
            "unknown_store",
            format!(
                "{counted}{} more files in the data directory belong to no known realm and are ignored; only the first {} are named.",
                found.more,
                found.names.len()
            ),
        ));
    }
    out
}

/// An instance warning `realm_start_up_failed` for each realm set aside at start-up (as
/// admin holds it) that is no longer live, that is, not among the realms `health` (and
/// `realm.list`) reports. A live one carries the warning in its own realm warnings only, so
/// each realm set aside is reported exactly once.
fn aside_not_live(aside: &crate::set_aside::Aside, live: &BTreeSet<String>) -> Vec<Value> {
    aside
        .iter()
        .filter(|(id, _)| !live.contains(&id.to_string()))
        .map(|(id, held)| crate::set_aside::not_live_warning(id, held))
        .collect()
}

/// The `intent_open` warning of a realm whose interrupted operation waits for an explicit
/// call says why, and what to do, instead of "being resumed".
fn parked_text(warnings: &mut [Value], why: &NbmError) {
    for w in warnings.iter_mut().filter(|w| w["code"] == "intent_open") {
        w["message"] = Value::String(format!(
            "An interrupted operation waits and is not retried automatically: {} {}",
            why.message, why.fix
        ));
    }
}

/// `journal_space_low` while the journal or witness filesystem is under the floor, or when its
/// free space can't be measured (admin then pauses grants as if it were low).
fn space_warning(free: std::io::Result<u64>, reserve_held: bool, floor: u64) -> Option<Value> {
    const REMEDY: &str = "Free space on that filesystem or grow it; grants resume within seconds once it is above the floor.";
    let message = match free {
        Ok(free) if free >= floor => return None,
        Ok(free) => format!(
            "{free} bytes are free for the journal, under the {floor}-byte floor: changes that grant access are paused in every realm; changes that remove access still work{}; under {} bytes, staged events and scheduled key rotations wait. {REMEDY}",
            if reserve_held { "" } else { " (the space reserve has been released for them)" },
            crate::space::FLUSH_STOP_BYTES
        ),
        Err(e) => format!(
            "Free space for the journal could not be measured ({e}): changes that grant access are paused in every realm until it can be. Check that the journal and witness directories are mounted and readable by admin."
        ),
    };
    Some(warning("journal_space_low", message))
}

pub async fn health(ctx: &Ctx) -> Value {
    let (signer, throttled, audit) = signer_status(ctx).await;
    // Taken before the reads: a read made while start-up work runs may predate it.
    let starting = ctx.starting.is_on();
    let found = inspect_all(ctx, starting).await;
    let now = ctx.clock.now();
    let known: BTreeSet<String> = found.iter().map(|(id, _, _)| id.to_string()).collect();
    // One read of the realms admin holds aside for both the realm and the instance warnings.
    let aside = ctx.starting.aside();
    let stale = crate::registry::stale(&ctx.paths);
    let mut realms = Vec::new();
    for (id, entry, f) in &found {
        let keys = f.config.as_ref().and_then(|c| key_info(c).ok());
        // With the signer down, asking per realm would only repeat the reconnect wait.
        let consistent = match (&f.config, signer) {
            (Some(cfg), "ok" | "throttled") => keys_consistent(ctx, *id, cfg).await,
            _ => None,
        };
        let due = keys
            .as_ref()
            .and_then(|k| rfc3339_u64(k.active_since.saturating_add(ROTATE_AFTER_SECS)).ok());
        let mut warnings =
            realm_warnings(id, f, throttled.contains(&id.to_string()), now, starting);
        if let Some(why) = ctx.parked.why(id) {
            parked_text(&mut warnings, &why);
        }
        warnings.extend(ctx.exports.warning(id));
        warnings.extend(
            aside
                .get(id)
                .map(|h| crate::set_aside::warning(&h.step, h.retry, stale.as_deref())),
        );
        realms.push(json!({
            "realm": entry.slug, "realm_id": id,
            "state": crate::startup::shown(&ctx.starting, id, starting, f.state),
            "store_schema": f.meta.as_ref().map(|m| m.store_schema),
            "active_kid": keys.as_ref().map(|k| k.active_kid.clone()),
            "journal_last_seq": f.journal.as_ref().map_or(0, |j| j.head.seq),
            "journal_last_at": f.journal.as_ref().and_then(|j| j.last_at)
                .and_then(|at| rfc3339(at).ok()),
            "journal_pending": f.stats.as_ref().map(|s| s.outbox_pending),
            "journal_head_ok": f.journal_head_ok,
            "keys_consistent": consistent,
            "warnings": warnings,
            "key_rotation_due_at": due,
        }));
    }
    let paths = ctx.paths.clone();
    let (journal_writable, mut unknown) = ctx
        .pool
        .run(move || {
            let writable = std::fs::OpenOptions::new()
                .append(true)
                .open(paths.instance_journal())
                .is_ok();
            let mut warnings = unknown_stores(&paths, &known);
            warnings.extend(aside_not_live(&aside, &known));
            warnings.extend(crate::run_files::warning(&paths.admin_dir()));
            warnings.extend(space_warning(
                crate::space::free(&paths),
                crate::space::reserve_path(&paths).exists(),
                crate::space::FLOOR_BYTES,
            ));
            (writable, warnings)
        })
        .await;
    unknown.extend(audit);
    if starting {
        unknown.push(crate::startup::warning(ctx.starting.failed().as_deref()));
    }
    json!({
        "version": env!("CARGO_PKG_VERSION"), "contract": 2, "store_schema": STORE_SCHEMA,
        "signer": signer, "journal_writable": journal_writable,
        "warnings": unknown, "realms": realms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::unwrap_used)]
    fn a_late_realm_whose_record_was_not_read_says_so_and_claims_no_intent() {
        let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
        let f = Inspection {
            late: true,
            intent: crate::state::Intent::Unchecked,
            ..Inspection::unread(RealmState::Starting)
        };
        let w = realm_warnings(&id, &f, false, 0, false);
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(w[0]["code"], "store_not_read_in_time");
        assert!(w[0]["message"]
            .as_str()
            .unwrap()
            .contains("intent record was not read in time"));
    }

    #[test]
    fn a_store_near_the_export_limit_is_warned_of_from_three_quarters() {
        let cap = nbm_store::snapshot::STORE_CAP_BYTES;
        assert!(export_limit_warning(cap / 4 * 3 - 1).is_none());
        let near = export_limit_warning(cap / 4 * 3).unwrap();
        assert_eq!(near["code"], "store_near_export_limit");
        let m = near["message"].as_str().unwrap();
        assert!(m.contains(&(cap / 4 * 3).to_string()) && m.contains(&cap.to_string()));
    }

    #[test]
    fn space_warning_under_the_floor_or_unmeasured() {
        assert!(space_warning(Ok(100), true, 100).is_none());
        let low = space_warning(Ok(99), false, 100).unwrap();
        assert_eq!(low["code"], "journal_space_low");
        assert!(low["message"]
            .as_str()
            .unwrap()
            .contains("reserve has been released"));
        assert!(low["message"]
            .as_str()
            .unwrap()
            .contains("scheduled key rotations wait"));
        let unknown = space_warning(Err(std::io::Error::other("x")), true, 100).unwrap();
        assert_eq!(unknown["code"], "journal_space_low");
    }

    #[test]
    fn ping_with_a_counting_audit_raises_the_instance_warning() {
        let p = json!({"throttled": false, "throttled_realms": [], "audit_counts_only": true});
        let parsed = parse_ping(&p).unwrap();
        assert!(!parsed.throttled && parsed.audit_counts_only);
        assert_eq!(audit_warning()["code"], "signer_audit_counts_only");
        // An answer without the field is malformed: signer and admin ship together.
        assert!(parse_ping(&json!({"throttled": false, "throttled_realms": []})).is_none());
    }

    #[test]
    fn only_a_set_aside_realm_that_is_not_live_is_an_instance_warning() {
        let id = |n: u8| RealmId::parse(&format!("rlm_01jf000000000000000000000{n}")).unwrap();
        let held = crate::set_aside::Held {
            step: "flush".into(),
            retry: false,
        };
        let aside = crate::set_aside::Aside::from([(id(1), held.clone()), (id(2), held)]);
        let live = BTreeSet::from([id(1).to_string()]);
        let w = aside_not_live(&aside, &live);
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(w[0]["code"], "realm_start_up_failed");
        assert_eq!(w[0]["realm_id"], id(2).to_string());
    }

    #[test]
    fn quota_warnings_name_the_band() {
        assert!(quota_warning(10, 100).is_none());
        assert_eq!(
            quota_warning(80, 100).map(|w| w["code"].clone()),
            Some(json!("journal_near_quota"))
        );
        assert_eq!(
            quota_warning(100, 100).map(|w| w["code"].clone()),
            Some(json!("journal_over_quota"))
        );
    }
}
