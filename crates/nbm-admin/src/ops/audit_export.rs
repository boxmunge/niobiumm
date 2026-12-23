//! `audit.export` (contract §6.19): a realm's audit chain as JSON lines,
//! every row verified on the way out. A read: it takes no lock (contract §6.1). A broken
//! chain writes no file and refuses, naming the record; `after_seq` steps past it.
use super::apply::refuse_state;
use super::export_snapshot::{conflict, integrity, store_err};
use super::read::{inspect_realm, resolve};
use crate::ctx::Ctx;
use crate::envelope::parse_args;
use crate::export_file::{discard, not_taken, publish, stage};
use crate::state::RealmState;
use crate::timefmt::{rfc3339, stamp};
use nbm_store::audit::{export_after, ChainBreak, ExportRange, StoredAudit};
use nbm_store::witness::hex32;
use nbm_store::{open_store, OpenMode, StoreError};
use nbm_types::{canonical_json, ErrorCode, NbmError, RealmId, RealmSlug};
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs::File;
use std::io::{BufWriter, Write};

/// The most records one call exports (contract §6.19).
pub(crate) const AUDIT_EXPORT_MAX: u32 = 100_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
    after_seq: Option<u64>,
}

/// One record as the export prints it.
fn line(r: &StoredAudit) -> Result<Value, NbmError> {
    let e = &r.entry;
    Ok(json!({
        "seq": r.seq, "at": rfc3339(e.at)?,
        "actor": {"kind": e.actor_kind, "id": e.actor_id},
        "event": e.event, "target": e.target, "source_ip": e.source_ip,
        "request_id": e.request_id, "details": e.details,
        "prev_hash": hex32(&r.prev_hash), "hash": hex32(&r.hash),
    }))
}

fn io(path: &std::path::Path, e: &std::io::Error) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!("cannot write {}: {e}", path.display()),
        "Check the export directory is mounted and writable by admin.",
    )
}

/// What one pass found: the range written, or the first record that failed verification.
enum Pass {
    Written(ExportRange),
    Broken(ChainBreak),
}

/// Writes the verified records to `s.tmp`, creating it with the first record.
fn write_pass(
    paths: &crate::paths::Paths,
    id: &RealmId,
    slug: &str,
    after: i64,
    tmp: &std::path::Path,
) -> Result<Pass, NbmError> {
    let path = paths.store(id);
    if !path.exists() {
        return Err(conflict(
            format!("Realm {slug} has no store to back up."),
            "Put back a snapshot and run restore.finalise first.",
        ));
    }
    let store = open_store(&path, id, OpenMode::Admin).map_err(store_err(slug))?;
    let mut out: Option<BufWriter<File>> = None;
    let mut unprintable = None;
    let mut each = |r: &StoredAudit| -> Result<(), StoreError> {
        let v = line(r).map_err(|_| {
            // Side channel: the callback must return a StoreError, but an unprintable time is a
            // chain break to report, not a store failure. The sentinel `Tampered` only stops the
            // read; its value is discarded and `unprintable` is checked first below.
            unprintable = Some(ChainBreak {
                seq: r.seq,
                reason: "its time is out of range",
            });
            StoreError::Tampered("an audit time is out of range".into())
        })?;
        let w = match &mut out {
            Some(w) => w,
            None => out.insert(BufWriter::new(
                File::options()
                    .write(true)
                    .create_new(true)
                    .open(tmp)
                    .map_err(|e| StoreError::Refused(io(tmp, &e)))?,
            )),
        };
        w.write_all(&canonical_json(&v))
            .and_then(|()| w.write_all(b"\n"))
            .map_err(|e| StoreError::Refused(io(tmp, &e)))
    };
    let run = store.read_tx(|tx| export_after(tx, after, AUDIT_EXPORT_MAX, &mut each));
    if let Some(b) = unprintable {
        return Ok(Pass::Broken(b));
    }
    match run.map_err(store_err(slug))? {
        Err(b) => Ok(Pass::Broken(b)),
        Ok(range) => {
            if let Some(w) = out {
                let f = w.into_inner().map_err(|e| io(tmp, e.error()))?;
                f.sync_all().map_err(|e| io(tmp, &e))?;
            }
            Ok(Pass::Written(range))
        }
    }
}

pub async fn audit_export(ctx: &Ctx, args: &Value) -> Result<Value, NbmError> {
    let a: Args = parse_args(args)?;
    let after = i64::try_from(a.after_seq.unwrap_or(0)).map_err(|_| {
        NbmError::new(
            ErrorCode::InvalidValue,
            Some("/args/after_seq".into()),
            "`after_seq` is larger than any audit sequence number.",
            "Send the seq of the last record you hold, or 0 to start from the first.",
        )
    })?;
    let slug = a.realm.as_str().to_owned();
    let (id, _, too_new) = resolve(ctx, &a.realm)?;
    let found = inspect_realm(ctx, id, too_new).await;
    match found.state {
        RealmState::StoreTooNew
        | RealmState::StoreNotMigrated
        | RealmState::JournalTooNew
        | RealmState::Starting => return Err(refuse_state(found.state)),
        RealmState::Ready | RealmState::AwaitingFinalise => {}
    }
    if found.tampered {
        return Err(integrity(&slug));
    }
    let staged = stage(
        &ctx.paths.export_dir(),
        &format!("audit-{id}-{}.jsonl", stamp(ctx.clock.now())?),
    );
    not_taken(&staged)?;
    let (paths, job_slug) = (ctx.paths.clone(), slug.clone());
    let tmp = staged.tmp.clone();
    let pass = ctx
        .pool
        .run(move || write_pass(&paths, &id, &job_slug, after, &tmp))
        .await;
    let range = match pass {
        Ok(Pass::Written(r)) => r,
        Ok(Pass::Broken(b)) => {
            ctx.pool.run(move || discard(&staged)).await;
            eprintln!(
                "admin: audit record {} of {id} breaks the chain ({})",
                b.seq, b.reason
            );
            return Err(NbmError::new(
                ErrorCode::Conflict,
                Some("/args/after_seq".into()),
                format!(
                    "Audit record {} of realm {slug} fails verification ({}), so nothing was exported.",
                    b.seq, b.reason
                ),
                format!(
                    "Keep what was exported before it as evidence, then run audit.export with after_seq {} to continue past it.",
                    b.seq
                ),
            ));
        }
        Err(e) => {
            ctx.pool.run(move || discard(&staged)).await;
            return Err(e);
        }
    };
    let (Some(first), Some(last)) = (range.first_seq, range.last_seq) else {
        return Ok(json!({
            "file": null, "first_seq": null, "last_seq": null, "records": 0, "more": false,
        }));
    };
    let file = staged.name.clone();
    ctx.pool.run(move || publish(&staged)).await?;
    Ok(json!({
        "file": file, "first_seq": first, "last_seq": last,
        "records": range.records, "more": range.more,
    }))
}
