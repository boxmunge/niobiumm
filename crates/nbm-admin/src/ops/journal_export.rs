//! `journal.export` (contract §6.18): every journal as a consistent prefix of
//! complete lines, each published without ever overwriting a file.
//!
//! The staged events of each live realm are flushed first, so the copies hold them. A realm
//! that cannot flush is logged and exported as it stands.
use super::NoArgs;
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::export_file::{discard, not_taken, publish, stage};
use crate::flush::{flush_classified, log_flush};
use crate::timefmt::stamp;
use nbm_journal::{export_journal, JournalError};
use nbm_store::witness::hex32;
use nbm_types::{ErrorCode, NbmError, RealmId};
use serde_json::{json, Value};
use std::path::PathBuf;

/// A `Corrupt` last line is the operator's to restore; anything else maps as usual.
fn journal_err(e: JournalError) -> NbmError {
    match e {
        JournalError::Corrupt { path, .. } => NbmError::new(
            ErrorCode::Conflict,
            None,
            format!(
                "The journal {} ends in a line with no readable seq and hash.",
                path.file_name().unwrap_or_default().to_string_lossy()
            ),
            "Restore the journal from the newest off-box copy.",
        ),
        other => other.into(),
    }
}

pub async fn journal_export(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    parse_args::<NoArgs>(&req.args)?;
    let stamp = stamp(ctx.clock.now())?;
    let (live, too_new) = ctx.realms.all();
    if !too_new {
        for id in live.keys() {
            let _realm = ctx.locks.lock(id).await;
            match flush_classified(ctx, *id).await {
                // A journal the flush can't read is reported by its copy, as `conflict`.
                Err(f) if !f.journal_unreadable => return Err(f.error),
                done => log_flush(*id, done.map_err(|f| f.error)),
            }
        }
    }
    let mut jobs = vec![("instance".to_owned(), None)];
    let mut ids = realm_journals(ctx)?;
    ids.sort();
    jobs.extend(ids.into_iter().map(|id| (id.to_string(), Some(id))));
    let (mut files, mut published) = (Vec::new(), Vec::<PathBuf>::new());
    for (label, id) in jobs {
        match copy_one(ctx, &label, id, &stamp, &mut published).await {
            Ok(entry) => files.push(entry),
            Err(e) => {
                for p in published {
                    if let Err(r) = std::fs::remove_file(&p) {
                        eprintln!("admin: could not remove {}: {r}", p.display());
                    }
                }
                return Err(e);
            }
        }
    }
    Ok(json!({ "files": files }))
}

/// The realm journals on disk, tombstoned realms included; other names are skipped.
fn realm_journals(ctx: &Ctx) -> Result<Vec<RealmId>, NbmError> {
    let dir = ctx.paths.journal_dir();
    let fail = |e: std::io::Error| {
        NbmError::new(
            ErrorCode::Internal,
            None,
            format!("cannot list {}: {e}", dir.display()),
            "Check the journal directory's permissions, then retry.",
        )
    };
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(&dir).map_err(fail)? {
        let name = entry.map_err(fail)?.file_name();
        let name = name.to_string_lossy();
        if let Some(id) = name
            .strip_suffix(".jsonl")
            .and_then(|s| RealmId::parse(s).ok())
        {
            ids.push(id);
        }
    }
    Ok(ids)
}

/// Copies and publishes one journal under its realm's lock. Its path joins `published` once
/// it is at its final name, even when a later step of the publish fails.
async fn copy_one(
    ctx: &Ctx,
    label: &str,
    id: Option<RealmId>,
    stamp: &str,
    published: &mut Vec<PathBuf>,
) -> Result<Value, NbmError> {
    let _realm = match &id {
        Some(id) => Some(ctx.locks.lock(id).await),
        None => None,
    };
    let dir = ctx.paths.export_dir();
    let staged = stage(&dir, &format!("journal-{label}-{stamp}.jsonl"));
    not_taken(&staged)?;
    let (name, tmp) = (staged.name.clone(), staged.tmp.clone());
    let copied = match id {
        Some(id) => {
            let src = ctx.paths.realm_journal(&id);
            ctx.pool.run(move || export_journal(&src, &tmp)).await
        }
        None => {
            let (table, src) = (ctx.realms.clone(), ctx.paths.instance_journal());
            ctx.pool
                .run(move || table.export_instance(&src, &tmp))
                .await
        }
    };
    let done = match copied {
        Ok(done) => done,
        Err(e) => {
            ctx.pool.run(move || discard(&staged)).await;
            return Err(journal_err(e));
        }
    };
    if let Err(f) = ctx.pool.run(move || publish(&staged)).await {
        if f.linked {
            published.push(dir.join(&name));
        }
        return Err(f.error);
    }
    published.push(dir.join(&name));
    Ok(json!({
        "file": name, "journal": label, "last_seq": done.head.seq,
        "last_hash": hex32(&done.head.hash), "sha256": hex32(&done.sha256), "bytes": done.bytes,
    }))
}
