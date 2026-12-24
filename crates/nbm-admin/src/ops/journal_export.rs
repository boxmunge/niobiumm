//! `journal.export` (contract §6.18): every journal as a consistent prefix of
//! complete lines, each published without ever overwriting a file.
//!
//! Each realm is handled on its own. Every `ready` realm is flushed first, so its copy holds
//! its staged events; a realm that isn't ready, or whose flush fails, is reported and its
//! journal copied as it stands. A realm journal that can't be copied is reported in
//! `not_copied`. Only the export directory and the instance journal fail the whole call.
use super::NoArgs;
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::export_file::{discard, not_taken, publish, stage};
use crate::flush::{flush_locked, log_flush, Flush, Pace};
use crate::state::RealmState;
use crate::timefmt::stamp;
use nbm_journal::{export_journal, JournalError};
use nbm_store::witness::hex32;
use nbm_types::{ErrorCode, NbmError, RealmId};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

type Fields = Map<String, Value>;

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

/// One realm's flush as the result reports it: `flush`, plus `flush_message` unless `done`.
fn flush_fields(out: &Result<Flush, NbmError>) -> Fields {
    let (flush, message) = match out {
        Ok(Flush::Done) => ("done", None),
        Ok(Flush::NotReady(s)) => (
            "not_ready",
            Some(format!(
                "The realm is {}; its staged events were not flushed.",
                s.as_str()
            )),
        ),
        Ok(Flush::Refused) => (
            "not_ready",
            Some("The store failed its integrity check; the realm is awaiting finalise.".into()),
        ),
        Ok(Flush::IntentOpen) => (
            "not_ready",
            Some(
                "An interrupted operation is unfinished; its staged events were not flushed."
                    .into(),
            ),
        ),
        Ok(Flush::SpaceLow) => (
            "not_ready",
            Some(format!(
                "Free space for the journal is under {} bytes; its staged events wait in the store until there is room.",
                crate::space::FLUSH_STOP_BYTES
            )),
        ),
        Ok(Flush::SetAside) => (
            "not_ready",
            Some("The realm was set aside at start-up (start_up_failed); its staged events were not flushed.".into()),
        ),
        Err(e) => ("failed", Some(e.message.clone())),
    };
    let mut m = Fields::new();
    m.insert("flush".into(), json!(flush));
    if let Some(msg) = message {
        m.insert("flush_message".into(), json!(msg));
    }
    m
}

/// Flushes every `ready` realm, each under its own lock, whatever the others' state.
async fn flush_all(ctx: &Ctx) -> BTreeMap<RealmId, Fields> {
    let (live, instance_too_new) = ctx.realms.all();
    let mut outcomes = BTreeMap::new();
    for id in live.into_keys() {
        let out = if instance_too_new {
            // Every realm is `journal_too_new` (contract §9.1), so none is flushed.
            Ok(Flush::NotReady(RealmState::JournalTooNew))
        } else {
            let _realm = ctx.locks.lock(&id).await;
            flush_locked(ctx, id, Pace::AtOnce).await
        };
        outcomes.insert(id, flush_fields(&out));
        log_flush(id, out);
    }
    outcomes
}

/// A `not_copied` entry: the journal, why its copy failed, and its flush.
fn not_copied_entry(journal: String, e: &NbmError, flush: Fields) -> Value {
    let mut m = Fields::from_iter([
        ("journal".to_owned(), json!(journal)),
        ("message".to_owned(), json!(e.message)),
        ("fix".to_owned(), json!(e.fix)),
    ]);
    m.extend(flush);
    Value::Object(m)
}

pub async fn journal_export(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    parse_args::<NoArgs>(&req.args)?;
    let stamp = stamp(ctx.clock.now())?;
    let mut flushed = flush_all(ctx).await;
    let mut jobs = vec![("instance".to_owned(), None)];
    let mut ids = realm_journals(ctx)?;
    ids.sort();
    jobs.extend(ids.into_iter().map(|id| (id.to_string(), Some(id))));
    let (mut files, mut not_copied) = (Vec::new(), Vec::new());
    let mut published = Vec::<PathBuf>::new();
    for (label, id) in jobs {
        let flush = id.and_then(|id| flushed.remove(&id)).unwrap_or_default();
        match copy_one(ctx, &label, id, &stamp, &mut published).await {
            Ok(mut entry) => {
                entry.extend(flush);
                files.push(Value::Object(entry));
            }
            Err(Failed::Realm(e)) => {
                eprintln!(
                    "admin: the journal of {label} was not copied: {}",
                    e.message
                );
                not_copied.push(not_copied_entry(label, &e, flush));
            }
            Err(Failed::Export(e)) => {
                for p in published {
                    if let Err(r) = std::fs::remove_file(&p) {
                        eprintln!("admin: could not remove {}: {r}", p.display());
                    }
                }
                return Err(e);
            }
        }
    }
    // A realm in the realm table whose journal file is missing.
    for (id, flush) in flushed {
        let e = NbmError::new(
            ErrorCode::Internal,
            None,
            format!("Realm {id} has no journal file."),
            "Restore the realm's journal from the newest off-box copy.",
        );
        eprintln!("admin: the journal of {id} was not copied: {}", e.message);
        not_copied.push(not_copied_entry(id.to_string(), &e, flush));
    }
    Ok(json!({ "files": files, "not_copied": not_copied }))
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

/// Why one copy failed: its realm journal (reported; the export goes on), or the export
/// directory or the instance journal (the whole call fails).
enum Failed {
    Realm(NbmError),
    Export(NbmError),
}

/// Copies and publishes one journal under its realm's lock. Its path joins `published` once
/// it is at its final name, even when a later step of the publish fails.
async fn copy_one(
    ctx: &Ctx,
    label: &str,
    id: Option<RealmId>,
    stamp: &str,
    published: &mut Vec<PathBuf>,
) -> Result<Fields, Failed> {
    let _realm = match &id {
        Some(id) => Some(ctx.locks.lock(id).await),
        None => None,
    };
    let dir = ctx.paths.export_dir();
    let staged = stage(&dir, &format!("journal-{label}-{stamp}.jsonl"));
    not_taken(&staged).map_err(Failed::Export)?;
    let (name, tmp) = (staged.name.clone(), staged.tmp.clone());
    let copied = match id {
        Some(id) => {
            let (src, tmp) = (ctx.paths.realm_journal(&id), tmp.clone());
            ctx.pool.run(move || export_journal(&src, &tmp)).await
        }
        None => {
            let (table, src) = (ctx.realms.clone(), ctx.paths.instance_journal());
            let tmp = tmp.clone();
            ctx.pool
                .run(move || table.export_instance(&src, &tmp))
                .await
        }
    };
    let done = match copied {
        Ok(done) => done,
        Err(e) => {
            ctx.pool.run(move || discard(&staged)).await;
            // Writing the copy is the export directory's part; reading the journal is the realm's.
            let export_side = matches!(&e, JournalError::Io { path, .. } if *path == tmp);
            let e = journal_err(e);
            return Err(if id.is_none() || export_side {
                Failed::Export(e)
            } else {
                Failed::Realm(e)
            });
        }
    };
    if let Err(f) = ctx.pool.run(move || publish(&staged)).await {
        if f.linked {
            published.push(dir.join(&name));
        }
        return Err(Failed::Export(f.error));
    }
    published.push(dir.join(&name));
    Ok(Fields::from_iter([
        ("file".to_owned(), json!(name)),
        ("journal".to_owned(), json!(label)),
        ("last_seq".to_owned(), json!(done.head.seq)),
        ("last_hash".to_owned(), json!(hex32(&done.head.hash))),
        ("sha256".to_owned(), json!(hex32(&done.sha256))),
        ("bytes".to_owned(), json!(done.bytes)),
    ]))
}
