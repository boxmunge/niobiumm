#![allow(
    dead_code,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! Restores for the `restore.finalise` tests: a live root copied to a fresh one with a store
//! file put in place of the realm's store, then a signer and admin started on the copy.
use super::apply::{live, ok, Live};
use super::crash::copy_root;
use super::{rid, Admin, Env};
use nbm_journal::{reanchor, Actor, Anchor, JournalFile};
use nbm_proto::SignerClient;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How the restored root's signer runs.
pub enum Signer {
    Plain,
    /// On its own runtime, so [`Restored::kill_signer`] can stop it.
    Killable,
}

pub struct Restored {
    pub env: Env,
    pub admin: Admin,
    _signer: SignerClient,
    signer_rt: Option<tokio::runtime::Runtime>,
}

impl Restored {
    /// Stops a `Killable` signer and every connection it holds; a no-op otherwise.
    pub fn kill_signer(&mut self) {
        if let Some(rt) = self.signer_rt.take() {
            rt.shutdown_background();
        }
    }
}

impl Drop for Restored {
    fn drop(&mut self) {
        // A runtime can't be dropped inside the test's runtime.
        self.kill_signer();
    }
}

/// Copies `live`'s data tree to a fresh root, puts `snapshot` in place of `id`'s store (its
/// `-wal`/`-shm` removed), runs `edit`, then starts the signer and admin on the copy.
pub async fn restore(
    live: &Env,
    id: &str,
    snapshot: &Path,
    signer: Signer,
    edit: impl FnOnce(&Env),
) -> Restored {
    let env = Env::new();
    copy_root(live, &env);
    let store = env.store_path(id);
    for ext in ["sqlite-wal", "sqlite-shm"] {
        match std::fs::remove_file(store.with_extension(ext)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => panic!("remove {ext}: {e}"),
            _ => {}
        }
    }
    std::fs::copy(snapshot, &store).unwrap();
    edit(&env);
    let (client, signer_rt) = match signer {
        Signer::Plain => (env.start_signer().await, None),
        Signer::Killable => {
            let (c, rt) = env.start_killable_signer().await;
            (c, Some(rt))
        }
    };
    let admin = env.start_admin(Duration::from_secs(30)).await;
    Restored {
        env,
        admin,
        _signer: client,
        signer_rt,
    }
}

pub fn export_path(env: &Env, file: &str) -> PathBuf {
    env.lib(&format!("export/{file}"))
}

pub async fn finalise(admin: &Admin, args: Value) -> Value {
    admin.call("restore.finalise", args).await
}

/// Every file of realm `id` (store, journal and superseded files, witness, configuration,
/// keys) as `{path: sha256}`, for "nothing changed" assertions. Bytes, not rows, so it also
/// covers a store too damaged to read; `-shm` and an empty `-wal` are left out.
pub fn root_digest(env: &Env, id: &str) -> Value {
    let mut out = Map::new();
    let keys = format!("keys/{id}");
    for dir in ["data/realms", "journal", "witness", "config", keys.as_str()] {
        let entries = match std::fs::read_dir(env.lib(dir)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            read => read.unwrap(),
        };
        for e in entries {
            let e = e.unwrap();
            let name = e.file_name().to_string_lossy().into_owned();
            if !e.file_type().unwrap().is_file() || !(dir == keys || name.starts_with(id)) {
                continue;
            }
            if name.ends_with("-shm") {
                continue;
            }
            // SQLite removes a `-wal` when its last connection closes: gone is the same as empty.
            let bytes = match std::fs::read(e.path()) {
                Err(err)
                    if name.ends_with("-wal") && err.kind() == std::io::ErrorKind::NotFound =>
                {
                    Vec::new()
                }
                read => read.unwrap(),
            };
            if !(name.ends_with("-wal") && bytes.is_empty()) {
                out.insert(
                    format!("{dir}/{name}"),
                    json!(super::hex(&Sha256::digest(&bytes))),
                );
            }
        }
    }
    Value::Object(out)
}

/// The realm id of `shop` created on `l` from `shop_spec`.
pub async fn shop(l: &Live) -> String {
    l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// `export.snapshot` of `realm` on `l`; returns the copy's path.
pub async fn snapshot(l: &Live, realm: &str) -> PathBuf {
    let r = ok(
        "export.snapshot",
        &l.admin
            .call("export.snapshot", json!({"realm": realm}))
            .await,
    );
    export_path(&l.env, r["file"].as_str().unwrap())
}

/// A raw copy of `id`'s live store file (its WAL folded in): no attested head, the live
/// generation. The live journal must advance afterwards, or the copy reads as live.
pub fn raw_copy(l: &Live, id: &str) -> PathBuf {
    let src = l.env.store_path(id);
    let dst = l.env.root.join("raw.sqlite");
    std::fs::copy(&src, &dst).unwrap();
    let wal = src.with_extension("sqlite-wal");
    if wal.exists() {
        std::fs::copy(&wal, dst.with_extension("sqlite-wal")).unwrap();
    }
    // Closing the only connection checkpoints the WAL into the file and removes it.
    rusqlite::Connection::open(&dst)
        .unwrap()
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    dst
}

/// Re-anchors `id`'s journal on `env` (stamp fixed) and points the witness head at the new
/// `journal.started` line; returns the superseded file's path.
pub fn reanchor_on(env: &Env, id: &str) -> PathBuf {
    let realm_id = rid(id);
    let dir = env.lib("journal");
    let old = JournalFile::verify_chain(&env.journal_path(id)).unwrap();
    let at = JournalFile::summarise(&env.journal_path(id))
        .unwrap()
        .last_at
        .unwrap();
    let stamp = "20251220T000000Z";
    let a = Anchor::plan(&realm_id, Some(old), stamp, at, Actor::System.to_value()).unwrap();
    let head = reanchor(&dir, &realm_id, &a).unwrap();
    nbm_journal::write_head(&env.lib("witness"), &realm_id, head).unwrap();
    dir.join(nbm_journal::history::superseded_name(&realm_id, stamp))
}

/// The restore cases that are a journal gap (spec §11 test 23).
#[derive(Clone, Copy, Debug)]
pub enum Gap {
    /// (a) A rebuilt box: the journal and the witness files are gone.
    RebuiltBox,
    /// (b) A raw copy of the live store file: no attested head.
    RawCopy,
    /// (c) A raw copy whose attested head is forged from the witness head.
    ForgedAttested,
    /// (d) A snapshot whose attested head is in a superseded file.
    Superseded,
    /// (d) with the superseded file lost.
    LostSuperseded,
}

/// A live root with `shop`, and `shop` restored on a copy as `kind`. Returns the live root
/// (kept running), the restore and the realm id.
pub async fn gap_case(kind: Gap) -> (Live, Restored, String) {
    let l = live().await;
    let id = shop(&l).await;
    let witness = |e: &Env, ext: &str| e.lib(&format!("witness/{id}.{ext}"));
    let store = match kind {
        Gap::RawCopy | Gap::ForgedAttested => {
            let raw = raw_copy(&l, &id);
            if matches!(kind, Gap::ForgedAttested) {
                let w = nbm_journal::read_head(&l.env.lib("witness"), &rid(&id))
                    .unwrap()
                    .unwrap();
                rusqlite::Connection::open(&raw)
                    .unwrap()
                    .execute(
                        "UPDATE meta SET attested_head_seq = ?1, attested_head_hash = ?2",
                        rusqlite::params![i64::try_from(w.seq).unwrap(), w.hash.to_vec()],
                    )
                    .unwrap();
            }
            // The live journal moves on, so the copy is behind the witness.
            snapshot(&l, "shop").await;
            raw
        }
        _ => snapshot(&l, "shop").await,
    };
    let r = restore(&l.env, &id, &store, Signer::Plain, |e| match kind {
        Gap::RebuiltBox => {
            for p in [e.journal_path(&id), witness(e, "head"), witness(e, "gen")] {
                std::fs::remove_file(p).unwrap();
            }
        }
        Gap::Superseded => {
            reanchor_on(e, &id);
        }
        Gap::LostSuperseded => std::fs::remove_file(reanchor_on(e, &id)).unwrap(),
        Gap::RawCopy | Gap::ForgedAttested => {}
    })
    .await;
    (l, r, id)
}
