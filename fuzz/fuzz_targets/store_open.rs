#![no_main]
//! The defensive store open (spec §18.3, store open): a mutated store
//! file is opened as `admin` opens it, then read as `admin` reads it next (meta, the outbox,
//! and each staged row). Byte 0 is the mode: 0 patches a copy of a pristine store (bytes 1-4 a
//! little-endian truncation length (0 keeps it whole), then 5-byte `(u32 LE offset, value)` records); 1 takes the
//! rest as the whole file.
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use nbm_fuzz::{fixture_realm, fixture_realm_id, reset_scratch, timed, write_scratch};
use nbm_journal::StagedEvent;
use nbm_store::{create_store, meta, open_store, outbox, OpenMode, StoreError};

const STAGED: [&[u8]; 2] = [
    br#"{"claimed_actor":{"id":"01jf0000000000000000000010","kind":"user"},"claimed_at":1700000100,"event":"user.created","subject":{"user_id":"01jf0000000000000000000010"}}"#,
    br#"{"claimed_actor":{"kind":"system"},"claimed_at":1700000100,"event":"role.assigned","subject":{"role":"member","user_id":"01jf0000000000000000000010"}}"#,
];

fn fixture<T, E: std::fmt::Debug>(what: &str, r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("fixture: {what}: {e:?}"))
}

/// A fresh store for the fixture realm with two staged rows, read into memory once.
fn pristine() -> &'static [u8] {
    static DB: OnceLock<Vec<u8>> = OnceLock::new();
    DB.get_or_init(|| {
        let dir = fixture(
            "pristine dir",
            tempfile::Builder::new()
                .prefix("nbm-fuzz-pristine-")
                .tempdir(),
        );
        let id = fixture_realm_id();
        let p = dir.path().join(format!("{id}.db"));
        fixture("create_store", create_store(&p, id, [0u8; 32]));
        let mut s = fixture("open pristine", open_store(&p, id, OpenMode::Admin));
        for row in STAGED {
            fixture("parse staged row", StagedEvent::parse(row));
            fixture("stage", s.write_tx(|tx| outbox::stage(tx, row).map(|_| ())));
        }
        drop(s);
        fixture("read pristine", std::fs::read(&p))
    })
}

/// The file the input describes.
fn file(data: &[u8]) -> Option<Vec<u8>> {
    let (&mode, rest) = data.split_first()?;
    match mode {
        0 => {
            let base = pristine();
            let (len, patches) = rest.split_at_checked(4)?;
            // 0 keeps the whole file; an empty file is mode 1's.
            let len = usize::try_from(u32::from_le_bytes(len.try_into().ok()?)).ok()?;
            let keep = if len == 0 {
                base.len()
            } else {
                len % (base.len() + 1)
            };
            let mut f = base[..keep].to_vec();
            for p in patches.chunks_exact(5) {
                if f.is_empty() {
                    break;
                }
                let off = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
                let i = usize::try_from(off).ok()? % f.len();
                f[i] = p[4];
            }
            Some(f)
        }
        1 => Some(rest.to_vec()),
        _ => None,
    }
}

fn check_err(e: &StoreError, name: &str) {
    match e {
        // Classified outcomes: the caller names the realm (state.rs::read_store).
        StoreError::Tampered(_) | StoreError::TooNew(_) | StoreError::NotWal(_) => {}
        StoreError::SymlinkedPath(_) | StoreError::Io { .. } | StoreError::Sqlite { .. } => {
            assert!(
                e.to_string().contains(name),
                "error does not name {name}: {e}"
            );
        }
        other => panic!("unexpected store error: {other:?}"),
    }
}

fuzz_target!(
    init: {
        fixture_realm();
        pristine();
    },
    |data: &[u8]| {
        let Some(bytes) = file(data) else { return };
        // Also clears any -wal/-shm the last input left behind.
        reset_scratch();
        let id = fixture_realm_id();
        let name = format!("{id}.db");
        let path = write_scratch(&name, &bytes);
        timed(|| {
            let store = match open_store(&path, id, OpenMode::Admin) {
                Ok(s) => s,
                Err(e) => return check_err(&e, &name),
            };
            let read = store.read_tx(|tx| {
                let m = meta::get(tx)?;
                Ok((m, outbox::read(tx, 64)?))
            });
            match read {
                Ok((m, rows)) => {
                    assert_eq!(m.realm_id, id.to_string(), "a store of another realm opened");
                    for (_, row) in rows {
                        let _ = StagedEvent::parse(&row);
                    }
                }
                Err(e) => check_err(&e, &name),
            }
        });
    }
);
