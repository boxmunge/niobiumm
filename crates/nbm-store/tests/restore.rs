#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod common;
use common::*;
use nbm_store::restore::{self, Effect};
use nbm_store::{open_store, OpenMode, Store, StoreError};
use nbm_testkit::seed::*;
use nbm_testkit::snapshot::StoreSnapshot;
use rusqlite::Transaction;

const A: &str = "01jf1000000000000000000001";
const B: &str = "01jf1000000000000000000002";
const GONE: &str = "01jf1000000000000000000009";
const EPOCH: i64 = 5000;

fn q<T: rusqlite::types::FromSql>(s: &mut Store, sql: &str) -> T {
    s.read_tx(|tx| Ok(tx.query_row(sql, [], |r| r.get(0)).unwrap()))
        .unwrap()
}

fn sql(s: &mut Store, sql: &str) {
    s.write_tx(|tx| {
        tx.execute_batch(sql).unwrap();
        Ok(())
    })
    .unwrap();
}

fn seeded() -> (tempfile_dir::Dir, std::path::PathBuf, Store) {
    let (d, path) = fresh();
    let mut s = admin(&path);
    sql(
        &mut s,
        &format!(
            "{}{}{}{}",
            member_sql(A, "Ann", false, 2, 10),
            member_sql(B, "Bob", false, 1, 10),
            holdings_sql(A, B),
            "INSERT INTO journal_outbox (event_json) VALUES (x'7b7d');\
             INSERT INTO refresh_tokens VALUES (x'3333333333333333333333333333333333333333333333333333333333333333', 'fam0', NULL, NULL, 1);\
             INSERT INTO deny_jti VALUES ('j1', 9999);\
             INSERT INTO rate_buckets VALUES (x'0101010101010101010101010101010101010101010101010101010101010101', 1, 1);"
        ),
    );
    (d, path, s)
}

#[test]
fn reset_runtime_clears_runtime_and_voids_invites() {
    let (_d, _p, mut s) = seeded();
    // An enrolment invite (client_id set), unconsumed.
    sql(
        &mut s,
        "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, created_by, created_at, \
         expires_at, client_id) VALUES ('inv_01jf7700000000000000000009', \
         x'9999999999999999999999999999999999999999999999999999999999999999', '[]', 0, 'app', 1, 9999, \
         'cl_01jf0000000000000000000000');",
    );
    for t in [
        "sessions",
        "refresh_tokens",
        "families",
        "codes",
        "gate_sessions",
        "ceremonies",
        "journal_outbox",
    ] {
        assert!(
            q::<i64>(&mut s, &format!("SELECT count(*) FROM {t}")) > 0,
            "{t} seeded"
        );
    }
    // Unended but expired at the epoch: not counted as live.
    sql(
        &mut s,
        &format!(
            "INSERT INTO sessions VALUES (x'{}', '01jf5500000000000000000077', '{A}', 1, 1, 100, 9999, 1, NULL, '[]', NULL, NULL);",
            "77".repeat(32)
        ),
    );
    let live = s.write_tx(|tx| restore::reset_runtime(tx, EPOCH)).unwrap();
    assert_eq!(live, 2);
    for t in [
        "sessions",
        "refresh_tokens",
        "families",
        "codes",
        "gate_sessions",
        "ceremonies",
        "journal_outbox",
    ] {
        assert_eq!(
            q::<i64>(&mut s, &format!("SELECT count(*) FROM {t}")),
            0,
            "{t}"
        );
    }
    let voided = |s: &mut Store, id: &str| -> Option<i64> {
        q(
            s,
            &format!("SELECT voided_at FROM invites WHERE invite_id = '{id}'"),
        )
    };
    assert_eq!(voided(&mut s, HOLD_PENDING_INVITE), Some(EPOCH));
    assert_eq!(voided(&mut s, HOLD_UNBOUND_INVITE), Some(EPOCH));
    assert_eq!(
        voided(&mut s, "inv_01jf7700000000000000000009"),
        Some(EPOCH)
    );
    assert_eq!(voided(&mut s, HOLD_CONSUMED_INVITE), None);
    assert_eq!(q::<i64>(&mut s, "SELECT count(*) FROM deny_jti"), 1);
    assert_eq!(q::<i64>(&mut s, "SELECT count(*) FROM rate_buckets"), 1);
    assert_eq!(q::<i64>(&mut s, "SELECT restore_epoch FROM meta"), EPOCH);
}

#[test]
fn reset_runtime_is_idempotent() {
    let (_d, path, mut s) = seeded();
    s.write_tx(|tx| restore::reset_runtime(tx, EPOCH)).unwrap();
    let before = StoreSnapshot::take(&path);
    assert_eq!(
        s.write_tx(|tx| restore::reset_runtime(tx, EPOCH)).unwrap(),
        0
    );
    before.assert_unchanged_except(&StoreSnapshot::take(&path), &[]);
}

fn cred_of(tx: &Transaction, user: &str) -> Vec<u8> {
    tx.query_row(
        "SELECT credential_id FROM credentials WHERE user_id = ?1 LIMIT 1",
        [user],
        |r| r.get(0),
    )
    .unwrap()
}

fn count(tx: &Transaction, sql: &str) -> i64 {
    tx.query_row(sql, [], |r| r.get(0)).unwrap()
}

#[test]
fn effects_apply_and_report_missing_subjects() {
    let (_d, path, mut s) = seeded();
    s.write_tx(|tx| {
        restore::mark_active(tx)?;
        assert!(restore::apply(
            tx,
            &Effect::SetActive {
                user: A,
                active: false
            },
            77
        )?);
        assert_eq!(restore::no_longer_active(tx)?, 1);
        assert_eq!(
            count(tx, "SELECT COUNT(*) FROM users WHERE state = 'active'"),
            1
        );
        assert_eq!(
            count(
                tx,
                "SELECT updated_at FROM users WHERE user_id = '01jf1000000000000000000001'"
            ),
            77
        );
        assert!(restore::apply(
            tx,
            &Effect::SetActive {
                user: A,
                active: true
            },
            78
        )?);
        assert_eq!(
            count(tx, "SELECT COUNT(*) FROM users WHERE state = 'active'"),
            2
        );

        assert!(restore::apply(
            tx,
            &Effect::Assign {
                user: A,
                role: "staff"
            },
            1
        )?);
        assert_eq!(count(tx, "SELECT count(*) FROM user_roles"), 1);
        assert!(restore::apply(
            tx,
            &Effect::Unassign {
                user: A,
                role: "staff"
            },
            1
        )?);
        assert_eq!(count(tx, "SELECT count(*) FROM user_roles"), 0);
        restore::apply(
            tx,
            &Effect::Assign {
                user: A,
                role: "staff",
            },
            1,
        )?;
        restore::apply(
            tx,
            &Effect::Assign {
                user: B,
                role: "staff",
            },
            1,
        )?;
        assert!(restore::apply(tx, &Effect::PurgeRole { role: "staff" }, 1)?);
        assert_eq!(count(tx, "SELECT count(*) FROM user_roles"), 0);

        assert!(restore::apply(
            tx,
            &Effect::SetRealmAdmin { user: A, on: true },
            79
        )?);
        assert_eq!(
            count(
                tx,
                "SELECT realm_admin FROM users WHERE user_id = '01jf1000000000000000000001'"
            ),
            1
        );

        assert_eq!(restore::credential_count(tx)?, 3);
        let c = cred_of(tx, A);
        assert!(credential_exists(tx, &c)?);
        assert!(restore::apply(
            tx,
            &Effect::DeleteCredential {
                user: A,
                credential_id: &c
            },
            1
        )?);
        assert_eq!(restore::credential_count(tx)?, 2);
        assert!(!credential_exists(tx, &c)?);
        assert!(restore::apply(
            tx,
            &Effect::DeleteCredentials { user: A },
            1
        )?);
        assert_eq!(restore::credential_count(tx)?, 1);
        assert!(restore::user_exists(tx, A)? && !restore::user_exists(tx, GONE)?);
        Ok(())
    })
    .unwrap();
    // Missing subjects: false, nothing written.
    let before = StoreSnapshot::take(&path);
    s.write_tx(|tx| {
        let c = cred_of(tx, B);
        for e in [
            Effect::SetActive {
                user: GONE,
                active: false,
            },
            Effect::DeleteCredentials { user: GONE },
            Effect::DeleteCredential {
                user: GONE,
                credential_id: &c,
            },
            Effect::DeleteCredential {
                user: B,
                credential_id: &[0xee; 4],
            },
            Effect::Assign {
                user: GONE,
                role: "staff",
            },
            Effect::Unassign {
                user: GONE,
                role: "staff",
            },
            Effect::SetRealmAdmin {
                user: GONE,
                on: true,
            },
        ] {
            assert!(!restore::apply(tx, &e, 9)?, "{e:?}");
        }
        Ok(())
    })
    .unwrap();
    before.assert_unchanged_except(&StoreSnapshot::take(&path), &[]);
}

#[test]
fn effects_are_idempotent() {
    let (_d, path, mut s) = seeded();
    sql(
        &mut s,
        &format!("INSERT INTO user_roles VALUES ('{B}', 'ops');"),
    );
    let cred: Vec<u8> = s.write_tx(|tx| Ok(cred_of(tx, A))).unwrap();
    let effects = [
        Effect::SetActive {
            user: A,
            active: false,
        },
        Effect::DeleteCredential {
            user: A,
            credential_id: &cred,
        },
        Effect::DeleteCredentials { user: B },
        Effect::Assign {
            user: A,
            role: "staff",
        },
        Effect::Unassign {
            user: B,
            role: "ops",
        },
        Effect::SetRealmAdmin { user: B, on: true },
        Effect::PurgeRole { role: "staff" },
    ];
    for e in &effects {
        s.write_tx(|tx| restore::apply(tx, e, 50)).unwrap();
        let once = StoreSnapshot::take(&path);
        s.write_tx(|tx| restore::apply(tx, e, 60)).unwrap();
        // A second application, even with a later `at`, leaves every row as it was.
        once.assert_unchanged_except(&StoreSnapshot::take(&path), &[]);
    }
}

#[test]
fn integrity_check_passes_clean_store() {
    let (_d, _p, s) = seeded();
    restore::integrity_check(&s, restore::INTEGRITY_LIMIT).unwrap();
}

/// Running out of time is the disk's pace, answered as `export_too_slow` with the store's
/// size and the time it ran, never as a damaged store or a statement limit.
#[test]
fn integrity_check_out_of_time_is_too_slow_not_damage() {
    let (_d, path) = fresh();
    let mut s = admin(&path);
    // Large enough that the check takes several milliseconds on any machine: the limit is
    // counted in whole milliseconds, so a store checked within one would finish in time.
    for i in 0..3000 {
        let id = format!("01jf20000000000000000{i:05}");
        sql(&mut s, &member_sql(&id, &"n".repeat(900), false, 1, 1));
    }
    let e = restore::integrity_check(&s, std::time::Duration::from_nanos(1)).unwrap_err();
    let StoreError::Refused(e) = e else {
        panic!("expected a refusal, got {e:?}")
    };
    assert_eq!(e.code, nbm_types::ErrorCode::ExportTooSlow, "{e:?}");
    assert!(e.message.contains(" bytes"), "{}", e.message);
    assert!(e.message.contains("does not mean the store is damaged"));
    restore::integrity_check(&s, restore::INTEGRITY_LIMIT).unwrap();
}

#[test]
fn integrity_check_finds_damaged_page() {
    use std::io::{Seek, SeekFrom, Write};
    let (_d, path) = fresh();
    let mut s = admin(&path);
    for i in 0..200 {
        sql(
            &mut s,
            &member_sql(
                &format!("01jf20000000000000000{i:05}"),
                "Member",
                false,
                1,
                1,
            ),
        );
    }
    s.checkpoint_truncate().unwrap();
    drop(s);
    // The last page of the file may be benign, so damage the last leaf page of `users`
    // (found through dbstat): its first 64 bytes are the page header and cell pointers.
    let (pageno, page): (i64, i64) = {
        let c = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        c.query_row(
            "SELECT max(pageno), (SELECT page_size FROM pragma_page_size) FROM dbstat \
             WHERE name = 'users' AND pagetype = 'leaf'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let (pageno, page) = (u64::try_from(pageno).unwrap(), u64::try_from(page).unwrap());
    assert!(pageno > 2, "damage must be to a non-header page");
    f.seek(SeekFrom::Start((pageno - 1) * page)).unwrap();
    f.write_all(&[0xff; 64]).unwrap();
    f.sync_all().unwrap();
    drop(f);
    let s = open_store(&path, &realm(), OpenMode::Admin).unwrap();
    match restore::integrity_check(&s, restore::INTEGRITY_LIMIT) {
        Err(StoreError::Tampered(m)) => assert!(m.starts_with("integrity_check: "), "{m}"),
        other => panic!("expected Tampered, got {other:?}"),
    }
}

#[test]
fn reset_runtime_clears_the_attested_head() {
    let (_d, _p, mut s) = seeded();
    sql(
        &mut s,
        &format!(
            "UPDATE meta SET attested_head_seq = 7, attested_head_hash = x'{}'",
            "ab".repeat(32)
        ),
    );
    s.write_tx(|tx| restore::reset_runtime(tx, EPOCH)).unwrap();
    let seq: Option<i64> = q(&mut s, "SELECT attested_head_seq FROM meta");
    let hash: Option<Vec<u8>> = q(&mut s, "SELECT attested_head_hash FROM meta");
    assert_eq!((seq, hash), (None, None));
}

fn invite(s: &mut Store, n: u8, roles: &str, consumed: bool) -> String {
    let id = format!("inv_01jf77000000000000000000{n:02}");
    sql(
        s,
        &format!(
            "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, created_by, created_at, \
             expires_at, consumed_at) VALUES ('{id}', x'{}', '{roles}', 0, 'admin', 1, 9999, {});",
            format!("{n:02}").repeat(32),
            if consumed { "5" } else { "NULL" }
        ),
    );
    id
}

#[test]
fn purging_a_role_drops_it_from_pending_invites_only() {
    let (_d, _p, mut s) = seeded();
    sql(
        &mut s,
        &format!("INSERT INTO user_roles VALUES ('{A}', 'editor')"),
    );
    let pending = invite(&mut s, 41, r#"["editor","viewer"]"#, false);
    let other = invite(&mut s, 42, r#"["editor-x"]"#, false);
    let used = invite(&mut s, 43, r#"["editor"]"#, true);
    let n = s
        .write_tx(|tx| nbm_store::role_purge::purge_role(tx, "editor"))
        .unwrap();
    assert_eq!(n, 1);
    let roles = |s: &mut Store, id: &str| -> String {
        q(
            s,
            &format!("SELECT roles FROM invites WHERE invite_id = '{id}'"),
        )
    };
    assert_eq!(roles(&mut s, &pending), r#"["viewer"]"#);
    assert_eq!(roles(&mut s, &other), r#"["editor-x"]"#);
    assert_eq!(roles(&mut s, &used), r#"["editor"]"#);
    let held: i64 = q(
        &mut s,
        "SELECT count(*) FROM user_roles WHERE role = 'editor'",
    );
    assert_eq!(held, 0);
}

/// Whether a credential row with this credential id exists.
fn credential_exists(tx: &rusqlite::Transaction, cred: &[u8]) -> Result<bool, StoreError> {
    use rusqlite::OptionalExtension;
    tx.query_row(
        "SELECT 1 FROM credentials WHERE credential_id = ?1",
        [cred],
        |_| Ok(()),
    )
    .optional()
    .map(|r| r.is_some())
    .map_err(|e| StoreError::sqlite(tx, e))
}
