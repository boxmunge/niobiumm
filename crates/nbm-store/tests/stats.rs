#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use common::*;
use nbm_store::{outbox, stats};

fn user(tx: &rusqlite::Transaction, n: u8, state: &str, admin: i64, creds: u8, roles: &[&str]) {
    let id = format!("01jf000000000000000000000{n}");
    tx.execute(
        "INSERT INTO users VALUES (?1, ?2, 'n', ?3, ?4, 1, 1)",
        rusqlite::params![id, [n; 16].as_slice(), state, admin],
    )
    .unwrap();
    for c in 0..creds {
        tx.execute(
            "INSERT INTO credentials (user_id, credential_id, passkey, name, backup_eligible, \
             backup_state, counter, created_at, flagged_counter_regression) \
             VALUES (?1, ?2, x'00', 'k', 0, 0, 0, 1, 0)",
            rusqlite::params![id, [n, c].as_slice()],
        )
        .unwrap();
    }
    for r in roles {
        tx.execute(
            "INSERT INTO user_roles VALUES (?1, ?2)",
            rusqlite::params![id, r],
        )
        .unwrap();
    }
}

fn invite(
    tx: &rusqlite::Transaction,
    n: u8,
    expires: i64,
    consumed: Option<i64>,
    voided: Option<i64>,
) {
    tx.execute(
        "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, created_by, created_at, \
         expires_at, consumed_at, voided_at) VALUES (?1, ?2, '[]', 0, 'x', 1, ?3, ?4, ?5)",
        rusqlite::params![
            format!("inv{n}"),
            [n; 32].as_slice(),
            expires,
            consumed,
            voided
        ],
    )
    .unwrap();
}

#[test]
fn empty_store_counts_are_zero() {
    let (_d, path) = fresh();
    let store = admin(&path);
    let s = store.read_tx(|tx| stats::realm_stats(tx, 100)).unwrap();
    assert_eq!(s, stats::RealmStats::default());
}

#[test]
fn counts_users_admins_roles_invites_and_outbox() {
    let (_d, path) = fresh();
    let mut store = admin(&path);
    store
        .write_tx(|tx| {
            user(tx, 1, "active", 1, 2, &["admin", "staff"]);
            user(tx, 2, "active", 1, 0, &["admin"]); // admin without a passkey: not signable
            user(tx, 3, "active", 0, 1, &["staff"]);
            user(tx, 4, "disabled", 1, 1, &["admin"]); // disabled admins don't count
            invite(tx, 1, 200, None, None); // pending
            invite(tx, 2, 50, None, None); // expired
            invite(tx, 3, 200, Some(60), None); // used
            invite(tx, 4, 200, None, Some(60)); // voided
            outbox::stage(tx, b"{}")?;
            outbox::stage(tx, b"{}")?;
            Ok(())
        })
        .unwrap();
    let s = store.read_tx(|tx| stats::realm_stats(tx, 100)).unwrap();
    assert_eq!((s.users_active, s.users_disabled, s.invited), (3, 1, 1));
    assert_eq!((s.realm_admins, s.realm_admins_signable), (2, 1));
    assert_eq!(s.role_assignments.get("admin"), Some(&3));
    assert_eq!(s.role_assignments.get("staff"), Some(&2));
    assert_eq!(s.outbox_pending, 2);
}
