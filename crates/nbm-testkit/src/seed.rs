//! Seed SQL for member tests: text a test runs against a realm's store, as `front` would.
//! Only `String`s cross this boundary, so no store type is shared with the crate under test.
use std::fmt::Write;

/// Public ids of the two live sessions that `holdings_sql` adds.
pub const HOLD_LIVE_SIDS: [&str; 2] = ["01jf5500000000000000000001", "01jf5500000000000000000002"];
/// The session `holdings_sql` adds already ended.
pub const HOLD_ENDED_SID: &str = "01jf5500000000000000000003";
/// Public ids of the two live families that `holdings_sql` adds.
pub const HOLD_LIVE_GIDS: [&str; 2] = ["01jf6600000000000000000001", "01jf6600000000000000000002"];
/// The family `holdings_sql` adds already revoked.
pub const HOLD_REVOKED_GID: &str = "01jf6600000000000000000003";
/// The pending invite bound to the user.
pub const HOLD_PENDING_INVITE: &str = "inv_01jf7700000000000000000001";
/// The consumed invite bound to the user.
pub const HOLD_CONSUMED_INVITE: &str = "inv_01jf7700000000000000000002";
/// The pending invite bound to nobody; it must survive.
pub const HOLD_UNBOUND_INVITE: &str = "inv_01jf7700000000000000000003";

/// 32 bytes as a SQL blob literal, every byte `n`.
fn blob(n: u8) -> String {
    format!("x'{}'", format!("{n:02x}").repeat(32))
}

/// A small loop index as a byte; seeds hold a handful of rows.
fn idx(i: usize) -> u8 {
    u8::try_from(i).expect("seed index fits in a byte")
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// One user, `passkeys` credentials (never used) and no roles. `user` is a ULID.
#[must_use]
pub fn member_sql(
    user: &str,
    name: &str,
    realm_admin: bool,
    passkeys: u8,
    created_at: i64,
) -> String {
    let mut s = format!(
        "INSERT INTO users VALUES ({u}, randomblob(16), {name}, 'active', {admin}, {created_at}, {created_at});\n",
        u = quote(user),
        name = quote(name),
        admin = i64::from(realm_admin),
    );
    for _ in 0..passkeys {
        let _ = writeln!(
            s,
            "INSERT INTO credentials (user_id, credential_id, passkey, name, backup_eligible, \
             backup_state, counter, created_at, flagged_counter_regression) \
             VALUES ({}, randomblob(16), x'00', 'key', 0, 0, 0, {created_at}, 0);",
            quote(user),
        );
    }
    s
}

/// Everything that signing in and being invited leaves behind for `user`, plus rows of
/// `other_user` that clearing `user` must not touch. Both users must already exist.
#[must_use]
pub fn holdings_sql(user: &str, other_user: &str) -> String {
    let (u, o) = (quote(user), quote(other_user));
    let mut s = String::new();
    // Sessions: hash n = 0x10 + index; each has one gate session (cookie hash 0x40 + index).
    for (i, (sid, ended)) in [
        (HOLD_LIVE_SIDS[0], false),
        (HOLD_LIVE_SIDS[1], false),
        (HOLD_ENDED_SID, true),
    ]
    .into_iter()
    .enumerate()
    {
        let n = 0x10 + idx(i);
        let ended = if ended {
            "100, 'sign_out'"
        } else {
            "NULL, NULL"
        };
        let _ = writeln!(
            s,
            "INSERT INTO sessions VALUES ({h}, '{sid}', {u}, 1, 1, 9999, 9999, 1, NULL, '[\"hwk\",\"user\"]', {ended});\n\
             INSERT INTO gate_sessions VALUES ({c}, 'app.example.com', {h}, 1);",
            h = blob(n),
            c = blob(0x40 + idx(i)),
        );
    }
    // Families: two live, one revoked.
    for (i, (gid, revoked)) in [
        (HOLD_LIVE_GIDS[0], false),
        (HOLD_LIVE_GIDS[1], false),
        (HOLD_REVOKED_GID, true),
    ]
    .into_iter()
    .enumerate()
    {
        let revoked = if revoked {
            "100, 'sign_out'"
        } else {
            "NULL, NULL"
        };
        let _ = writeln!(
            s,
            "INSERT INTO families VALUES ('fam{i}', '{gid}', 'cl_01jf0000000000000000000000', {u}, {h}, NULL, 0, 'openid', 1, 9999, 9999, {revoked});",
            h = blob(0x10),
        );
    }
    // Invites: pending bound, consumed bound, pending unbound.
    for (i, (id, bound, consumed)) in [
        (HOLD_PENDING_INVITE, true, false),
        (HOLD_CONSUMED_INVITE, true, true),
        (HOLD_UNBOUND_INVITE, false, false),
    ]
    .into_iter()
    .enumerate()
    {
        let _ = writeln!(
            s,
            "INSERT INTO invites (invite_id, token_hash, roles, realm_admin, for_user_id, created_by, \
             created_at, expires_at, consumed_at) VALUES ('{id}', {h}, '[]', 0, {for_user}, 'admin', 1, 9999, {consumed});",
            h = blob(0x70 + idx(i)),
            for_user = if bound { u.as_str() } else { "NULL" },
            consumed = if consumed { "50" } else { "NULL" },
        );
    }
    // Ceremonies: by user, by the pending invite, and one of the other user.
    for (i, (uid, inv)) in [
        (u.as_str(), "NULL".to_owned()),
        ("NULL", quote(HOLD_PENDING_INVITE)),
        (o.as_str(), "NULL".to_owned()),
    ]
    .into_iter()
    .enumerate()
    {
        let kind = if uid == "NULL" {
            "register_invite"
        } else {
            "reauthenticate"
        };
        let _ = writeln!(
            s,
            "INSERT INTO ceremonies VALUES ({h}, '{kind}', {h}, {h}, {uid}, {inv}, x'00', 9999);",
            h = blob(0x50 + idx(i)),
        );
    }
    // Codes: one each, on a session of the same user. The other user's is on the session
    // `bystander_sql` adds (a code is keyed to a hash only; nothing links the tables).
    for (i, (who, session)) in [(&u, 0x10), (&o, 0x91)].into_iter().enumerate() {
        let _ = writeln!(
            s,
            "INSERT INTO codes VALUES ({h}, 'cl_01jf0000000000000000000000', 'https://app.example.com/cb', 'c', NULL, 'openid', {sh}, {who}, 1, '[\"hwk\",\"user\"]', 9999, NULL);",
            h = blob(0x60 + idx(i)),
            sh = blob(session),
        );
    }
    s
}

/// Public id of the live session `bystander_sql` adds.
pub const BYSTANDER_SID: &str = "01jf5500000000000000000091";
/// Public ids of the live families `bystander_sql` adds: a normal one, then an offline one.
pub const BYSTANDER_GIDS: [&str; 2] = ["01jf6600000000000000000091", "01jf6600000000000000000092"];

/// A live session and two live families (the second offline) of `user`, who must already
/// exist: rows that an op on another member must leave alone.
#[must_use]
pub fn bystander_sql(user: &str) -> String {
    let (u, h) = (quote(user), blob(0x91));
    let mut s = format!(
        "INSERT INTO sessions VALUES ({h}, '{BYSTANDER_SID}', {u}, 1, 1, 9999, 9999, 1, NULL, '[\"hwk\",\"user\"]', NULL, NULL);\n"
    );
    for (i, gid) in BYSTANDER_GIDS.iter().enumerate() {
        let _ = writeln!(
            s,
            "INSERT INTO families VALUES ('bfam{i}', '{gid}', 'cl_01jf0000000000000000000000', {u}, {h}, NULL, {i}, 'openid', 1, 9999, 9999, NULL, NULL);"
        );
    }
    s
}

/// One staged event in `front`'s format (`{event, subject, claimed_at, claimed_actor}`,
/// the actor `system`), for `flush::flush_realm` to journal with origin `front`.
#[must_use]
pub fn staged_sql(event: &str, subject: &serde_json::Value, claimed_at: i64) -> String {
    let row = serde_json::json!({
        "event": event,
        "subject": subject,
        "claimed_at": claimed_at,
        "claimed_actor": {"kind": "system"},
    });
    format!(
        "INSERT INTO journal_outbox (event_json) VALUES (CAST({} AS BLOB));\n",
        quote(&row.to_string())
    )
}

/// Undoes migration v4 on a store file, leaving exactly the v3 schema.
pub fn downgrade_to_v3(path: &std::path::Path) {
    let raw = rusqlite::Connection::open(path).expect("open the store to downgrade");
    raw.execute_batch(
        "CREATE TABLE credentials_v4 AS SELECT * FROM credentials;
         DROP TABLE credentials;
         CREATE TABLE credentials (
  id INTEGER PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users (user_id),
  credential_id BLOB NOT NULL UNIQUE,
  passkey BLOB NOT NULL,
  name TEXT NOT NULL,
  backup_eligible INTEGER NOT NULL CHECK (backup_eligible IN (0, 1)),
  backup_state INTEGER NOT NULL CHECK (backup_state IN (0, 1)),
  counter INTEGER NOT NULL CHECK (counter >= 0),
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  flagged_counter_regression INTEGER NOT NULL CHECK (flagged_counter_regression IN (0, 1))
) STRICT;
         INSERT INTO credentials SELECT * FROM credentials_v4;
         DROP TABLE credentials_v4;
         CREATE INDEX credentials_by_user ON credentials (user_id);
         UPDATE meta SET store_schema = 3;
         PRAGMA user_version = 3;",
    )
    .expect("downgrade to v3");
}

/// Undoes migrations v4 and v3 on a store file, leaving exactly the v2 schema (the store an
/// m4 binary wrote).
pub fn downgrade_to_v2(path: &std::path::Path) {
    downgrade_to_v3(path);
    let raw = rusqlite::Connection::open(path).expect("open the store to downgrade");
    raw.execute_batch(
        "DROP INDEX ceremonies_by_ip;
         DROP INDEX ceremonies_by_cookie;
         UPDATE meta SET store_schema = 2;
         PRAGMA user_version = 2;",
    )
    .expect("downgrade to v2");
}

/// Puts a store file in rollback-journal (DELETE) mode, as `export.snapshot` wrote its copies
/// before snapshots were kept in WAL mode. Its `-wal` and `-shm` are gone afterwards.
pub fn to_delete_mode(path: &std::path::Path) {
    // A store in DELETE mode writes its journal at the name admin's placeholder holds.
    let mut journal = path.as_os_str().to_owned();
    journal.push("-journal");
    let _ = std::fs::remove_file(journal);
    let raw = rusqlite::Connection::open(path).expect("open the store");
    let mode: String = raw
        .pragma_update_and_check(None, "journal_mode", "DELETE", |r| r.get(0))
        .expect("switch to DELETE mode");
    assert_eq!(mode, "delete");
}

/// Places beside `path` a rollback journal SQLite treats as hot, naming `super_journal` in
/// its trailer, and makes `super_journal` a file SQLite accepts as that super-journal (the
/// name must end in `-mj` and 8 hex digits). Playing the journal back would delete it.
pub fn place_hot_journal(path: &std::path::Path, super_journal: &std::path::Path) {
    const MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    let mut journal = path.as_os_str().to_owned();
    journal.push("-journal");
    let _ = std::fs::remove_file(&journal);
    let mut listed = journal.clone().into_encoded_bytes();
    listed.push(0);
    std::fs::write(super_journal, listed).expect("write the super-journal");
    let pages = std::fs::metadata(path).expect("the store").len() / 4096;
    let mut j = vec![0u8; 512];
    let mut put = |at: std::ops::Range<usize>, bytes: &[u8]| {
        j.get_mut(at).expect("in the header").copy_from_slice(bytes);
    };
    put(0..8, &MAGIC);
    put(16..20, &u32::try_from(pages).expect("pages").to_be_bytes());
    put(20..24, &512u32.to_be_bytes());
    put(24..28, &4096u32.to_be_bytes());
    let name = super_journal.to_str().expect("utf-8 path").as_bytes();
    j.extend_from_slice(name);
    j.extend_from_slice(&u32::try_from(name.len()).expect("len").to_be_bytes());
    let sum = name.iter().fold(0u32, |s, b| s.wrapping_add(u32::from(*b)));
    j.extend_from_slice(&sum.to_be_bytes());
    j.extend_from_slice(&MAGIC);
    std::fs::write(journal, j).expect("write the journal");
}

/// Undoes migrations v4, v3 and v2 on a store file, leaving exactly the v1 schema.
pub fn downgrade_to_v1(path: &std::path::Path) {
    downgrade_to_v2(path);
    let raw = rusqlite::Connection::open(path).expect("open the store to downgrade");
    raw.execute_batch(
        "DROP INDEX invites_by_client;
         ALTER TABLE invites DROP COLUMN client_id;
         ALTER TABLE invites DROP COLUMN enrolment_outcome;
         ALTER TABLE codes DROP COLUMN enrolment;
         UPDATE meta SET store_schema = 1;
         PRAGMA user_version = 1;",
    )
    .expect("downgrade to v1");
}

#[cfg(test)]
mod tests {
    use super::*;
    use nbm_types::{InviteId, Ulid};

    #[test]
    fn staged_sql_parses_as_a_staged_event() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE journal_outbox (event_json BLOB NOT NULL) STRICT;")
            .unwrap();
        let subject = serde_json::json!({"user_id": "01jf1000000000000000000001"});
        c.execute_batch(&staged_sql("user.disabled", &subject, 7))
            .unwrap();
        let row: Vec<u8> = c
            .query_row("SELECT event_json FROM journal_outbox", [], |r| r.get(0))
            .unwrap();
        let e = nbm_journal::StagedEvent::parse(&row).unwrap();
        assert_eq!(
            (e.event.as_str(), e.subject, e.claimed_at),
            ("user.disabled", subject, 7)
        );
    }

    #[test]
    fn constants_are_valid_ids() {
        for id in HOLD_LIVE_SIDS
            .iter()
            .chain(&HOLD_LIVE_GIDS)
            .chain(&BYSTANDER_GIDS)
            .chain(&[BYSTANDER_SID])
        {
            Ulid::parse(id).unwrap();
        }
        for id in [
            HOLD_PENDING_INVITE,
            HOLD_CONSUMED_INVITE,
            HOLD_UNBOUND_INVITE,
        ] {
            InviteId::parse(id).unwrap();
        }
    }
}
