//! A digest of a store's member rows: who exists (id, user handle, state, admin flag), their
//! passkeys (owner, credential id, key) and their role assignments. `export.snapshot` records
//! it for the copy it journals, and `restore.finalise` recomputes it on the store put back, so
//! a store is placed by a snapshot's entry only while it still holds what that copy held.
//! Rows are read in key order and hashed as they stream: no row is kept in memory.
use crate::admin_conn::configure_admin_conn;
use crate::error::StoreError;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, Transaction};
use sha2::{Digest, Sha256};
use std::path::Path;

/// The version of the row selection below; a new selection is a new version.
pub const MEMBER_DIGEST_VERSION: u64 = 1;

/// Each table's tag and query. Only columns every schema since the first has, so the digest
/// of an older store reads the same rows its own binary would have hashed.
const TABLES: [(&str, &str); 3] = [
    (
        "users",
        "SELECT user_id, user_handle, state, realm_admin FROM users ORDER BY user_id",
    ),
    (
        "credentials",
        "SELECT credential_id, user_id, passkey FROM credentials ORDER BY credential_id",
    ),
    (
        "user_roles",
        "SELECT user_id, role FROM user_roles ORDER BY user_id, role",
    ),
];

fn put(h: &mut Sha256, tag: u8, bytes: &[u8]) {
    h.update([tag]);
    h.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_be_bytes());
    h.update(bytes);
}

/// The digest of the member rows `conn` reads, in one read snapshot when `conn` is in a
/// transaction.
fn digest(conn: &Connection) -> Result<[u8; 32], StoreError> {
    let err = |e| StoreError::sqlite(conn, e);
    let mut h = Sha256::new();
    h.update(MEMBER_DIGEST_VERSION.to_be_bytes());
    for (table, query) in TABLES {
        put(&mut h, b'T', table.as_bytes());
        let mut stmt = conn.prepare(query).map_err(err)?;
        let width = stmt.column_count();
        let mut rows = stmt.query([]).map_err(err)?;
        while let Some(row) = rows.next().map_err(err)? {
            h.update(*b"R");
            for i in 0..width {
                match row.get_ref(i).map_err(err)? {
                    ValueRef::Null => h.update(*b"N"),
                    ValueRef::Integer(n) => put(&mut h, b'I', &n.to_be_bytes()),
                    ValueRef::Real(f) => put(&mut h, b'F', &f.to_be_bytes()),
                    ValueRef::Text(t) => put(&mut h, b'S', t),
                    ValueRef::Blob(b) => put(&mut h, b'B', b),
                }
            }
        }
    }
    Ok(h.finalize().into())
}

/// The member digest of the store `tx` reads.
///
/// # Errors
/// `Sqlite` on failure.
pub fn member_digest(tx: &Transaction) -> Result<[u8; 32], StoreError> {
    digest(tx)
}

/// The member digest of a closed store file admin made itself (a snapshot copy with no
/// sidecar), read from its main file alone.
///
/// # Errors
/// `Sqlite` when the file can't be opened or read.
pub fn file_member_digest(path: &Path) -> Result<[u8; 32], StoreError> {
    let mut uri = String::from("file:");
    for c in path.to_string_lossy().chars() {
        match c {
            '%' => uri.push_str("%25"),
            '?' => uri.push_str("%3f"),
            '#' => uri.push_str("%23"),
            c => uri.push(c),
        }
    }
    uri.push_str("?immutable=1");
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let mut conn = Connection::open_with_flags(&uri, flags).map_err(|e| StoreError::Sqlite {
        path: path.to_path_buf(),
        source: e,
    })?;
    configure_admin_conn(&mut conn)?;
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| StoreError::sqlite(&conn, e))?;
    digest(&tx)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn store() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE users (user_id TEXT PRIMARY KEY, user_handle BLOB, state TEXT, realm_admin INTEGER);
             CREATE TABLE credentials (credential_id BLOB PRIMARY KEY, user_id TEXT, passkey BLOB);
             CREATE TABLE user_roles (user_id TEXT, role TEXT, PRIMARY KEY (user_id, role));
             INSERT INTO users VALUES ('u1', x'00', 'active', 0);
             INSERT INTO credentials VALUES (x'01', 'u1', x'02');",
        )
        .unwrap();
        c
    }

    #[test]
    fn member_digest_changes_with_any_member_row() {
        let c = store();
        let before = digest(&c).unwrap();
        assert_eq!(before, digest(&c).unwrap(), "stable");
        for change in [
            "INSERT INTO user_roles VALUES ('u1', 'admin')",
            "UPDATE users SET realm_admin = 1",
            "UPDATE users SET state = 'disabled'",
            "INSERT INTO credentials VALUES (x'03', 'u1', x'04')",
        ] {
            let c = store();
            c.execute_batch(change).unwrap();
            assert_ne!(before, digest(&c).unwrap(), "{change}");
        }
    }
}
