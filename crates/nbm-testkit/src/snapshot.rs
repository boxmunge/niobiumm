//! Store snapshots: per table, a SHA-256 of every row in rowid order (so the row count and
//! any changed row show). Tests take one before and one after a request to prove what did
//! and did not change. Tables are read one after another, not in one transaction: take a
//! snapshot only while nothing is writing to the store.
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreSnapshot {
    /// table name -> one digest per row, in rowid order
    tables: BTreeMap<String, Vec<[u8; 32]>>,
}

impl StoreSnapshot {
    /// Reads every table of the store at `path` through a read-only connection.
    #[must_use]
    pub fn take(path: &Path) -> Self {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap_or_else(|e| panic!("open {} read-only: {e}", path.display()));
        let names: Vec<String> = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
            .expect("list tables");
        let tables = names
            .into_iter()
            .map(|t| {
                let digest = table_digest(&conn, &t);
                (t, digest)
            })
            .collect();
        Self { tables }
    }

    /// Panics, naming each table that differs, unless only tables in `allowed` changed
    /// (a table added or dropped counts as a change).
    pub fn assert_unchanged_except(&self, after: &Self, allowed: &[&str]) {
        let mut names: Vec<&String> = self.tables.keys().chain(after.tables.keys()).collect();
        names.sort();
        names.dedup();
        let changed: Vec<String> = names
            .into_iter()
            .filter(|n| self.tables.get(*n) != after.tables.get(*n))
            .filter(|n| !allowed.contains(&n.as_str()))
            .map(|n| {
                format!(
                    "{n} ({:?} -> {:?} rows)",
                    self.tables.get(n).map(Vec::len),
                    after.tables.get(n).map(Vec::len)
                )
            })
            .collect();
        assert!(
            changed.is_empty(),
            "store changed outside the allowed tables {allowed:?}: {}",
            changed.join(", ")
        );
    }

    /// The anonymous-write invariant: an unauthenticated request may add at most one
    /// `ceremonies` row (existing rows untouched) and move `rate_buckets` freely; every
    /// other table is identical.
    pub fn assert_anonymous_writes_only(&self, after: &Self) {
        self.assert_unchanged_except(after, &["ceremonies", "rate_buckets"]);
        let none = Vec::new();
        let b = self.tables.get("ceremonies").unwrap_or(&none);
        let a = after.tables.get("ceremonies").unwrap_or(&none);
        assert!(
            a.len() >= b.len() && a.len() - b.len() <= 1 && a.get(..b.len()) == Some(b.as_slice()),
            "ceremonies may gain at most one row and keep every existing row: {} -> {} rows",
            b.len(),
            a.len()
        );
    }
}

fn table_digest(conn: &Connection, table: &str) -> Vec<[u8; 32]> {
    let quoted = table.replace('"', "\"\"");
    let mut stmt = conn
        .prepare(&format!("SELECT * FROM \"{quoted}\" ORDER BY rowid"))
        .unwrap_or_else(|e| panic!("read table {table}: {e}"));
    let cols = stmt.column_count();
    let mut digests = Vec::new();
    let mut rows = stmt.query([]).expect("query rows");
    while let Some(row) = rows.next().expect("next row") {
        let mut hasher = Sha256::new();
        for i in 0..cols {
            match row.get_ref(i).expect("column") {
                ValueRef::Null => hasher.update([0u8]),
                ValueRef::Integer(v) => {
                    hasher.update([1u8]);
                    hasher.update(v.to_be_bytes());
                }
                ValueRef::Real(v) => {
                    hasher.update([2u8]);
                    hasher.update(v.to_be_bytes());
                }
                ValueRef::Text(b) => {
                    hasher.update([3u8]);
                    hasher.update((b.len() as u64).to_be_bytes());
                    hasher.update(b);
                }
                ValueRef::Blob(b) => {
                    hasher.update([4u8]);
                    hasher.update((b.len() as u64).to_be_bytes());
                    hasher.update(b);
                }
            }
        }
        digests.push(hasher.finalize().into());
    }
    digests
}
