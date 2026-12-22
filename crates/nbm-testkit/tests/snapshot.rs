#![allow(clippy::unwrap_used)]
use nbm_testkit::snapshot::StoreSnapshot;
use rusqlite::Connection;

fn db() -> (tempfile::TempDir, std::path::PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("s.sqlite");
    let c = Connection::open(&p).unwrap();
    c.execute_batch(
        "CREATE TABLE a (x INTEGER, y TEXT); CREATE TABLE b (v BLOB);
         INSERT INTO a VALUES (1,'one'),(2,'two'); INSERT INTO b VALUES (x'00ff');",
    )
    .unwrap();
    (d, p)
}

#[test]
fn snapshot_detects_row_change_in_any_table() {
    let (_d, p) = db();
    let before = StoreSnapshot::take(&p);
    assert_eq!(before, StoreSnapshot::take(&p));
    before.assert_unchanged_except(&StoreSnapshot::take(&p), &[]);
    for (sql, table) in [
        ("UPDATE a SET y = 'changed' WHERE x = 2", "a"),
        ("INSERT INTO b VALUES (x'01')", "b"),
        ("DELETE FROM a WHERE x = 1", "a"),
    ] {
        let (_d, p) = db();
        let before = StoreSnapshot::take(&p);
        Connection::open(&p).unwrap().execute(sql, []).unwrap();
        let after = StoreSnapshot::take(&p);
        let r = std::panic::catch_unwind(|| before.assert_unchanged_except(&after, &[]));
        let msg = *r.unwrap_err().downcast::<String>().unwrap();
        assert!(msg.contains(table), "{msg}");
    }
}

#[test]
fn snapshot_allows_listed_tables() {
    let (_d, p) = db();
    let before = StoreSnapshot::take(&p);
    Connection::open(&p)
        .unwrap()
        .execute("INSERT INTO b VALUES (x'02')", [])
        .unwrap();
    let after = StoreSnapshot::take(&p);
    before.assert_unchanged_except(&after, &["b"]);
    let r = std::panic::catch_unwind(|| before.assert_unchanged_except(&after, &["a"]));
    assert!(r.is_err());
}

#[test]
fn anonymous_writes_allow_one_ceremony_and_rate_buckets_only() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("s.sqlite");
    let c = Connection::open(&p).unwrap();
    c.execute_batch(
        "CREATE TABLE ceremonies (id INTEGER PRIMARY KEY, v TEXT); CREATE TABLE rate_buckets (k TEXT, n INTEGER);
         CREATE TABLE users (n TEXT); INSERT INTO ceremonies VALUES (1,'a'); INSERT INTO rate_buckets VALUES ('k',1);",
    )
    .unwrap();
    let take = || StoreSnapshot::take(&p);
    let before = take();
    c.execute_batch("INSERT INTO ceremonies VALUES (2,'b'); UPDATE rate_buckets SET n = 9;")
        .unwrap();
    before.assert_anonymous_writes_only(&take());
    let bad = |sql: &str| {
        let before = take();
        c.execute_batch(sql).unwrap();
        let after = take();
        std::panic::catch_unwind(|| before.assert_anonymous_writes_only(&after)).is_err()
    };
    assert!(bad("INSERT INTO ceremonies VALUES (3,'c'), (4,'d');"));
    assert!(bad("UPDATE ceremonies SET v = 'z' WHERE id = 1;"));
    assert!(bad("DELETE FROM ceremonies WHERE id = 1;"));
    assert!(bad("INSERT INTO users VALUES ('u');"));
}
