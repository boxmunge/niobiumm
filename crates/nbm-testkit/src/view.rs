//! Realm views for crash and recovery tests: everything about a realm that recovery must
//! get right, read straight off a root's files, plus a normaliser that makes two roots
//! comparable (random ids, keys and hashes are numbered by first appearance; times are
//! dropped; everything else must match exactly).
use nbm_journal::{read_head, witness_intent_path, JournalFile};
use nbm_types::RealmId;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn rid(id: &str) -> RealmId {
    RealmId::parse(id).unwrap_or_else(|e| panic!("{id} is not a realm id: {e:?}"))
}

fn lib(root: &Path, rel: &str) -> std::path::PathBuf {
    root.join("var/lib/niobiumm").join(rel)
}

fn read_json(p: &Path) -> Option<Value> {
    std::fs::read(p)
        .ok()
        .map(|b| serde_json::from_slice(&b).expect("valid JSON file"))
}

fn rows(c: &rusqlite::Connection, sql: &str) -> Vec<Value> {
    let mut s = c.prepare(sql).expect("prepare");
    let n = s.column_count();
    let rows = s
        .query_map([], |r| {
            (0..n)
                .map(|i| {
                    Ok(match r.get_ref(i)? {
                        rusqlite::types::ValueRef::Null => Value::Null,
                        rusqlite::types::ValueRef::Integer(v) => json!(v),
                        rusqlite::types::ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                        other => json!(format!("{other:?}")),
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array)
        })
        .expect("query");
    rows.map(|r| r.expect("row")).collect()
}

fn journal_view(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .map(|s| {
            s.lines()
                .map(|l| {
                    let v: Value = serde_json::from_str(l).expect("journal line");
                    json!([v["seq"], v["event"], v["origin"], v["subject"]])
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The `journal_view` of each `<id>.jsonl.superseded-*` file in name order, names dropped.
fn superseded_views(root: &Path, id: &str) -> Vec<Value> {
    let prefix = format!("{id}.jsonl.superseded-");
    let dir = lib(root, "journal");
    let mut names: Vec<String> = std::fs::read_dir(dir.clone())
        .map(|d| {
            d.map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(&prefix))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
        .iter()
        .map(|n| Value::Array(journal_view(&dir.join(n))))
        .collect()
}

/// Everything about one realm that recovery must get right.
#[must_use]
pub fn realm_view(root: &Path, id: &str) -> Value {
    let realm_id = rid(id);
    let witness = lib(root, "witness");
    let store_path = lib(root, &format!("data/realms/{id}.sqlite"));
    let store = store_path.exists().then(|| {
        let c = rusqlite::Connection::open(&store_path).expect("open store");
        json!({
            "families": rows(&c, "SELECT public_gid, client_id, revoked_at IS NOT NULL, revoke_reason FROM families ORDER BY public_gid"),
            "user_roles": rows(&c, "SELECT user_id, role FROM user_roles ORDER BY user_id, role"),
            "config_copy": rows(&c, "SELECT revision, json FROM config_copy"),
            "outbox": rows(&c, "SELECT COUNT(*) FROM journal_outbox"),
            "audit": rows(&c, "SELECT event FROM audit ORDER BY seq"),
            "users": rows(&c, "SELECT user_id, display_name, state, realm_admin FROM users ORDER BY user_id"),
            "credentials": rows(&c, "SELECT user_id, COUNT(*) FROM credentials GROUP BY user_id ORDER BY user_id"),
            "sessions": rows(&c, "SELECT public_sid, user_id, ended_at IS NOT NULL, end_reason FROM sessions ORDER BY public_sid"),
            "gate_sessions": rows(&c, "SELECT COUNT(*) FROM gate_sessions"),
            "invites": rows(&c, "SELECT invite_id, for_user_id, roles, realm_admin, consumed_at IS NOT NULL, voided_at IS NOT NULL FROM invites ORDER BY for_user_id IS NULL, consumed_at IS NOT NULL, voided_at IS NOT NULL, invite_id"),
            "ceremonies": rows(&c, "SELECT kind, user_id, invite_id FROM ceremonies ORDER BY kind, user_id, invite_id"),
            "codes": rows(&c, "SELECT user_id FROM codes ORDER BY user_id"),
            "finalised": rows(&c, "SELECT restore_epoch IS NOT NULL FROM meta"),
        })
    });
    let keys: BTreeSet<String> = std::fs::read_dir(lib(root, &format!("keys/{id}")))
        .map(|d| {
            d.map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    let signer = read_json(&lib(root, "keys/realms.json"));
    json!({
        "id": id,
        "config": read_json(&lib(root, &format!("config/{id}.json"))),
        "journal": journal_view(&lib(root, &format!("journal/{id}.jsonl"))),
        "superseded": superseded_views(root, id),
        "store": store,
        "keys": keys,
        "signer_realm": signer.map(|s| s["realms"][id].clone()),
        "gen": nbm_journal::witness_gen_path(&witness, &realm_id).exists(),
        "intent": witness_intent_path(&witness, &realm_id).exists(),
        "registry": read_json(&lib(root, "config/registry.json")),
    })
}

/// The configuration, store head, witness head and journal tail agree; the chain verifies;
/// no intent is left.
pub fn assert_consistent(root: &Path, id: &str) {
    let realm_id = rid(id);
    let witness = lib(root, "witness");
    assert!(
        !witness_intent_path(&witness, &realm_id).exists(),
        "intent left open"
    );
    let head = JournalFile::verify_chain(&lib(root, &format!("journal/{id}.jsonl")))
        .expect("chain verifies");
    assert_eq!(
        read_head(&witness, &realm_id).expect("witness head"),
        Some(head)
    );
    let store = nbm_store::open_store(
        &lib(root, &format!("data/realms/{id}.sqlite")),
        &realm_id,
        nbm_store::OpenMode::Admin,
    )
    .expect("store opens");
    let meta = store.read_tx(nbm_store::meta::get).expect("meta");
    assert_eq!(meta.journal_head, head);
    nbm_store::read_config(&lib(root, &format!("config/{id}.json")), &realm_id)
        .expect("config reads");
    assert_eq!(
        nbm_journal::read_gen(&witness, &realm_id).expect("gen"),
        Some(meta.data_generation)
    );
}

/// Every realm id with any file on `root`, sorted.
#[must_use]
pub fn realm_ids(root: &Path) -> Vec<String> {
    let mut ids = BTreeSet::new();
    for dir in ["config", "data/realms", "journal", "witness", "keys"] {
        let Ok(rd) = std::fs::read_dir(lib(root, dir)) else {
            continue;
        };
        for e in rd {
            let name = e.expect("entry").file_name().to_string_lossy().into_owned();
            if name.starts_with("rlm_") {
                ids.insert(name.split('.').next().unwrap_or_default().to_owned());
            }
        }
    }
    ids.into_iter().collect()
}

/// Every realm on `root`, the instance journal and the signer's realm table.
#[must_use]
pub fn root_view(root: &Path) -> Value {
    let realms: Vec<Value> = realm_ids(root)
        .iter()
        .map(|id| realm_view(root, id))
        .collect();
    json!({
        "realms": realms,
        "instance": journal_view(&lib(root, "journal/instance.jsonl")),
        // The signer's table; an absent file and an empty table are the same state.
        "signer": read_json(&lib(root, "keys/realms.json")).map_or(json!({}), |s| s["realms"].clone()),
    })
}

/// `assert_consistent` for every realm that has a configuration.
pub fn assert_root_consistent(root: &Path) {
    for id in realm_ids(root) {
        if lib(root, &format!("config/{id}.json")).exists() {
            assert_consistent(root, &id);
        }
    }
}

/// A token worth numbering: an id, a key id, a secret, a hash.
fn is_random(tok: &str) -> bool {
    let body = tok
        .strip_prefix("rlm_")
        .or_else(|| tok.strip_prefix("cl_"))
        .unwrap_or(tok);
    // ULIDs are 26 characters, keys and hashes 43 or more: no digit is needed. Shorter
    // tokens (22 to 25) must hold a digit so words aren't numbered.
    body.len() >= 26 || (body.len() >= 22 && body.bytes().any(|b| b.is_ascii_digit()))
}

struct Numbering(BTreeMap<String, usize>);

impl Numbering {
    fn text(&mut self, s: &str) -> String {
        let mut out = String::new();
        let mut tok = String::new();
        let flush = |tok: &mut String, out: &mut String, n: &mut Self| {
            if is_random(tok) {
                let next = n.0.len();
                let k = *n.0.entry(std::mem::take(tok)).or_insert(next);
                out.push_str(&format!("<id{k}>"));
            } else {
                out.push_str(tok);
                tok.clear();
            }
        };
        for c in s.chars() {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                tok.push(c);
            } else {
                flush(&mut tok, &mut out, self);
                out.push(c);
            }
        }
        flush(&mut tok, &mut out, self);
        out
    }

    fn value(&mut self, v: &Value) -> Value {
        match v {
            Value::String(s) => {
                // A store's `config_copy` holds the configuration as JSON text.
                match serde_json::from_str::<Value>(s) {
                    Ok(inner @ (Value::Object(_) | Value::Array(_))) => self.value(&inner),
                    _ => Value::String(self.text(s)),
                }
            }
            Value::Array(a) => Value::Array(a.iter().map(|x| self.value(x)).collect()),
            Value::Object(m) => {
                let mut out = Map::new();
                for (k, x) in m {
                    if k.ends_with("_at") || k.ends_with("_until") {
                        continue;
                    }
                    out.insert(self.text(k), self.value(x));
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
}

/// `snapshot.taken` lines carry the digest of a random generation, which two roots never
/// share; a restore's epoch and superseded file name follow its clock.
fn blank_generations(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| {
                    let x = if ["generation_sha256", "restore_epoch", "superseded_file"]
                        .contains(&k.as_str())
                    {
                        Value::Null
                    } else {
                        blank_generations(x)
                    };
                    (k.clone(), x)
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(blank_generations).collect()),
        other => other.clone(),
    }
}

/// Numbers every random-looking token by first appearance (maps iterate in key order, so
/// two runs of the same ops number alike), drops `*_at` and `*_until` times, and sorts each
/// realm's `keys` file list after numbering (its on-disk order follows the random names).
#[must_use]
pub fn normalise(v: &Value) -> Value {
    let mut out = Numbering(BTreeMap::new()).value(&blank_generations(v));
    // A realm view's own key file list, as in a root view's realms.
    if let Some(keys) = out.get_mut("keys").and_then(Value::as_array_mut) {
        keys.sort_by_key(ToString::to_string);
    }
    if let Some(realms) = out.get_mut("realms").and_then(Value::as_array_mut) {
        for r in realms {
            if let Some(keys) = r.get_mut("keys").and_then(Value::as_array_mut) {
                keys.sort_by_key(ToString::to_string);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seed::{holdings_sql, member_sql};
    use nbm_store::{create_store, open_store, OpenMode};

    #[test]
    fn realm_view_shows_member_tables_without_times() {
        const ID: &str = "rlm_01jf0000000000000000000000";
        const USER: &str = "01jf1000000000000000000001";
        const OTHER: &str = "01jf1000000000000000000002";
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonical");
        let path = lib(&root, &format!("data/realms/{ID}.sqlite"));
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        let realm = rid(ID);
        create_store(&path, &realm, [7u8; 32]).expect("create");
        let mut store = open_store(&path, &realm, OpenMode::Admin).expect("open");
        let sql = [
            member_sql(USER, "Ann", false, 1, 5_000_000),
            member_sql(OTHER, "Bob", false, 0, 5_000_001),
            holdings_sql(USER, OTHER),
        ]
        .concat();
        store
            .write_tx(|tx| {
                tx.execute_batch(&sql).expect("seed");
                Ok(())
            })
            .expect("write");
        drop(store);
        let v = realm_view(&root, ID);
        let s = &v["store"];
        assert_eq!(s["users"][0], json!([USER, "Ann", "active", 0]));
        assert_eq!(s["credentials"][0], json!([USER, 1]));
        let sessions = s["sessions"].as_array().expect("sessions");
        assert_eq!(sessions.len(), 3);
        for cell in sessions.iter().flat_map(|r| r.as_array().expect("row")) {
            assert!(
                !cell.as_i64().is_some_and(|n| n > 1_000_000),
                "a time leaked: {cell}"
            );
        }
        assert_eq!(s["gate_sessions"], json!([[3]]));
        // A store nobody has finalised, and no re-anchor.
        assert_eq!(s["finalised"], json!([[0]]));
        assert_eq!(v["superseded"], json!([]));
        // A re-anchor's file shows its lines, not its name.
        let old = lib(
            &root,
            &format!("journal/{ID}.jsonl.superseded-20251220T000000Z"),
        );
        std::fs::create_dir_all(old.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &old,
            "{\"seq\":1,\"event\":\"e\",\"origin\":\"o\",\"subject\":{}}\n",
        )
        .expect("write");
        assert_eq!(
            realm_view(&root, ID)["superseded"],
            json!([[[1, "e", "o", {}]]])
        );
    }
}
