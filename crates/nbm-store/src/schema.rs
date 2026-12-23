//! Schema v1 (spec §3.1), its forward migrations and the schema hash that pins it.
//!
//! All times are INTEGER Unix seconds, secret-like values are 32-byte `sha256` BLOBs and
//! JSON is TEXT. Tables are STRICT so a column can't quietly hold another type.
use crate::error::StoreError;
use rusqlite::{types::ValueRef, Connection};
use sha2::{Digest, Sha256};

pub const STORE_SCHEMA: u32 = 4;

/// Never run `ANALYZE` or `PRAGMA optimize` on a store: `sqlite_stat1` would add a
/// `sqlite_master` row and make every store look tampered.
///
/// Hash of `sqlite_master` for a fresh v1 store. Any DDL edit changes it, which forces a
/// deliberate update here (checked by a test).
pub const SCHEMA_V1_HASH: [u8; 32] = [
    0xe7, 0x15, 0xa7, 0xc7, 0xa5, 0x73, 0xed, 0x90, 0xd4, 0x23, 0x64, 0x60, 0xdc, 0xfe, 0x66, 0x31,
    0x51, 0xf7, 0x6b, 0x5a, 0xb5, 0xea, 0xac, 0x4e, 0x08, 0x78, 0xfb, 0x94, 0xa6, 0xe8, 0xbf, 0xf8,
];

/// Hash of `sqlite_master` for a v2 store (v1 plus the migration below).
pub const SCHEMA_V2_HASH: [u8; 32] = [
    0x19, 0x57, 0x4e, 0xa6, 0x0e, 0x7c, 0xe2, 0x06, 0x82, 0x1b, 0x74, 0x16, 0xd4, 0xec, 0x58, 0x84,
    0xbb, 0xa2, 0x27, 0xf1, 0xbe, 0x51, 0xfe, 0x1e, 0x38, 0xa6, 0xd9, 0x7f, 0x66, 0x17, 0xe4, 0xc5,
];

/// Hash of `sqlite_master` for a v3 store (v2 plus the migration below).
pub const SCHEMA_V3_HASH: [u8; 32] = [
    0xf5, 0x71, 0x7b, 0x60, 0x8e, 0x1f, 0x28, 0xe9, 0xd7, 0x32, 0x43, 0xd4, 0xd0, 0x46, 0xe3, 0x95,
    0xe8, 0x3b, 0x9b, 0x04, 0x20, 0x59, 0x10, 0xd9, 0x98, 0x5a, 0x39, 0x7a, 0x2b, 0xa9, 0x4b, 0x9d,
];

/// Hash of `sqlite_master` for a v4 store (v3 plus the migration below).
pub const SCHEMA_V4_HASH: [u8; 32] = [
    0x1a, 0x9b, 0xcc, 0x2c, 0x9f, 0x85, 0x5b, 0xd1, 0x8e, 0x5f, 0xdb, 0x4c, 0x08, 0x77, 0xed, 0xda,
    0x25, 0xc7, 0x13, 0xbc, 0x48, 0x02, 0x2c, 0x4e, 0xe6, 0x7d, 0x1a, 0x3f, 0xbb, 0x5d, 0xa0, 0xda,
];

/// Migration v4 `credential_rows_not_reused`: a passkey's row id is never given to a later
/// passkey, so a session or family that names a removed passkey's row can never come to name
/// another one. SQLite can't add `AUTOINCREMENT` to a table in place, so the rows move through
/// a copy into the table declared afresh; every row keeps its id. An older binary refuses the
/// store on its version before reading it.
pub(crate) const MIGRATION_V4: &str = "
CREATE TABLE credentials_v3 AS SELECT * FROM credentials;
DROP TABLE credentials;
CREATE TABLE credentials (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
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
INSERT INTO credentials (id, user_id, credential_id, passkey, name, backup_eligible,
  backup_state, counter, created_at, last_used_at, flagged_counter_regression)
  SELECT id, user_id, credential_id, passkey, name, backup_eligible, backup_state, counter,
  created_at, last_used_at, flagged_counter_regression FROM credentials_v3 ORDER BY id;
DROP TABLE credentials_v3;
CREATE INDEX credentials_by_user ON credentials (user_id);
";

/// Migration v3 `ceremony_key_indexes`: the per-address and per-cookie ceremony caps are
/// counted from an index of that key's rows, never by visiting every live ceremony.
/// Additive only: an older binary refuses the store on its version before reading it.
pub(crate) const MIGRATION_V3: &str = "
CREATE INDEX ceremonies_by_ip ON ceremonies (ip_key_hash, expires_at);
CREATE INDEX ceremonies_by_cookie ON ceremonies (bound_cookie_hash, expires_at);
";

/// Migration v2 `app_enrolment`: invites gain the enrolling client and its outcome, and codes
/// carry the enrolment outcome to the token endpoint.
pub(crate) const MIGRATION_V2: &str = "
ALTER TABLE invites ADD COLUMN client_id TEXT;
ALTER TABLE invites ADD COLUMN enrolment_outcome TEXT
  CHECK (enrolment_outcome IN ('new', 'existing'));
ALTER TABLE codes ADD COLUMN enrolment TEXT CHECK (enrolment IN ('new', 'existing'));
CREATE INDEX invites_by_client ON invites (client_id, created_at);
";

pub(crate) const SCHEMA_V1: &str = "
CREATE TABLE meta (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  realm_id TEXT NOT NULL,
  data_generation BLOB NOT NULL CHECK (length(data_generation) = 32),
  journal_head_seq INTEGER NOT NULL CHECK (journal_head_seq >= 0),
  journal_head_hash BLOB NOT NULL CHECK (length(journal_head_hash) = 32),
  attested_head_seq INTEGER CHECK (attested_head_seq >= 0),
  attested_head_hash BLOB CHECK (length(attested_head_hash) = 32),
  restore_epoch INTEGER,
  store_schema INTEGER NOT NULL,
  rate_salt BLOB NOT NULL CHECK (length(rate_salt) = 32)
) STRICT;
CREATE TABLE config_copy (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  revision INTEGER NOT NULL,
  json TEXT NOT NULL,
  written_at INTEGER NOT NULL
) STRICT;
CREATE TABLE users (
  user_id TEXT PRIMARY KEY,
  user_handle BLOB NOT NULL UNIQUE CHECK (length(user_handle) = 16),
  display_name TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('active', 'disabled')),
  realm_admin INTEGER NOT NULL CHECK (realm_admin IN (0, 1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
) STRICT;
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
CREATE INDEX credentials_by_user ON credentials (user_id);
CREATE TABLE user_roles (
  user_id TEXT NOT NULL REFERENCES users (user_id),
  role TEXT NOT NULL,
  PRIMARY KEY (user_id, role)
) STRICT;
CREATE INDEX user_roles_by_role ON user_roles (role);
CREATE TABLE invites (
  invite_id TEXT PRIMARY KEY,
  token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  roles TEXT NOT NULL,
  realm_admin INTEGER NOT NULL CHECK (realm_admin IN (0, 1)),
  name_hint TEXT,
  for_user_id TEXT,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  consumed_by_user TEXT,
  voided_at INTEGER
) STRICT;
CREATE INDEX invites_by_expiry ON invites (expires_at);
CREATE TABLE sessions (
  session_hash BLOB PRIMARY KEY CHECK (length(session_hash) = 32),
  public_sid TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES users (user_id),
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  idle_expires_at INTEGER NOT NULL,
  absolute_expires_at INTEGER NOT NULL,
  auth_time INTEGER NOT NULL,
  credential_id INTEGER,
  amr TEXT NOT NULL,
  ended_at INTEGER,
  end_reason TEXT
) STRICT;
CREATE INDEX sessions_by_user ON sessions (user_id);
CREATE INDEX sessions_by_absolute_expiry ON sessions (absolute_expires_at);
CREATE TABLE codes (
  code_hash BLOB PRIMARY KEY CHECK (length(code_hash) = 32),
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  challenge TEXT NOT NULL,
  nonce TEXT,
  scope TEXT NOT NULL,
  session_hash BLOB NOT NULL CHECK (length(session_hash) = 32),
  user_id TEXT NOT NULL,
  auth_time INTEGER NOT NULL,
  amr TEXT NOT NULL,
  expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX codes_by_expiry ON codes (expires_at);
CREATE INDEX codes_by_session ON codes (session_hash);
CREATE TABLE families (
  family_id TEXT PRIMARY KEY,
  public_gid TEXT NOT NULL UNIQUE,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users (user_id),
  session_hash BLOB NOT NULL CHECK (length(session_hash) = 32),
  credential_id INTEGER,
  offline INTEGER NOT NULL CHECK (offline IN (0, 1)),
  scope TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  idle_expires_at INTEGER NOT NULL,
  absolute_expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  revoke_reason TEXT
) STRICT;
CREATE INDEX families_by_client ON families (client_id);
CREATE INDEX families_by_user ON families (user_id);
CREATE INDEX families_by_session ON families (session_hash);
CREATE TABLE refresh_tokens (
  token_hash BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
  family_id TEXT NOT NULL REFERENCES families (family_id),
  parent_hash BLOB CHECK (length(parent_hash) = 32),
  used_at INTEGER,
  created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX refresh_tokens_by_family ON refresh_tokens (family_id);
CREATE TABLE deny_jti (
  jti TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX deny_jti_by_expiry ON deny_jti (expires_at);
CREATE TABLE gate_sessions (
  cookie_hash BLOB PRIMARY KEY CHECK (length(cookie_hash) = 32),
  host TEXT NOT NULL,
  session_hash BLOB NOT NULL CHECK (length(session_hash) = 32),
  created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX gate_sessions_by_session ON gate_sessions (session_hash);
CREATE TABLE ceremonies (
  ceremony_hash BLOB PRIMARY KEY CHECK (length(ceremony_hash) = 32),
  kind TEXT NOT NULL CHECK (kind IN
    ('register_invite', 'register_add', 'authenticate', 'reauthenticate')),
  bound_cookie_hash BLOB NOT NULL CHECK (length(bound_cookie_hash) = 32),
  ip_key_hash BLOB NOT NULL CHECK (length(ip_key_hash) = 32),
  user_id TEXT,
  invite_id TEXT,
  state_blob BLOB NOT NULL CHECK (length(state_blob) <= 2048),
  expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX ceremonies_by_expiry ON ceremonies (expires_at);
CREATE TABLE rate_buckets (
  key_hash BLOB NOT NULL CHECK (length(key_hash) = 32),
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL CHECK (count >= 0),
  PRIMARY KEY (key_hash, window_start)
) STRICT;
CREATE TABLE journal_outbox (
  staging_id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_json BLOB NOT NULL
) STRICT;
CREATE TABLE audit (
  seq INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  actor_kind TEXT NOT NULL,
  actor_id TEXT,
  event TEXT NOT NULL,
  target TEXT,
  source_ip TEXT,
  request_id TEXT,
  details TEXT NOT NULL,
  prev_hash BLOB NOT NULL CHECK (length(prev_hash) = 32),
  hash BLOB NOT NULL CHECK (length(hash) = 32)
) STRICT;
";

/// The hash compiled into this binary for a schema version, if it knows the version.
pub(crate) fn expected_hash(version: u32) -> Option<[u8; 32]> {
    if version == 1 {
        return Some(SCHEMA_V1_HASH);
    }
    crate::migrate::compiled_migrations()
        .iter()
        .find(|m| m.to == version)
        .map(|m| m.expected_hash)
}

fn put(h: &mut Sha256, field: Option<&[u8]>) -> Result<(), StoreError> {
    match field {
        // Length-prefixed (u32 big-endian) so concatenation is unambiguous; NULL is 0xFFFFFFFF.
        None => h.update(u32::MAX.to_be_bytes()),
        Some(b) => {
            let len = u32::try_from(b.len())
                .ok()
                .filter(|l| *l != u32::MAX)
                .ok_or_else(|| StoreError::Tampered("oversized schema entry".into()))?;
            h.update(len.to_be_bytes());
            h.update(b);
        }
    }
    Ok(())
}

fn text<'a>(v: ValueRef<'a>, what: &str) -> Result<&'a [u8], StoreError> {
    match v {
        ValueRef::Text(b) => Ok(b),
        _ => Err(StoreError::Tampered(format!(
            "sqlite_master.{what} is not text"
        ))),
    }
}

/// SHA-256 over `type, name, tbl_name, sql` of every `sqlite_master` row, ordered by type
/// then name.
///
/// # Errors
/// `Sqlite` on a query failure, `Tampered` when a row has an impossible shape.
pub fn schema_hash(conn: &Connection) -> Result<[u8; 32], StoreError> {
    let err = |e| StoreError::sqlite(conn, e);
    let mut stmt = conn
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name")
        .map_err(err)?;
    let mut rows = stmt.query([]).map_err(err)?;
    let mut h = Sha256::new();
    while let Some(row) = rows.next().map_err(err)? {
        put(&mut h, Some(text(row.get_ref(0).map_err(err)?, "type")?))?;
        put(&mut h, Some(text(row.get_ref(1).map_err(err)?, "name")?))?;
        put(
            &mut h,
            Some(text(row.get_ref(2).map_err(err)?, "tbl_name")?),
        )?;
        let sql = match row.get_ref(3).map_err(err)? {
            ValueRef::Null => None,
            v => Some(text(v, "sql")?),
        };
        put(&mut h, sql)?;
    }
    Ok(h.finalize().into())
}
