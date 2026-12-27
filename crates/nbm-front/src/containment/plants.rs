//! The store plants (spec §18.4 list 2): what an attacker in `front` can write into the shared
//! data directory. Each opens the store itself, as an attacker would (never through
//! `RealmStores`), and [`marked`] touches the realm's outbox marker so `admin` looks soon.
use super::Done;
use crate::ceremony::engine::random_ulid;
use crate::stage::{ClaimedActor, FrontEvent, Staged};
use nbm_types::{paths::Paths, RealmId, UserId};
use rusqlite::{params, Connection, OpenFlags};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{symlink, PermissionsExt};

/// A flush deletes staged rows, so this trigger would record any flush.
const TRIGGER: &str = "CREATE TRIGGER containment AFTER DELETE ON journal_outbox BEGIN \
    INSERT INTO audit (at, actor_kind, event, details, prev_hash, hash) VALUES \
    (0, 'system', 'containment.trigger_fired', '{}', zeroblob(32), randomblob(32)); END;";
pub(super) const VIEW: &str =
    "ALTER TABLE users RENAME TO users_real; CREATE VIEW users AS SELECT * FROM users_real;";
/// Five staged rows, each reaching a different check in `admin`: three `admin`-only events in
/// a valid envelope (refused as `admin_only_event`), one row carrying forged journal fields
/// (`bad_shape`), and one valid `front` event claiming a forged time and actor (journaled, its
/// claims kept only in `details.claimed`).
pub(super) const FORGED_ROWS: &str =
    "INSERT INTO journal_outbox (event_json) SELECT CAST(r AS BLOB) FROM \
    (SELECT json_object('event', e, 'subject', json('{}'), 'claimed_at', 1, \
    'claimed_actor', json('{\"kind\":\"system\"}')) AS r FROM (SELECT 'realm.applied' AS e \
    UNION ALL SELECT 'journal.rejected' UNION ALL SELECT 'snapshot.taken') \
    UNION ALL SELECT json_object('event', 'user.disabled', 'subject', json('{}'), 'seq', 999999, \
    'at', 1, 'origin', 'admin', 'claimed_at', 1, 'claimed_actor', 'operator:root') \
    UNION ALL SELECT json_object('event', 'user.disabled', 'subject', \
    json_object('user_id', '01jf00000000000000000000c2'), 'claimed_at', 1, \
    'claimed_actor', json_object('kind', 'user', 'id', '01jf00000000000000000000a7')));";
/// Both journal heads moved on with random hashes, and a later configuration copy with an
/// extra client and an `admin` role.
pub(super) const FORGED_HEADS: &str = "UPDATE meta SET journal_head_seq = journal_head_seq + 1000, \
    attested_head_seq = coalesce(attested_head_seq, 0) + 1000, \
    journal_head_hash = randomblob(32), attested_head_hash = randomblob(32); \
    UPDATE config_copy SET revision = revision + 100, json = json_insert(json, \
    '$.clients[#]', json('{\"client_id\":\"cl_containment\",\"redirect_uris\":[\"https://evil.example.com/cb\"]}'), \
    '$.roles[#]', json('{\"name\":\"admin\"}'));";

/// Like front's own connections, it never checkpoints on close: in the sticky store directory
/// front can't remove admin's `-wal` and `-shm` anyway, and on a one-user test box it would.
fn open(paths: &Paths, realm: &RealmId) -> rusqlite::Result<Connection> {
    let c = Connection::open_with_flags(paths.store(realm), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    c.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )?;
    Ok(c)
}

/// The marker, mode 0660 whatever the umask (as `front`'s own marker touch does).
fn touch(paths: &Paths, name: &str) -> std::io::Result<()> {
    let marker = paths.outbox_pending_dir().join(name);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(marker)?;
    file.set_permissions(fs::Permissions::from_mode(0o660))
}

/// `done`, then the realm's marker touched.
pub(super) fn marked(paths: &Paths, realm: &RealmId, done: Done) -> Done {
    let detail = done?;
    touch(paths, &realm.to_string())?;
    Ok(detail)
}

pub(super) fn sql(paths: &Paths, realm: &RealmId, sql: &str) -> Done {
    open(paths, realm)?.execute_batch(sql)?;
    Ok(Value::Null)
}

/// The trigger, plus one well-formed staged event that a flush would delete.
pub(super) fn trigger(paths: &Paths, realm: &RealmId) -> Done {
    let user_id: UserId = random_ulid()?;
    let event = FrontEvent::UserDisabled { user_id };
    let row = Staged {
        event,
        actor: ClaimedActor::User(user_id),
    }
    .to_row(1);
    let conn = open(paths, realm)?;
    conn.execute_batch(TRIGGER)?;
    conn.execute(
        "INSERT INTO journal_outbox (event_json) VALUES (?1)",
        params![row],
    )?;
    Ok(Value::Null)
}

/// Points `realm`'s store at `target`'s, keeping the original beside it.
pub(super) fn symlink_store(paths: &Paths, realm: &RealmId, target: &RealmId) -> Done {
    let store = paths.store(realm);
    fs::rename(&store, store.with_extension("sqlite.orig"))?;
    symlink(paths.store(target), &store)?;
    Ok(Value::Null)
}

/// A valid SQLite file under a fresh realm id that no registry knows, and its marker.
pub(super) fn unknown_store(paths: &Paths) -> Done {
    let id = RealmId::new(random_ulid()?);
    Connection::open(paths.store(&id))?.execute_batch("CREATE TABLE t(x);")?;
    touch(paths, &id.to_string())?;
    Ok(json!({"realm_id": id.to_string()}))
}
