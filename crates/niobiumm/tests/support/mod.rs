#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! Scenario helpers shared by the end-to-end tests: spec builders and direct store seeding.
pub mod admin_page;
pub mod browser;
pub mod oidc;
pub mod restore;
use base64::Engine;
use nbm_testkit::Harness;
use serde_json::{json, Value};

pub const BIN: &str = env!("CARGO_BIN_EXE_niobiumm");
pub const USER: &str = "01jf0000000000000000000005";

pub fn client(label: &str, host: &str, roles: &[&str], routes: Value) -> Value {
    json!({"label": label, "redirect_uris": [format!("https://{host}/auth/callback")],
           "post_logout_redirect_uris": [], "allowed_roles": roles, "gate_routes": routes})
}

/// A realm spec on `auth.example.com` with one app client and one gate route.
pub fn spec(name: &str, host: &str) -> Value {
    json!({
        "auth_host": "auth.example.com",
        "display_name": name,
        "roles": ["admin", "member"],
        "clients": [client(name, host, &["admin", "member"],
            json!([{"host": host, "route_id": "web-admin", "roles": ["admin"]}]))]
    })
}

pub fn apply_args(realm: &str, revision: u64, spec: Value, mint_for: Option<&str>) -> Value {
    let mut a = json!({"realm": realm, "expected_revision": revision, "spec": spec});
    if let Some(m) = mint_for {
        a["mint_for"] = json!(m);
    }
    a
}

/// A distinct "PNG" for each `n`: the signature is all `asset.put` looks at.
pub fn png(n: u32) -> Vec<u8> {
    let mut b = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    b.extend_from_slice(&n.to_be_bytes());
    b
}

pub fn put_asset(h: &Harness, realm: &str, n: u32) -> String {
    let data = base64::engine::general_purpose::STANDARD.encode(png(n));
    h.admin("asset.put", json!({"realm": realm, "data": data}))["sha256"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Runs `sql` against the realm's store, as `front` would write it.
pub fn sql(h: &Harness, realm_id: &str, sql: &str) {
    let path = h.lib(&format!("data/realms/{realm_id}.sqlite"));
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

/// Waits until `admin` has flushed every staged event of the box's one realm into its journal;
/// panics after 20 s.
pub fn wait_flushed(h: &Harness) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let pending = || {
        h.admin("health", json!({}))["realms"][0]["journal_pending"]
            .as_i64()
            .unwrap()
    };
    while pending() != 0 {
        assert!(
            std::time::Instant::now() < until,
            "the journal never flushed"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Journal conformance (contract v2 §9.5): every line of the box's one realm journal and of
/// the instance journal matches its line schema and the prose rules, checked by
/// `nbm_testkit::journal`, which shares no code with the writer. Call it after
/// [`wait_flushed`].
pub fn journal_lines_match_contract_schema(h: &Harness) {
    use nbm_testkit::journal::{assert_file_valid, JournalKind};
    let realm_id = h.admin("health", json!({}))["realms"][0]["realm_id"]
        .as_str()
        .expect("one realm")
        .to_owned();
    let realm = assert_file_valid(
        &h.lib(&format!("journal/{realm_id}.jsonl")),
        JournalKind::Realm,
    );
    assert!(
        realm > 1,
        "the realm journal holds more than its first line"
    );
    assert_file_valid(&h.lib("journal/instance.jsonl"), JournalKind::Instance);
}

/// A user and live refresh families: two of `cid`, one of a client the configuration doesn't
/// know, and one already revoked. Written straight to the store, as `front` would.
pub fn seed_families(h: &Harness, realm_id: &str, cid: &str) {
    let fam = |f: &str, gid: &str, client: &str| {
        format!("INSERT INTO families (family_id, public_gid, client_id, user_id, session_hash, offline, scope, created_at, idle_expires_at, absolute_expires_at) VALUES ('{f}', '{gid}', '{client}', '{USER}', zeroblob(32), 0, 'openid', 1, 9999999999, 9999999999);")
    };
    sql(
        h,
        realm_id,
        &format!(
            "INSERT INTO users VALUES ('{USER}', x'00112233445566778899aabbccddeeff', 'u', 'active', 0, 1, 1);
             {} {} {}
             INSERT INTO families (family_id, public_gid, client_id, user_id, session_hash, offline, scope, created_at, idle_expires_at, absolute_expires_at, revoked_at, revoke_reason)
             VALUES ('f4', '01jf0000000000000000000009', '{cid}', '{USER}', zeroblob(32), 0, 'openid', 1, 9999999999, 9999999999, 5, 'logout');",
            fam("f1", "01jf0000000000000000000006", cid),
            fam("f2", "01jf0000000000000000000007", cid),
            fam("f3", "01jf0000000000000000000008", "cl_01jf0000000000000000000099"),
        ),
    );
}

/// Gives the seeded user the roles in `roles` (a user must exist: see `seed_families`).
pub fn seed_roles(h: &Harness, realm_id: &str, roles: &[&str]) {
    let values: Vec<String> = roles.iter().map(|r| format!("('{USER}', '{r}')")).collect();
    sql(
        h,
        realm_id,
        &format!(
            "INSERT OR IGNORE INTO users VALUES ('{USER}', randomblob(16), 'u', 'active', 0, 1, 1);
             INSERT INTO user_roles VALUES {};",
            values.join(", ")
        ),
    );
}

/// Member ids of [`seed_members`]: `MEMBER` is a non-admin with holdings, `ADMIN` has a passkey.
pub const MEMBER: &str = "01jf1000000000000000000001";
pub const ADMIN: &str = "01jf1000000000000000000002";

/// A non-admin member with sessions, families and invites, and a realm admin with a passkey.
pub fn seed_members(h: &Harness, realm_id: &str) {
    let mut s = nbm_testkit::seed::member_sql(MEMBER, "member", false, 1, 1);
    s.push_str(&nbm_testkit::seed::member_sql(ADMIN, "admin", true, 1, 1));
    s.push_str(&nbm_testkit::seed::holdings_sql(MEMBER, ADMIN));
    sql(h, realm_id, &s);
}
