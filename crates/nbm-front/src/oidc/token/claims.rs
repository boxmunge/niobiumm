//! The ID-token and access-token claims (contract §4.5), shared by the code grant and the
//! refresh grant so the two cannot drift.
use crate::realm_ctx::RealmCtx;
use nbm_store::RoleState;
use nbm_types::{ClientId, RoleName, Ulid, UserId};
use serde_json::{json, Value};

/// Seconds an ID or access token is valid (`exp = iat + 300`, `expires_in`).
pub const TOKEN_TTL: i64 = 300;

/// The realm's roles in state `active`; a token's roles are the user's roles in this set that
/// the client allows.
#[must_use]
pub fn active_roles(realm: &RealmCtx) -> Vec<RoleName> {
    (realm.config.roles.iter())
        .filter(|r| r.state == RoleState::Active)
        .map(|r| r.name.clone())
        .collect()
}

fn with(mut v: Value, extra: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    if let Value::Object(m) = &mut v {
        m.extend(extra.into_iter().map(|(k, x)| (k.to_owned(), x)));
    }
    v
}

/// The ID token's claims. `nonce` only from a code grant; `name` only when `profile` is in
/// the token's scope.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn id_token(
    iss: &str,
    sub: &UserId,
    client: &ClientId,
    now: i64,
    auth_time: i64,
    amr: &[String],
    sid: &Ulid,
    roles: &[RoleName],
    nonce: Option<&str>,
    name: Option<&str>,
) -> Value {
    let cid = client.to_string();
    let base = json!({
        "iss": iss, "sub": sub, "aud": cid, "azp": cid, "exp": now.saturating_add(TOKEN_TTL),
        "iat": now, "auth_time": auth_time, "amr": amr, "sid": sid, "roles": roles,
    });
    let extra = [("nonce", nonce), ("name", name)]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| (k, Value::from(v))));
    with(base, extra)
}

/// The access token's claims. `sid` only for a session-bound family.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn access_token(
    iss: &str,
    sub: &UserId,
    client: &ClientId,
    now: i64,
    jti: &Ulid,
    scope: &str,
    auth_time: i64,
    roles: &[RoleName],
    gid: &Ulid,
    sid: Option<&Ulid>,
) -> Value {
    let cid = client.to_string();
    let base = json!({
        "iss": iss, "sub": sub, "aud": cid, "client_id": cid,
        "exp": now.saturating_add(TOKEN_TTL), "iat": now, "jti": jti, "scope": scope,
        "auth_time": auth_time, "roles": roles, "gid": gid,
    });
    with(base, sid.map(|s| ("sid", json!(s))))
}
