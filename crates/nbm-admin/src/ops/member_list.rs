//! `member.list` (contract §6.12). A read: it takes no lock, as reads never wait for
//! writes. Its result is personal data and is never logged.
use super::read::resolve;
use super::realm_op::ready;
use crate::ctx::Ctx;
use crate::envelope::parse_args;
use crate::server::MAX_LINE;
use crate::timefmt::rfc3339;
use nbm_store::members::{list_members, listing_role_rows, listing_size, pending_invites};
use nbm_store::{open_store, OpenMode};
use nbm_types::{ErrorCode, NbmError, RealmSlug};
use serde::Deserialize;
use serde_json::{json, Value};

/// The most members and pending invites one reply carries: the reply is built in memory,
/// and admin's memory is small.
pub const LISTING_MAX: u64 = 10_000;

fn too_many(realm: &RealmSlug, n: u64) -> NbmError {
    NbmError::new(
        ErrorCode::CapExceeded,
        None,
        format!("Realm {realm} has {n} members and pending invites; member.list answers for at most {LISTING_MAX}."),
        "Void pending invites or remove members, then list again.",
    )
}

/// Room left in the answer line for the envelope around `result`: `v`, `ok` and an `id` of
/// at most 64 characters, each escaped to at most 6 bytes.
const ENVELOPE_RESERVE: usize = 1_024;
/// The most bytes the encoded `result` may take, so the answer fits one line (§6.1).
const RESULT_MAX: usize = MAX_LINE - ENVELOPE_RESERVE;

/// The most role assignments a reply can carry: each takes at least four bytes (`"a",`), so
/// more could never fit [`RESULT_MAX`]. Counted before any is read.
fn role_rows_max() -> u64 {
    u64::try_from(RESULT_MAX)
        .unwrap_or(u64::MAX)
        .checked_div(4)
        .unwrap_or(0)
}

fn too_long(realm: &RealmSlug) -> NbmError {
    NbmError::new(
        ErrorCode::CapExceeded,
        None,
        format!("Realm {realm}'s members and pending invites take more than the {MAX_LINE} bytes member.list answers in one line."),
        "Void pending invites, remove members or assign fewer roles, then list again.",
    )
}

/// Counts what serialising a value would write, without keeping it.
struct Counter(usize);

impl std::io::Write for Counter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(b.len());
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Builds the result one entry at a time, keeping a running count of its encoded size,
/// and stops as soon as it would pass [`RESULT_MAX`].
struct Budget {
    bytes: usize,
}

impl Budget {
    fn new() -> Self {
        // `{"members":[],"pending_invites":[]}`
        Self { bytes: 35 }
    }

    fn push(&mut self, out: &mut Vec<Value>, v: Value) -> Result<bool, NbmError> {
        let mut c = Counter(0);
        serde_json::to_writer(&mut c, &v).map_err(|e| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                format!("A member.list entry couldn't be encoded ({e})."),
                "Report this as a bug.",
            )
        })?;
        // One comma before every entry after the first.
        let comma = usize::from(!out.is_empty());
        self.bytes = self.bytes.saturating_add(c.0).saturating_add(comma);
        out.push(v);
        Ok(self.bytes <= RESULT_MAX)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
}

pub async fn member_list(ctx: &Ctx, args: &Value) -> Result<Value, NbmError> {
    let Args { realm } = parse_args(args)?;
    let (id, _, _) = resolve(ctx, &realm)?;
    let (paths, now) = (ctx.paths.clone(), ctx.clock.now());
    ctx.pool
        .run(move || {
            ready(&paths, &id, now)?;
            let store = open_store(&paths.store(&id), &id, OpenMode::Admin)?;
            let listed = store.read_tx(|tx| {
                let n = listing_size(tx, now)?;
                if n > LISTING_MAX {
                    return Ok(Err(too_many(&realm, n)));
                }
                if listing_role_rows(tx)? > role_rows_max() {
                    return Ok(Err(too_long(&realm)));
                }
                Ok(Ok((list_members(tx)?, pending_invites(tx, now)?)))
            })?;
            let (members, invites) = listed?;
            let mut size = Budget::new();
            let mut out_members = Vec::with_capacity(members.len());
            for m in members {
                let v = json!({
                        "user_id": m.user_id,
                        "display_name": m.display_name,
                        "state": m.state.as_str(),
                        "roles": m.roles,
                        "realm_admin": m.realm_admin,
                        "passkeys": m.passkeys,
                        "last_sign_in_at": m.last_sign_in_at.map(rfc3339).transpose()?,
                        "created_at": rfc3339(m.created_at)?,
                });
                if !size.push(&mut out_members, v)? {
                    return Err(too_long(&realm));
                }
            }
            let mut out_invites = Vec::with_capacity(invites.len());
            for i in invites {
                let v = json!({
                        "invite_id": i.invite_id,
                        "roles": i.roles,
                        "realm_admin": i.realm_admin,
                        "expires_at": rfc3339(i.expires_at)?,
                        "for_user_id": i.for_user_id,
                });
                if !size.push(&mut out_invites, v)? {
                    return Err(too_long(&realm));
                }
            }
            Ok(json!({"members": out_members, "pending_invites": out_invites}))
        })
        .await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn running_size_matches_the_encoded_result() {
        let mut size = Budget::new();
        let (mut m, mut i) = (Vec::new(), Vec::new());
        assert_eq!(
            size.bytes,
            json!({"members": [], "pending_invites": []})
                .to_string()
                .len()
        );
        for n in 0..3 {
            assert!(size
                .push(&mut m, json!({"user_id": n, "display_name": "Zoë \"Z\"\n"}))
                .unwrap());
        }
        assert!(size
            .push(&mut i, json!({"invite_id": "inv", "roles": ["a", "b"]}))
            .unwrap());
        let whole = json!({"members": m, "pending_invites": i}).to_string();
        assert_eq!(size.bytes, whole.len());
    }
}
