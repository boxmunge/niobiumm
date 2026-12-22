//! Key facts read from a realm configuration (spec §2.6: keys rotate once the active key is
//! 90 days old).
use nbm_store::{KeyState, RealmConfig};
use nbm_types::{ErrorCode, NbmError};

pub const ROTATE_AFTER_SECS: u64 = 90 * 86_400;
/// A next key is published this long before it may become active, and a retiring key stays
/// published this long before it is retired (spec §2.6).
pub const PUBLISHED_SECS: u64 = 86_400;

/// Whether the scheduled rotation is due: the active key is 90 days old and `next` has been
/// published for at least 24 hours.
#[must_use]
pub fn rotation_due(k: &KeyInfo, now: u64) -> bool {
    now >= k.active_since.saturating_add(ROTATE_AFTER_SECS)
        && now >= k.next_since.saturating_add(PUBLISHED_SECS)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub active_kid: String,
    pub next_kid: String,
    pub active_since: u64,
    /// When the next key was added to the configuration (and so to the published key set).
    pub next_since: u64,
}

fn damaged(what: &str) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!("The realm configuration has {what}."),
        "Restore the realm from a snapshot; its configuration is damaged.",
    )
}

/// The active and next keys.
///
/// # Errors
/// `internal` when the configuration lacks an active key (with an activation time) or a next key.
pub fn key_info(cfg: &RealmConfig) -> Result<KeyInfo, NbmError> {
    let of = |state| cfg.keys.iter().find(|k| k.state == state);
    let active = of(KeyState::Active).ok_or_else(|| damaged("no active key"))?;
    let next = of(KeyState::Next).ok_or_else(|| damaged("no next key"))?;
    Ok(KeyInfo {
        active_kid: active.kid.clone(),
        next_kid: next.kid.clone(),
        next_since: next.created_at,
        active_since: active
            .activated_at
            .ok_or_else(|| damaged("an active key with no activation time"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(active_since: u64, next_since: u64) -> KeyInfo {
        KeyInfo {
            active_kid: "a".into(),
            next_kid: "n".into(),
            active_since,
            next_since,
        }
    }

    #[test]
    fn rotation_needs_90_days_and_a_next_published_for_24h() {
        let k = info(1000, 1000);
        let due = 1000 + ROTATE_AFTER_SECS;
        assert!(!rotation_due(&k, due - 1));
        assert!(rotation_due(&k, due));
        // A next key younger than 24 h waits, even though the active key is old enough.
        let young = info(1000, due - 10);
        assert!(!rotation_due(&young, due));
        assert!(rotation_due(&young, due - 10 + PUBLISHED_SECS));
    }
}
