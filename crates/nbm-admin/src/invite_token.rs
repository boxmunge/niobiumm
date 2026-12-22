//! The invite lifetime bounds check (contract §6.11); tokens, bounds and invite ids live in
//! `nbm_store::invite_token`, shared with `front`.
pub(crate) use nbm_store::invite_token::{
    new_invite_id, InviteToken, INVITE_TTL_DEFAULT, INVITE_TTL_MAX, INVITE_TTL_MIN,
};
use nbm_types::{pointer_push, NbmError};

/// The requested lifetime, or the default; outside the bounds is `invalid_value`.
///
/// # Errors
/// `invalid_value` at `/args/ttl_seconds`.
pub fn invite_ttl(v: Option<i64>) -> Result<i64, NbmError> {
    let Some(ttl) = v else {
        return Ok(INVITE_TTL_DEFAULT);
    };
    if (INVITE_TTL_MIN..=INVITE_TTL_MAX).contains(&ttl) {
        return Ok(ttl);
    }
    Err(NbmError::invalid(
        format!(
            "ttl_seconds is {ttl}; it must be between {INVITE_TTL_MIN} and {INVITE_TTL_MAX} seconds."
        ),
        format!(
            "Pass a ttl_seconds from {INVITE_TTL_MIN} (10 minutes) to {INVITE_TTL_MAX} (14 days), or leave it out for {INVITE_TTL_DEFAULT} (3 days)."
        ),
    )
    .at(pointer_push("/args", "ttl_seconds")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use nbm_types::ErrorCode;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    /// `common.json#/$defs/invite_url`'s pattern, copied.
    const INVITE_URL: &str = "^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*/r/[a-z0-9][a-z0-9-]{0,62}/invite#nbmiv_[A-Za-z0-9_-]{43}$";

    #[test]
    fn invite_tokens_have_contract_shape() {
        let (t, h) = InviteToken::generate().unwrap();
        let (u, _) = InviteToken::generate().unwrap();
        let url = t.url("https://auth.example.com/r/shop");
        let check =
            nbm_testkit::compile(&json!({"type": "string", "pattern": INVITE_URL})).unwrap();
        assert!(check.is_valid(&json!(url)), "{url}");
        let text = url
            .strip_prefix("https://auth.example.com/r/shop/invite#")
            .unwrap();
        assert_eq!(h, <[u8; 32]>::from(Sha256::digest(text.as_bytes())));
        assert_ne!(url, u.url("https://auth.example.com/r/shop"));
        assert_eq!(format!("{t:?}"), "InviteToken(<redacted>)");
        assert_ne!(new_invite_id().unwrap(), new_invite_id().unwrap());
    }

    #[test]
    fn ttl_bounds() {
        assert_eq!(invite_ttl(None).unwrap(), 259_200);
        assert_eq!(invite_ttl(Some(600)).unwrap(), 600);
        assert_eq!(invite_ttl(Some(1_209_600)).unwrap(), 1_209_600);
        for bad in [599, 1_209_601, -1] {
            let e = invite_ttl(Some(bad)).unwrap_err();
            assert_eq!(
                (e.code, e.field.as_deref()),
                (ErrorCode::InvalidValue, Some("/args/ttl_seconds"))
            );
            assert!(
                e.message.contains("600") && e.message.contains("1209600"),
                "{}",
                e.message
            );
        }
    }
}
