//! Stateless form tokens (spec §2.3): `expiry "." b64url(HMAC(key, "form" || purpose ||
//! realm_id || sha256(bound cookie) || expiry))`, valid for 10 minutes and reusable within that
//! time. The `Origin` check stops cross-site use; the cookie binding stops use from another
//! browser.
use super::mac::MacKey;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_types::{NbmError, RealmId};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// How long a form token lives, in seconds.
pub const FORM_TOKEN_TTL: i64 = 600;
/// The MAC label for form tokens.
const LABEL: &[u8] = b"form";
/// The longest expiry `verify` will parse (`i64::MAX` has 19 digits).
const MAX_EXPIRY_DIGITS: usize = 19;
/// The length of the token's tag: 32 MAC bytes in unpadded base64url.
const TAG_B64_LEN: usize = 43;

/// The value of the cookie a form token is bound to. Never empty, so a token can't be issued
/// or verified without a per-browser binding. `Debug` never shows the value.
#[derive(Clone, Copy)]
pub struct BoundCookie<'a>(&'a str);

impl<'a> BoundCookie<'a> {
    /// # Errors
    /// `invalid_value` when `value` is empty: the request carries no cookie to bind to.
    pub fn new(value: &'a str) -> Result<Self, NbmError> {
        if value.is_empty() {
            return Err(NbmError::invalid(
                "A form token needs a non-empty cookie to bind to",
                "Reload the page so the browser receives its cookie, then try again.",
            ));
        }
        Ok(Self(value))
    }
}

impl std::fmt::Debug for BoundCookie<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BoundCookie(..)")
    }
}

/// What a form token authorises. No label is a prefix of another, so the MAC input is
/// unambiguous.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormPurpose {
    CeremonyStart,
    CeremonyFinish,
    Account,
    Admin,
    EndSession,
    GateSignout,
    AddStart,
    AddFinish,
    ReauthStart,
    ReauthFinish,
    /// The enrolment page's "Continue as", bound to the session cookie.
    Enrolment,
}

impl FormPurpose {
    pub const ALL: [FormPurpose; 11] = [
        Self::CeremonyStart,
        Self::CeremonyFinish,
        Self::Account,
        Self::Admin,
        Self::EndSession,
        Self::GateSignout,
        Self::AddStart,
        Self::AddFinish,
        Self::ReauthStart,
        Self::ReauthFinish,
        Self::Enrolment,
    ];

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::CeremonyStart => "ceremony_start",
            Self::CeremonyFinish => "ceremony_finish",
            Self::Account => "account",
            Self::Admin => "admin",
            Self::EndSession => "end_session",
            Self::GateSignout => "gate_signout",
            Self::AddStart => "add_start",
            Self::AddFinish => "add_finish",
            Self::ReauthStart => "reauth_start",
            Self::ReauthFinish => "reauth_finish",
            Self::Enrolment => "enrolment",
        }
    }
}

/// Issues and verifies form tokens.
pub struct FormToken;

fn tag(
    key: &MacKey,
    purpose: FormPurpose,
    realm_id: &RealmId,
    bound: BoundCookie<'_>,
    expiry: &str,
) -> [u8; 32] {
    let realm = realm_id.to_string();
    let bound_hash: [u8; 32] = Sha256::digest(bound.0.as_bytes()).into();
    key.mac(
        LABEL,
        &[
            purpose.label().as_bytes(),
            realm.as_bytes(),
            &bound_hash,
            expiry.as_bytes(),
        ],
    )
}

impl FormToken {
    /// A token for `purpose` in `realm_id`, bound to `bound_cookie`'s value, expiring at
    /// `now + 600`.
    #[must_use]
    pub fn issue(
        key: &MacKey,
        purpose: FormPurpose,
        realm_id: &RealmId,
        bound_cookie: BoundCookie<'_>,
        now: i64,
    ) -> String {
        // Clock values are Unix seconds; saturation is unreachable in practice and only
        // shortens a token's life.
        let expiry = now.saturating_add(FORM_TOKEN_TTL).to_string();
        let t = tag(key, purpose, realm_id, bound_cookie, &expiry);
        format!("{expiry}.{}", URL_SAFE_NO_PAD.encode(t))
    }

    /// True when `token` was issued by `key` for exactly this purpose, realm and bound cookie
    /// and `now` is before its expiry. The MAC is compared in constant time.
    #[must_use]
    pub fn verify(
        key: &MacKey,
        purpose: FormPurpose,
        realm_id: &RealmId,
        bound_cookie: BoundCookie<'_>,
        token: &str,
        now: i64,
    ) -> bool {
        let Some((expiry, tag_b64)) = token.split_once('.') else {
            return false;
        };
        // Plain decimal only: no sign, no whitespace, bounded length.
        if expiry.is_empty()
            || expiry.len() > MAX_EXPIRY_DIGITS
            || !expiry.bytes().all(|c| c.is_ascii_digit())
        {
            return false;
        }
        let Ok(exp) = expiry.parse::<i64>() else {
            return false;
        };
        if tag_b64.len() != TAG_B64_LEN {
            return false;
        }
        let Ok(given) = URL_SAFE_NO_PAD.decode(tag_b64) else {
            return false;
        };
        let expected = tag(key, purpose, realm_id, bound_cookie, expiry);
        let mac_ok = bool::from(expected.as_slice().ct_eq(given.as_slice()));
        mac_ok && now < exp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bc(s: &str) -> BoundCookie<'_> {
        BoundCookie::new(s).unwrap()
    }

    #[test]
    fn empty_bound_cookie_refused() {
        let e = BoundCookie::new("").unwrap_err();
        assert_eq!(e.code, nbm_types::ErrorCode::InvalidValue);
        assert_eq!(format!("{:?}", bc("secret")), "BoundCookie(..)");
    }

    #[test]
    fn form_tag_must_be_exactly_43_chars() {
        let k = MacKey::generate().unwrap();
        let r = realm(1);
        let p = FormPurpose::Admin;
        let t = FormToken::issue(&k, p, &r, bc("c"), 1_000);
        let (exp, tag) = t.split_once('.').unwrap();
        assert_eq!(tag.len(), 43);
        for bad in [
            format!("{exp}.{tag}A"),
            format!("{exp}.{}", tag.get(..42).unwrap()),
            format!("{exp}.{tag}=="),
        ] {
            assert!(!FormToken::verify(&k, p, &r, bc("c"), &bad, 1_000), "{bad}");
        }
    }

    fn realm(n: u8) -> RealmId {
        RealmId::parse(&format!("rlm_01jf00000000000000000000{n:02}")).unwrap()
    }

    #[test]
    fn form_token_bound_to_cookie_purpose_realm() {
        let k = MacKey::generate().unwrap();
        let (r, r2) = (realm(1), realm(2));
        let p = FormPurpose::Account;
        let t = FormToken::issue(&k, p, &r, bc("cookie-a"), 1_000);
        assert!(t.starts_with("1600."));
        assert!(FormToken::verify(&k, p, &r, bc("cookie-a"), &t, 1_000));
        assert!(
            FormToken::verify(&k, p, &r, bc("cookie-a"), &t, 1_599),
            "reusable within lifetime"
        );
        assert!(!FormToken::verify(&k, p, &r, bc("cookie-b"), &t, 1_000));
        assert!(!FormToken::verify(
            &k,
            FormPurpose::Admin,
            &r,
            bc("cookie-a"),
            &t,
            1_000
        ));
        assert!(!FormToken::verify(&k, p, &r2, bc("cookie-a"), &t, 1_000));
        assert!(!FormToken::verify(&k, p, &r, bc("cookie-a"), &t, 1_600));
        let other = MacKey::generate().unwrap();
        assert!(!FormToken::verify(&other, p, &r, bc("cookie-a"), &t, 1_000));
    }

    #[test]
    fn form_token_expiry_cannot_be_edited_or_malformed() {
        let k = MacKey::generate().unwrap();
        let r = realm(1);
        let p = FormPurpose::GateSignout;
        let t = FormToken::issue(&k, p, &r, bc("c"), 1_000);
        let (_, tag) = t.split_once('.').unwrap();
        for e in [
            "9999",
            "+1600",
            "01600",
            " 1600",
            "1600 ",
            "-1",
            "",
            "99999999999999999999",
        ] {
            assert!(
                !FormToken::verify(&k, p, &r, bc("c"), &format!("{e}.{tag}"), 1_000),
                "{e}"
            );
        }
        for junk in [
            "",
            ".",
            "1600",
            "1600.",
            &format!("{t}.x"),
            &format!("{t}="),
        ] {
            assert!(
                !FormToken::verify(&k, p, &r, bc("c"), junk, 1_000),
                "{junk}"
            );
        }
    }

    #[test]
    fn form_labels_are_prefix_free() {
        for a in FormPurpose::ALL {
            for b in FormPurpose::ALL {
                if a != b {
                    assert!(!b.label().starts_with(a.label()), "{a:?} / {b:?}");
                }
            }
        }
    }
}
