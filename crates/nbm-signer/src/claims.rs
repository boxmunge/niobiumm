//! Exact claim schemas for `id_token` and `access_token` (contract §4.5) and
//! the signer's checks on them (spec §2.4).
use nbm_proto::{SignerCode, TokenKind};
use nbm_types::{ClientId, RoleName, Ulid};
use serde_json::{Map, Value};

use crate::SignerError;

pub const MAX_CLAIMS_BYTES: usize = 4096;
const MAX_SKEW: i64 = 60;
const MAX_LIFETIME: i64 = 300;
const MAX_ROLES: usize = 64;
const MAX_NONCE: usize = 512;
const MAX_NAME: usize = 512;

/// What the audit line records about a validated claim set.
pub struct Checked {
    pub sub: String,
    pub aud: String,
    pub jti: Option<String>,
}

/// The JOSE `typ` header value for `kind`.
pub fn typ(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::IdToken => "JWT",
        TokenKind::AccessToken => "at+jwt",
    }
}

/// The kind's wire name.
pub fn wire(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::IdToken => "id_token",
        TokenKind::AccessToken => "access_token",
    }
}

fn bad(msg: impl Into<String>) -> SignerError {
    SignerError::new(SignerCode::BadClaims, msg)
}

struct Claims<'a>(&'a Map<String, Value>);

impl<'a> Claims<'a> {
    fn raw(&self, k: &str) -> Result<&'a Value, SignerError> {
        self.0
            .get(k)
            .ok_or_else(|| bad(format!("claim `{k}` is required")))
    }
    fn str(&self, k: &str) -> Result<&'a str, SignerError> {
        self.raw(k)?
            .as_str()
            .ok_or_else(|| bad(format!("claim `{k}` must be a string")))
    }
    fn int(&self, k: &str) -> Result<i64, SignerError> {
        self.raw(k)?
            .as_i64()
            .ok_or_else(|| bad(format!("claim `{k}` must be an integer")))
    }
    fn opt_str(&self, k: &str, max: usize) -> Result<Option<&'a str>, SignerError> {
        if !self.0.contains_key(k) {
            return Ok(None);
        }
        let s = self.str(k)?;
        if s.is_empty() || s.len() > max {
            return Err(bad(format!("claim `{k}` must be 1 to {max} bytes")));
        }
        Ok(Some(s))
    }
    fn ulid(&self, k: &str) -> Result<&'a str, SignerError> {
        let s = self.str(k)?;
        Ulid::parse(s)
            .map_err(|_| bad(format!("claim `{k}` must be a 26-character lowercase ULID")))?;
        Ok(s)
    }
    fn client_id(&self, k: &str) -> Result<&'a str, SignerError> {
        let s = self.str(k)?;
        ClientId::parse(s).map_err(|_| bad(format!("claim `{k}` must be a client_id")))?;
        Ok(s)
    }
    fn roles(&self) -> Result<(), SignerError> {
        let arr = self
            .raw("roles")?
            .as_array()
            .ok_or_else(|| bad("claim `roles` must be an array"))?;
        if arr.len() > MAX_ROLES {
            return Err(bad(format!(
                "claim `roles` has more than {MAX_ROLES} entries"
            )));
        }
        let names: Vec<&str> = arr
            .iter()
            .map(|v| {
                v.as_str()
                    .filter(|s| RoleName::parse(s).is_ok())
                    .ok_or_else(|| bad("claim `roles` entries must be role names"))
            })
            .collect::<Result<_, _>>()?;
        if !names.iter().zip(names.iter().skip(1)).all(|(a, b)| a < b) {
            return Err(bad("claim `roles` must be sorted and without duplicates"));
        }
        Ok(())
    }
    fn only(&self, required: &[&str], optional: &[&str]) -> Result<(), SignerError> {
        if let Some(k) = self
            .0
            .keys()
            .find(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
        {
            return Err(bad(format!("claim `{k}` is not allowed in this token")));
        }
        for k in required {
            self.raw(k)?;
        }
        Ok(())
    }
}

/// Validates `claims` for `kind` against the realm's `issuer` and the clock.
pub fn validate(
    kind: TokenKind,
    claims: &Value,
    issuer: &str,
    now: i64,
) -> Result<Checked, SignerError> {
    let size = serde_json::to_vec(claims).map_or(usize::MAX, |b| b.len());
    if size > MAX_CLAIMS_BYTES {
        return Err(SignerError::new(
            SignerCode::TooLarge,
            format!("the claim set is larger than {MAX_CLAIMS_BYTES} bytes"),
        ));
    }
    let obj = claims
        .as_object()
        .ok_or_else(|| bad("claims must be a JSON object"))?;
    let c = Claims(obj);
    let aud = c.client_id("aud")?;
    c.ulid("sub")?;
    let jti = match kind {
        TokenKind::IdToken => {
            c.only(
                &[
                    "iss",
                    "sub",
                    "aud",
                    "azp",
                    "exp",
                    "iat",
                    "auth_time",
                    "amr",
                    "sid",
                    "roles",
                ],
                &["nonce", "name"],
            )?;
            if c.client_id("azp")? != aud {
                return Err(bad("claim `azp` must equal `aud`"));
            }
            c.opt_str("nonce", MAX_NONCE)?;
            c.opt_str("name", MAX_NAME)?;
            c.ulid("sid")?;
            let amr = c.raw("amr")?;
            if amr != &serde_json::json!(["hwk", "user"])
                && amr != &serde_json::json!(["swk", "user"])
            {
                return Err(bad(
                    "claim `amr` must be [\"hwk\",\"user\"] or [\"swk\",\"user\"]",
                ));
            }
            None
        }
        TokenKind::AccessToken => {
            c.only(
                &[
                    "iss",
                    "sub",
                    "aud",
                    "client_id",
                    "exp",
                    "iat",
                    "jti",
                    "scope",
                    "auth_time",
                    "roles",
                    "gid",
                ],
                &["sid"],
            )?;
            if c.client_id("client_id")? != aud {
                return Err(bad("claim `client_id` must equal `aud`"));
            }
            c.ulid("gid")?;
            if obj.contains_key("sid") {
                c.ulid("sid")?;
            }
            scope(c.str("scope")?)?;
            Some(c.ulid("jti")?.to_owned())
        }
    };
    c.roles()?;
    let (iat, exp, auth_time) = (c.int("iat")?, c.int("exp")?, c.int("auth_time")?);
    if auth_time > iat {
        return Err(bad("claim `auth_time` must not be after `iat`"));
    }
    if c.str("iss")? != issuer {
        return Err(SignerError::new(
            SignerCode::WrongIss,
            "claim `iss` is not the issuer registered for this realm",
        ));
    }
    if iat.abs_diff(now) > MAX_SKEW.unsigned_abs() {
        return Err(SignerError::new(
            SignerCode::IatSkew,
            format!("claim `iat` is more than {MAX_SKEW} seconds from the signer's clock"),
        ));
    }
    match exp.checked_sub(iat) {
        Some(d) if d > MAX_LIFETIME => Err(SignerError::new(
            SignerCode::LifetimeTooLong,
            format!("`exp` - `iat` is more than {MAX_LIFETIME} seconds"),
        )),
        Some(d) if d > 0 => Ok(()),
        _ => Err(bad("claim `exp` must be after `iat`")),
    }?;
    Ok(Checked {
        sub: c.str("sub")?.to_owned(),
        aud: aud.to_owned(),
        jti,
    })
}

fn scope(s: &str) -> Result<(), SignerError> {
    let toks: Vec<&str> = s.split(' ').collect();
    let known = |t: &&str| matches!(*t, "openid" | "profile" | "offline_access");
    let distinct = toks
        .iter()
        .enumerate()
        .all(|(i, t)| !toks.iter().take(i).any(|p| p == t));
    if !toks.iter().all(known) || !distinct {
        return Err(bad(
            "claim `scope` must be distinct, space-separated openid, profile, offline_access",
        ));
    }
    if !toks.contains(&"openid") {
        return Err(bad("claim `scope` must contain `openid`"));
    }
    Ok(())
}
