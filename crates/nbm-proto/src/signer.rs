//! Signer request and response types (spec §2.4): one JSON object per line.
use nbm_types::RealmId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The token kind a `sign` request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    IdToken,
    AccessToken,
}

/// Every op the signer answers, tagged by `op`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum SignerRequest {
    #[serde(rename = "sign")]
    Sign {
        realm_id: RealmId,
        kind: TokenKind,
        claims: Value,
    },
    #[serde(rename = "key.generate")]
    KeyGenerate { realm_id: RealmId },
    #[serde(rename = "key.activate")]
    KeyActivate { realm_id: RealmId, kid: String },
    #[serde(rename = "key.delete")]
    KeyDelete {
        realm_id: RealmId,
        kids: Vec<String>,
    },
    #[serde(rename = "key.keep_only")]
    KeyKeepOnly {
        realm_id: RealmId,
        kids: Vec<String>,
    },
    #[serde(rename = "key.list")]
    KeyList { realm_id: RealmId },
    #[serde(rename = "realm.register")]
    RealmRegister { realm_id: RealmId, issuer: String },
    #[serde(rename = "realm.drop")]
    RealmDrop { realm_id: RealmId },
    #[serde(rename = "ping")]
    Ping {},
}

impl SignerRequest {
    /// The request's `op` tag on the wire, for messages about it.
    #[must_use]
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::Sign { .. } => "sign",
            Self::KeyGenerate { .. } => "key.generate",
            Self::KeyActivate { .. } => "key.activate",
            Self::KeyDelete { .. } => "key.delete",
            Self::KeyKeepOnly { .. } => "key.keep_only",
            Self::KeyList { .. } => "key.list",
            Self::RealmRegister { .. } => "realm.register",
            Self::RealmDrop { .. } => "realm.drop",
            Self::Ping {} => "ping",
        }
    }
}

/// The refusal codes the signer answers with on the wire (`error.code`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerCode {
    UnknownCaller,
    ForbiddenOp,
    UnknownRealm,
    NoActiveKey,
    BadClaims,
    WrongIss,
    IatSkew,
    LifetimeTooLong,
    TooLarge,
    Throttled,
    NotFound,
    ActiveKey,
    Internal,
    /// A line that is not valid JSON, an unknown op, or a malformed field.
    BadRequest,
}

impl SignerCode {
    pub const ALL: [Self; 14] = [
        Self::UnknownCaller,
        Self::ForbiddenOp,
        Self::UnknownRealm,
        Self::NoActiveKey,
        Self::BadClaims,
        Self::WrongIss,
        Self::IatSkew,
        Self::LifetimeTooLong,
        Self::TooLarge,
        Self::Throttled,
        Self::NotFound,
        Self::ActiveKey,
        Self::Internal,
        Self::BadRequest,
    ];

    /// The code's wire string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownCaller => "unknown_caller",
            Self::ForbiddenOp => "forbidden_op",
            Self::UnknownRealm => "unknown_realm",
            Self::NoActiveKey => "no_active_key",
            Self::BadClaims => "bad_claims",
            Self::WrongIss => "wrong_iss",
            Self::IatSkew => "iat_skew",
            Self::LifetimeTooLong => "lifetime_too_long",
            Self::TooLarge => "too_large",
            Self::Throttled => "throttled",
            Self::NotFound => "not_found",
            Self::ActiveKey => "active_key",
            Self::Internal => "internal",
            Self::BadRequest => "bad_request",
        }
    }
}

impl std::fmt::Display for SignerCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `{"ok":true,"result":..}` or `{"ok":false,"error":{"code","message"}}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Wire", into = "Wire")]
pub enum SignerResponse {
    Ok(Value),
    Err { code: SignerCode, message: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<WireError>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireError {
    code: SignerCode,
    message: String,
}

impl From<SignerResponse> for Wire {
    fn from(r: SignerResponse) -> Self {
        match r {
            SignerResponse::Ok(v) => Wire {
                ok: true,
                result: Some(v),
                error: None,
            },
            SignerResponse::Err { code, message } => Wire {
                ok: false,
                result: None,
                error: Some(WireError { code, message }),
            },
        }
    }
}

impl TryFrom<Wire> for SignerResponse {
    type Error = String;

    fn try_from(w: Wire) -> Result<Self, String> {
        match (w.ok, w.result, w.error) {
            (true, Some(v), None) => Ok(Self::Ok(v)),
            (false, None, Some(e)) => Ok(Self::Err {
                code: e.code,
                message: e.message,
            }),
            (true, _, _) => Err("an ok response needs `result` and no `error`".into()),
            (false, _, _) => Err("an error response needs `error` and no `result`".into()),
        }
    }
}
