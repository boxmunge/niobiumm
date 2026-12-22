//! Transaction cookies (spec §2.3, contract §7): `b64url(payload) "." b64url(HMAC(key,
//! label || payload))`. The payload names its purpose, realm and host; `open` refuses any
//! mismatch, a bad MAC, an expired value and one created before the realm's restore.
use super::mac::MacKey;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_types::{canonical_json, ErrorCode, Host, NbmError, RealmId, RealmSlug};
use serde::Deserialize;
use serde_json::Value;

/// The largest cookie value `seal` produces and `open` reads (bytes).
pub const MAX_COOKIE_VALUE: usize = 3800;
/// The length of a transaction id: 128 random bits in unpadded base64url.
pub const TXN_ID_LEN: usize = 22;

/// What a transaction cookie is for. The label is bound into the MAC and the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxnPurpose {
    /// The gate transaction on a protected host (`__Host-bm-gate-txn`).
    GateTxn,
    /// A pending authorization request on an auth host (`__Host-nbm-authz-<realm>`).
    Authz,
}

impl TxnPurpose {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::GateTxn => "gate-txn",
            Self::Authz => "authz",
        }
    }

    /// The cookie's name. The gate transaction's name doesn't depend on the realm.
    #[must_use]
    pub fn cookie_name(&self, slug: &RealmSlug) -> String {
        match self {
            Self::GateTxn => "__Host-bm-gate-txn".to_owned(),
            Self::Authz => format!("__Host-nbm-authz-{slug}"),
        }
    }

    fn from_label(s: &str) -> Option<Self> {
        [Self::GateTxn, Self::Authz]
            .into_iter()
            .find(|p| p.label() == s)
    }
}

/// A transaction cookie's payload. `Debug` omits `id` and `data`.
#[derive(Clone)]
pub struct TxnPayload {
    pub purpose: TxnPurpose,
    pub realm_id: RealmId,
    pub host: Host,
    /// 128 random bits, unpadded base64url (22 characters); see [`TxnPayload::new_id`].
    pub id: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub data: Value,
}

impl std::fmt::Debug for TxnPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxnPayload")
            .field("purpose", &self.purpose)
            .field("realm_id", &self.realm_id)
            .field("host", &self.host)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl TxnPayload {
    /// A fresh transaction id: 128 bits from the OS CSPRNG.
    ///
    /// # Errors
    /// `internal` when the OS random source fails.
    pub fn new_id() -> Result<String, NbmError> {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).map_err(|e| {
            internal(
                format!("cannot draw a transaction id from the OS random source: {e}"),
                "check that the OS random source is available",
            )
        })?;
        Ok(URL_SAFE_NO_PAD.encode(b))
    }

    fn to_canonical(&self) -> Vec<u8> {
        canonical_json(&serde_json::json!({
            "p": self.purpose.label(),
            "r": self.realm_id.to_string(),
            "h": self.host.as_str(),
            "id": self.id,
            "c": self.created_at,
            "e": self.expires_at,
            "d": self.data,
        }))
    }
}

/// The payload's wire shape; parsed only after the MAC has been checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    p: String,
    r: RealmId,
    h: Host,
    id: String,
    c: i64,
    e: i64,
    d: Value,
}

/// What `open` checks a payload against: the realm being served, the request's `Host`, the
/// current time and the realm's `restore_epoch`, if it has one.
pub struct TxnExpect<'a> {
    pub realm_id: &'a RealmId,
    pub host: &'a Host,
    pub now: i64,
    pub restore_epoch: Option<i64>,
}

fn internal(message: impl Into<String>, fix: impl Into<String>) -> NbmError {
    NbmError::new(ErrorCode::Internal, None, message, fix)
}

fn id_ok(id: &str) -> bool {
    id.len() == TXN_ID_LEN
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

impl MacKey {
    /// Seals `payload` as a transaction cookie value for `purpose`.
    ///
    /// # Errors
    /// `internal` when the payload's purpose differs from `purpose`, its id isn't 22 base64url
    /// characters, or the value would exceed 3800 bytes.
    pub fn seal(&self, purpose: TxnPurpose, payload: &TxnPayload) -> Result<String, NbmError> {
        self.seal_bounded(purpose, payload)?.ok_or_else(|| {
            internal(
                format!(
                    "a `{}` transaction cookie would be over the {MAX_COOKIE_VALUE}-byte limit",
                    purpose.label()
                ),
                "report this as a bug",
            )
        })
    }

    /// [`MacKey::seal`] for a payload whose size the request decides: a value over
    /// [`MAX_COOKIE_VALUE`] is `Ok(None)`, for the caller to refuse, not an error.
    ///
    /// # Errors
    /// `internal` when the payload's purpose differs from `purpose` or its id isn't 22
    /// base64url characters.
    pub fn seal_bounded(
        &self,
        purpose: TxnPurpose,
        payload: &TxnPayload,
    ) -> Result<Option<String>, NbmError> {
        if payload.purpose != purpose {
            return Err(internal(
                format!(
                    "a `{}` transaction payload was sealed as `{}`",
                    payload.purpose.label(),
                    purpose.label()
                ),
                "report this as a bug",
            ));
        }
        if !id_ok(&payload.id) {
            return Err(internal(
                "a transaction id must be 22 base64url characters (128 bits)",
                "report this as a bug",
            ));
        }
        let value = self.seal_raw(purpose, &payload.to_canonical());
        Ok((value.len() <= MAX_COOKIE_VALUE).then_some(value))
    }

    /// `b64url(body) "." b64url(HMAC(label || body))`: the format `open` checks.
    pub(crate) fn seal_raw(&self, purpose: TxnPurpose, body: &[u8]) -> String {
        let tag = self.mac(purpose.label().as_bytes(), &[body]);
        format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(body),
            URL_SAFE_NO_PAD.encode(tag)
        )
    }

    /// Opens a transaction cookie value. Checks, in order: the MAC (constant time); purpose,
    /// realm and host; `now < expires_at`; `created_at >= restore_epoch`. Any failure is `None`,
    /// which callers treat as no transaction.
    #[must_use]
    pub fn open(
        &self,
        purpose: TxnPurpose,
        cookie: &str,
        expect: &TxnExpect,
    ) -> Option<TxnPayload> {
        if cookie.len() > MAX_COOKIE_VALUE {
            return None;
        }
        let (body_b64, tag_b64) = cookie.split_once('.')?;
        let body = URL_SAFE_NO_PAD.decode(body_b64).ok()?;
        let tag = URL_SAFE_NO_PAD.decode(tag_b64).ok()?;
        if !self.verify(purpose.label().as_bytes(), &[&body], &tag) {
            return None;
        }
        let w: Wire = serde_json::from_slice(&body).ok()?;
        let p = TxnPayload {
            purpose: TxnPurpose::from_label(&w.p)?,
            realm_id: w.r,
            host: w.h,
            id: w.id,
            created_at: w.c,
            expires_at: w.e,
            data: w.d,
        };
        let bound =
            p.purpose == purpose && &p.realm_id == expect.realm_id && &p.host == expect.host;
        let live = expect.now < p.expires_at;
        let after_restore = expect
            .restore_epoch
            .is_none_or(|epoch| p.created_at >= epoch);
        (bound && live && after_restore).then_some(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn realm(n: u8) -> RealmId {
        RealmId::parse(&format!("rlm_01jf00000000000000000000{n:02}")).unwrap()
    }
    fn host(s: &str) -> Host {
        Host::parse(s).unwrap()
    }
    fn payload(purpose: TxnPurpose) -> TxnPayload {
        TxnPayload {
            purpose,
            realm_id: realm(1),
            host: host("auth.example.com"),
            id: TxnPayload::new_id().unwrap(),
            created_at: 1_000,
            expires_at: 1_600,
            data: serde_json::json!({"state": "s1", "n": [1, 2]}),
        }
    }
    fn expect<'a>(r: &'a RealmId, h: &'a Host, now: i64, epoch: Option<i64>) -> TxnExpect<'a> {
        TxnExpect {
            realm_id: r,
            host: h,
            now,
            restore_epoch: epoch,
        }
    }

    #[test]
    fn txn_cookie_wrong_realm_host_purpose_refused() {
        let k = MacKey::generate().unwrap();
        let p = payload(TxnPurpose::Authz);
        let c = k.seal(TxnPurpose::Authz, &p).unwrap();
        let (ra, rb) = (realm(1), realm(2));
        let (h, h2) = (host("auth.example.com"), host("other.example.com"));
        assert!(k
            .open(TxnPurpose::Authz, &c, &expect(&rb, &h, 1_100, None))
            .is_none());
        assert!(k
            .open(TxnPurpose::Authz, &c, &expect(&ra, &h2, 1_100, None))
            .is_none());
        assert!(k
            .open(TxnPurpose::GateTxn, &c, &expect(&ra, &h, 1_100, None))
            .is_none());
        let got = k
            .open(TxnPurpose::Authz, &c, &expect(&ra, &h, 1_100, Some(1_000)))
            .unwrap();
        assert_eq!(got.purpose, p.purpose);
        assert_eq!(got.realm_id, p.realm_id);
        assert_eq!(got.host, p.host);
        assert_eq!(got.id, p.id);
        assert_eq!((got.created_at, got.expires_at), (1_000, 1_600));
        assert_eq!(got.data, p.data);
    }

    #[test]
    fn txn_cookie_tampered_or_expired_refused() {
        let k = MacKey::generate().unwrap();
        let c = k
            .seal(TxnPurpose::GateTxn, &payload(TxnPurpose::GateTxn))
            .unwrap();
        let (r, h) = (realm(1), host("auth.example.com"));
        assert!(k
            .open(TxnPurpose::GateTxn, &c, &expect(&r, &h, 1_599, None))
            .is_some());
        // One payload byte flipped, re-encoded so only the MAC can catch it.
        let (b, t) = c.split_once('.').unwrap();
        let mut body = URL_SAFE_NO_PAD.decode(b).unwrap();
        for i in 0..body.len() {
            body[i] ^= 0x01;
            let forged = format!("{}.{t}", URL_SAFE_NO_PAD.encode(&body));
            assert!(k
                .open(TxnPurpose::GateTxn, &forged, &expect(&r, &h, 1_100, None))
                .is_none());
            body[i] ^= 0x01;
        }
        // One MAC byte flipped, and the MAC truncated or dropped.
        let mut tag = URL_SAFE_NO_PAD.decode(t).unwrap();
        tag[0] ^= 0x80;
        let forged = format!("{b}.{}", URL_SAFE_NO_PAD.encode(&tag));
        assert!(k
            .open(TxnPurpose::GateTxn, &forged, &expect(&r, &h, 1_100, None))
            .is_none());
        let short = format!("{b}.{}", URL_SAFE_NO_PAD.encode(&tag[..31]));
        assert!(k
            .open(TxnPurpose::GateTxn, &short, &expect(&r, &h, 1_100, None))
            .is_none());
        let junks = [
            String::new(),
            ".".into(),
            b.into(),
            format!("{b}."),
            format!("{c}.x"),
            format!("{b}=.{t}"),
            format!(" {c}"),
        ];
        for junk in &junks {
            assert!(
                k.open(TxnPurpose::GateTxn, junk, &expect(&r, &h, 1_100, None))
                    .is_none(),
                "{junk}"
            );
        }
        // Expiry is exclusive; a restore after creation drops the transaction.
        assert!(k
            .open(TxnPurpose::GateTxn, &c, &expect(&r, &h, 1_600, None))
            .is_none());
        assert!(k
            .open(TxnPurpose::GateTxn, &c, &expect(&r, &h, 1_100, Some(1_001)))
            .is_none());
        assert!(k
            .open(TxnPurpose::GateTxn, &c, &expect(&r, &h, 1_100, Some(1_000)))
            .is_some());
    }

    #[test]
    fn txn_cookie_other_key_refused() {
        let (k1, k2) = (MacKey::generate().unwrap(), MacKey::generate().unwrap());
        let c = k1
            .seal(TxnPurpose::Authz, &payload(TxnPurpose::Authz))
            .unwrap();
        let (r, h) = (realm(1), host("auth.example.com"));
        assert!(k2
            .open(TxnPurpose::Authz, &c, &expect(&r, &h, 1_100, None))
            .is_none());
    }

    #[test]
    fn seal_refuses_mismatch_bad_id_and_oversize() {
        let k = MacKey::generate().unwrap();
        let p = payload(TxnPurpose::Authz);
        assert_eq!(
            k.seal(TxnPurpose::GateTxn, &p).unwrap_err().code,
            ErrorCode::Internal
        );
        let mut bad = p.clone();
        bad.id = "short".into();
        assert_eq!(
            k.seal(TxnPurpose::Authz, &bad).unwrap_err().code,
            ErrorCode::Internal
        );
        let mut big = p.clone();
        big.data = Value::String("x".repeat(3000));
        assert_eq!(
            k.seal(TxnPurpose::Authz, &big).unwrap_err().code,
            ErrorCode::Internal
        );
        let mut fits = p;
        fits.data = Value::String("x".repeat(2000));
        assert!(k.seal(TxnPurpose::Authz, &fits).unwrap().len() <= MAX_COOKIE_VALUE);
    }

    #[test]
    fn payload_is_canonical_with_short_keys_and_debug_hides_secrets() {
        let p = payload(TxnPurpose::GateTxn);
        let v: Value = serde_json::from_slice(&p.to_canonical()).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["c", "d", "e", "h", "id", "p", "r"]);
        assert_eq!(v["p"], "gate-txn");
        assert!(id_ok(&p.id));
        let dbg = format!("{p:?}");
        assert!(!dbg.contains(&p.id) && !dbg.contains("s1"), "{dbg}");
    }

    #[test]
    fn cookie_names() {
        let slug = RealmSlug::parse("shop").unwrap();
        assert_eq!(TxnPurpose::GateTxn.cookie_name(&slug), "__Host-bm-gate-txn");
        assert_eq!(
            TxnPurpose::Authz.cookie_name(&slug),
            "__Host-nbm-authz-shop"
        );
    }
}
