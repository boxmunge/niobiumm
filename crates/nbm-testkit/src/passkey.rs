//! A software authenticator for tests: ES256, attestation `none`, always resident. JSON in,
//! JSON out, so no relying-party library type crosses into it. Fault knobs let a test make
//! the browser lie or the user decline.
use crate::cbor;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;

/// Faults and flags for one ceremony.
#[derive(Debug, Clone)]
pub struct Knobs {
    /// User verification flag.
    pub uv: bool,
    /// User presence flag.
    pub up: bool,
    /// Origin to put in `clientDataJSON` instead of the caller's.
    pub origin: Option<String>,
    /// RP id to hash into the authenticator data instead of the options' RP.
    pub rp_id: Option<String>,
    /// Backup-eligible flag.
    pub be: bool,
    /// Backup-state flag.
    pub bs: bool,
    /// Credential id (base64url) to use when `allowCredentials` names none the authenticator
    /// holds. Naming a credential the authenticator does not hold panics.
    pub pick: Option<String>,
    /// What `credProps.rk` reports on registration; `None` reports no extension results.
    pub cred_props_rk: Option<bool>,
    /// Sign this counter value as it is, without incrementing (a synced passkey reports 0).
    pub fixed_counter: Option<u32>,
}

impl Default for Knobs {
    fn default() -> Self {
        Self {
            uv: true,
            up: true,
            origin: None,
            rp_id: None,
            be: false,
            bs: false,
            pick: None,
            cred_props_rk: None,
            fixed_counter: None,
        }
    }
}

struct Credential {
    id: Vec<u8>,
    rp_id: String,
    user_handle: String,
    key: SigningKey,
    counter: u32,
}

/// The software authenticator and its credential store.
#[derive(Default)]
pub struct TestAuthenticator {
    creds: Vec<Credential>,
}

fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("os rng");
    b
}

fn sha(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

fn text_at<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    path.iter()
        .try_fold(v, |v, k| v.get(*k))
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("options lack {}", path.join(".")))
}

fn flags(k: &Knobs, attested: bool) -> u8 {
    [
        (k.up, UP),
        (k.uv, UV),
        (k.be, BE),
        (k.bs, BS),
        (attested, AT),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .fold(0, |a, (_, bit)| a | bit)
}

fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
    json!({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
        .to_string()
        .into_bytes()
}

impl TestAuthenticator {
    /// An authenticator holding no credentials.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a resident credential for the options' RP and user, replacing any earlier one
    /// for the same pair. `excludeCredentials` is not enforced. Returns a `RegisterPublicKeyCredential` as JSON.
    pub fn register(&mut self, ccr: &Value, origin: &str, k: &Knobs) -> Value {
        let pk = ccr.get("publicKey").expect("creation options publicKey");
        let rp_id = text_at(pk, &["rp", "id"]).to_owned();
        let user_handle = text_at(pk, &["user", "id"]).to_owned();
        let challenge = text_at(pk, &["challenge"]);
        let key = SigningKey::from_slice(&rand32()).expect("valid scalar");
        let id = rand32().to_vec();
        let point = key.verifying_key().to_sec1_point(false);
        let cose = cbor::cose_es256(
            point.x().expect("x coordinate"),
            point.y().expect("y coordinate"),
        );

        let mut auth = sha(k.rp_id.as_deref().unwrap_or(&rp_id).as_bytes());
        auth.push(flags(k, true));
        auth.extend(0u32.to_be_bytes());
        auth.extend([0u8; 16]);
        auth.extend(u16::try_from(id.len()).expect("id length").to_be_bytes());
        auth.extend(&id);
        auth.extend(cose);

        self.creds
            .retain(|c| !(c.rp_id == rp_id && c.user_handle == user_handle));
        self.creds.push(Credential {
            id: id.clone(),
            rp_id,
            user_handle,
            key,
            counter: 0,
        });
        let results = k
            .cred_props_rk
            .map_or_else(|| json!({}), |rk| json!({"credProps": {"rk": rk}}));
        let cd = client_data(
            "webauthn.create",
            challenge,
            k.origin.as_deref().unwrap_or(origin),
        );
        json!({
            "id": B64.encode(&id),
            "rawId": B64.encode(&id),
            "type": "public-key",
            "response": {
                "attestationObject": B64.encode(cbor::attestation_none(&auth)),
                "clientDataJSON": B64.encode(cd),
            },
            "clientExtensionResults": results,
        })
    }

    /// Signs the challenge with the first credential `allowCredentials` names that this
    /// holds, else `k.pick`, else the newest for the RP. The counter increments first and
    /// panics on overflow rather than wrapping.
    /// Returns a `PublicKeyCredential` as JSON with `userHandle` set.
    pub fn authenticate(&mut self, rcr: &Value, origin: &str, k: &Knobs) -> Value {
        let pk = rcr.get("publicKey").expect("request options publicKey");
        let rp_id = text_at(pk, &["rpId"]).to_owned();
        let challenge = text_at(pk, &["challenge"]);
        let allowed: Vec<&str> = pk
            .get("allowCredentials")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|c| c["id"].as_str()).collect())
            .unwrap_or_default();
        let held = |id: &str| {
            self.creds
                .iter()
                .position(|c| c.rp_id == rp_id && B64.encode(&c.id) == id)
        };
        let idx = allowed
            .iter()
            .find_map(|id| held(id))
            .or_else(|| {
                k.pick
                    .as_deref()
                    .map(|id| held(id).expect("pick names an unknown credential"))
            })
            .or_else(|| self.creds.iter().rposition(|c| c.rp_id == rp_id))
            .expect("no credential for the requested RP");
        let cred = self.creds.get_mut(idx).expect("index from position");
        cred.counter = k
            .fixed_counter
            .unwrap_or_else(|| cred.counter.checked_add(1).expect("counter overflow"));

        let mut auth = sha(k.rp_id.as_deref().unwrap_or(&rp_id).as_bytes());
        auth.push(flags(k, false));
        auth.extend(cred.counter.to_be_bytes());
        let cd = client_data(
            "webauthn.get",
            challenge,
            k.origin.as_deref().unwrap_or(origin),
        );
        let mut msg = auth.clone();
        msg.extend(sha(&cd));
        let sig: Signature = cred.key.sign(&msg);
        json!({
            "id": B64.encode(&cred.id),
            "rawId": B64.encode(&cred.id),
            "type": "public-key",
            "response": {
                "authenticatorData": B64.encode(&auth),
                "clientDataJSON": B64.encode(cd),
                "signature": B64.encode(sig.to_der()),
                "userHandle": cred.user_handle,
            },
            "clientExtensionResults": {},
        })
    }

    /// Overwrites a credential's signature counter.
    pub fn set_counter(&mut self, cred_id_b64: &str, n: u32) {
        let c = self
            .creds
            .iter_mut()
            .find(|c| B64.encode(&c.id) == cred_id_b64)
            .expect("unknown credential id");
        c.counter = n;
    }

    /// Credential ids (base64url) held for `rp_id`, oldest first.
    #[must_use]
    pub fn credential_ids(&self, rp_id: &str) -> Vec<String> {
        self.creds
            .iter()
            .filter(|c| c.rp_id == rp_id)
            .map(|c| B64.encode(&c.id))
            .collect()
    }
}
