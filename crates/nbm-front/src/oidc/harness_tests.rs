//! The OIDC test harness: a front whose signer is real (an in-process `nbm-signer` server on the
//! environment's socket, driven by the harness clock), plus helpers to add an app client, to
//! install and forge with test keys, and to verify a signed token independently of `nbm-jws`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::harness::{Front, ManualClock, START};
use crate::http::state::AppState;
use crate::http::test_env::Env;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use nbm_jws::SigningKey;
use nbm_proto::{SignerClient, SignerRequest};
use nbm_signer::{Server, SignerConfig};
use nbm_store::{write_config, ClientEntry, ClientKind, KeyEntry, KeyState, RealmConfig};
use nbm_types::canonical_json;
use nbm_types::{ClientId, Clock, Label, RealmId, RedirectUri, Sha256Hex, Ulid};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

/// Starts a signer on `env`'s socket, registers the realm and activates a fresh key. The
/// server runs on its own thread and runtime for as long as the process lives. Returns the
/// key's public JWK.
fn start_signer(env: &Env, uid: u32, clock: &Arc<ManualClock>) -> Value {
    let (root, realm_id) = (env.paths.root().to_path_buf(), env.id);
    let issuer = env.config.realm.issuer.clone();
    let sock = env.paths.signer_sock();
    let clock = Arc::clone(clock);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let server = Server::bind_with_clock(SignerConfig::new(root, uid, uid), clock).unwrap();
            tokio::spawn(server.serve());
            let mut c = SignerClient::connect(&sock, uid).await.unwrap();
            c.call(SignerRequest::RealmRegister { realm_id, issuer })
                .await
                .unwrap();
            let made = c
                .call(SignerRequest::KeyGenerate { realm_id })
                .await
                .unwrap();
            let kid = made["kid"].as_str().unwrap().to_owned();
            c.call(SignerRequest::KeyActivate { realm_id, kid })
                .await
                .unwrap();
            tx.send(made["public_jwk"].clone()).unwrap();
            std::future::pending::<()>().await;
        });
    });
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("the harness signer did not start")
}

impl Front {
    /// A front like [`Front::new`] whose signer socket is served by a real in-process signer on
    /// the harness clock. The realm is registered with the signer, one key is generated and
    /// activated, and the realm configuration's `keys` hold exactly that key as `Active`, so
    /// the JWKS the front serves and the tokens the signer signs agree.
    pub fn with_signer() -> Self {
        let mut env = Env::new();
        let uid = std::fs::metadata(env.paths.root()).unwrap().uid();
        let clock = Arc::new(ManualClock::new(START));
        let jwk = start_signer(&env, uid, &clock);
        let mut cfg = env.config.clone();
        cfg.keys = vec![KeyEntry {
            kid: jwk["kid"].as_str().unwrap().to_owned(),
            public_jwk: serde_json::from_value(jwk).unwrap(),
            state: KeyState::Active,
            created_at: u64::try_from(START).unwrap(),
            activated_at: Some(u64::try_from(START).unwrap()),
            retiring_at: None,
            retired_at: None,
        }];
        write_config(&env.paths.config_dir(), &cfg).unwrap();
        env.write_registry(&cfg);
        env.config = cfg;
        let mut fc = env.front_config();
        fc.signer_uid = uid;
        fc.clock = clock.clone();
        let (log, cap) = crate::log::Logger::capture_with(clock.clone());
        let state = AppState::new(&fc, log).unwrap();
        Front {
            env,
            state,
            clock,
            cap,
        }
    }

    /// The realm's configuration as the front's cache reads it now.
    pub fn config(&self) -> Arc<RealmConfig> {
        self.state.configs().get(&self.env.id).unwrap().unwrap()
    }

    fn realm_id(&self) -> RealmId {
        self.env.id
    }
}

/// Adds an app client labelled `label` with one redirect URI to the realm configuration on
/// disk (the front's cache re-reads it) and returns its id and plaintext secret.
pub fn app_client(front: &Front, label: &str, redirect: &str) -> (ClientId, String) {
    let id = ClientId::parse(&format!("cl_{}", Ulid::from_bytes(random()))).unwrap();
    let secret = format!("nbmcs_{}", URL_SAFE_NO_PAD.encode(random::<32>()));
    let hash: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
    let mut cfg = (*front.config()).clone();
    let allowed = cfg.roles.iter().map(|r| r.name.clone()).collect();
    cfg.clients.push(ClientEntry {
        client_id: id,
        label: Some(Label::parse(label).unwrap()),
        kind: ClientKind::App,
        secret_hash: Some(Sha256Hex::from_bytes(&hash)),
        prev_secret_hash: None,
        prev_valid_until: None,
        secret_rotated_at: None,
        secrets_invalidated: false,
        redirect_uris: vec![RedirectUri::parse(redirect).unwrap()],
        post_logout_redirect_uris: vec![],
        allowed_roles: allowed,
        enrolment: None,
    });
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    (id, secret)
}

/// Verifies `token` against the realm's configured keys with `jsonwebtoken` (not `nbm-jws`):
/// ES256 only, header `typ` equal to `typ`, signature by the key named by `kid`. Expiry is the
/// caller's to assert. Returns the claims.
pub fn verify_jws(front: &Front, token: &str, typ: &str) -> Value {
    let header = jsonwebtoken::decode_header(token).unwrap();
    assert_eq!(header.alg, Algorithm::ES256);
    assert_eq!(header.typ.as_deref(), Some(typ), "the header typ");
    let kid = header.kid.expect("the header names a kid");
    let cfg = front.config();
    let key = cfg
        .keys
        .iter()
        .find(|k| k.kid == kid)
        .unwrap_or_else(|| panic!("no configured key {kid}"));
    let decoding = DecodingKey::from_ec_components(&key.public_jwk.x, &key.public_jwk.y).unwrap();
    let mut v = Validation::new(Algorithm::ES256);
    v.required_spec_claims.clear();
    v.validate_exp = false;
    v.validate_aud = false;
    jsonwebtoken::decode::<Value>(token, &decoding, &v)
        .unwrap()
        .claims
}

/// Adds a fresh key in `state` to the realm configuration on disk and returns it.
pub fn install_key(front: &Front, state: KeyState) -> SigningKey {
    let key = SigningKey::from_scalar_bytes(&random()).unwrap();
    let jwk = key.public_jwk();
    let at = u64::try_from(front.clock.now()).unwrap();
    let rank = |k: KeyState| {
        [
            KeyState::Next,
            KeyState::Active,
            KeyState::Retiring,
            KeyState::Retired,
        ]
        .iter()
        .position(|x| *x == k)
    };
    let since = |from: KeyState| (rank(state) >= rank(from)).then_some(at);
    let mut cfg = (*front.config()).clone();
    cfg.keys.push(KeyEntry {
        kid: jwk.kid.clone(),
        public_jwk: jwk,
        state,
        created_at: at,
        activated_at: since(KeyState::Active),
        retiring_at: since(KeyState::Retiring),
        retired_at: since(KeyState::Retired),
    });
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    key
}

/// A token over `claims` signed by `key` with the strict header and `typ`.
pub fn forge(key: &SigningKey, typ: &str, claims: &Value) -> String {
    nbm_jws::sign_compact(key, typ, &canonical_json(claims))
}

/// A compact JWS of the exact `header_json` bytes, `claims` and signature bytes `sig`.
pub fn forge_raw(header_json: &str, claims: &Value, sig: &[u8]) -> String {
    let b = |x: &[u8]| URL_SAFE_NO_PAD.encode(x);
    format!(
        "{}.{}.{}",
        b(header_json.as_bytes()),
        b(&canonical_json(claims)),
        b(sig)
    )
}

/// The claim names a token of `typ` must carry, and those it may.
fn claim_names(typ: &str) -> (&'static [&'static str], &'static [&'static str]) {
    if typ == "at+jwt" {
        let required = &[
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
        ];
        (required, &["sid"])
    } else {
        let required = &[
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
        ];
        (required, &["nonce", "name"])
    }
}

fn ulid_shaped(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() == 26 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// The cross-check verifier, independent of `nbm-jws` and `bearer`: `jsonwebtoken` checks the
/// ES256 signature by a key the JWKS lists; this checks the header is exactly `{alg,kid,typ}`
/// with `typ`, the claim names and types of contract §4.5, `iss`, `aud` (a current app
/// client, equal to `client_id` or `azp`), and `iat <= now < exp` on the harness clock.
pub fn cross_check(front: &Front, token: &str, typ: &str) -> Result<Value, String> {
    let e = |what: &str| Err(what.to_owned());
    let header = jsonwebtoken::decode_header(token).map_err(|x| format!("header: {x}"))?;
    let raw = URL_SAFE_NO_PAD.decode(token.split('.').next().unwrap_or_default());
    let raw: serde_json::Map<String, Value> = raw
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("header is not a JSON object")?;
    let mut names: Vec<&str> = raw.keys().map(String::as_str).collect();
    names.sort_unstable();
    if names != ["alg", "kid", "typ"] {
        return e("header members");
    }
    if header.alg != Algorithm::ES256 || header.typ.as_deref() != Some(typ) {
        return e("alg or typ");
    }
    let cfg = front.config();
    let keys = crate::oidc::jwks::listed(&cfg);
    let kid = header.kid.ok_or("no kid")?;
    let jwk = keys.iter().find(|k| k.kid == kid).ok_or("kid not listed")?;
    let decoding = DecodingKey::from_ec_components(&jwk.x, &jwk.y).unwrap();
    let mut v = Validation::new(Algorithm::ES256);
    v.required_spec_claims.clear();
    v.validate_exp = false;
    v.validate_aud = false;
    let claims = jsonwebtoken::decode::<Value>(token, &decoding, &v)
        .map_err(|x| format!("signature: {x}"))?
        .claims;
    let obj = claims.as_object().ok_or("claims are not an object")?;
    let (required, optional) = claim_names(typ);
    if !required.iter().all(|n| obj.contains_key(*n))
        || !obj
            .keys()
            .all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()))
    {
        return e("claim names");
    }
    let int = |n: &str| obj.get(n).and_then(Value::as_i64);
    let (Some(exp), Some(iat), Some(_)) = (int("exp"), int("iat"), int("auth_time")) else {
        return e("exp, iat or auth_time is not an integer");
    };
    let ids = ["sub", "jti", "gid", "sid"];
    if !ids.iter().all(|n| obj.get(*n).is_none_or(ulid_shaped)) {
        return e("an id is not a ULID");
    }
    if claims["iss"] != cfg.realm.issuer.as_str() {
        return e("iss");
    }
    let aud = claims["aud"].as_str().unwrap_or_default();
    let peer = if typ == "at+jwt" { "client_id" } else { "azp" };
    let app = cfg
        .clients
        .iter()
        .any(|c| c.kind == ClientKind::App && c.client_id.to_string() == aud);
    if !app || claims[peer] != aud {
        return e("aud");
    }
    let now = front.clock.now();
    if !(iat <= now && now < exp) {
        return e("time");
    }
    Ok(claims)
}

#[tokio::test]
async fn harness_signer_signs_id_token() {
    let front = Front::with_signer();
    let now = front.clock.now();
    let cfg = front.config();
    let client = cfg.clients.first().unwrap().client_id;
    let claims = serde_json::json!({
        "iss": cfg.realm.issuer, "sub": Ulid::from_bytes([1; 16]).to_string(),
        "aud": client.to_string(), "azp": client.to_string(),
        "exp": now + 300, "iat": now, "auth_time": now - 5,
        "amr": ["hwk", "user"], "sid": Ulid::from_bytes([2; 16]).to_string(), "roles": [],
    });
    let mut c = front.state.signer().connect().await.unwrap();
    let out = c
        .call(SignerRequest::Sign {
            realm_id: front.realm_id(),
            kind: nbm_proto::TokenKind::IdToken,
            claims: claims.clone(),
        })
        .await
        .unwrap();
    let got = verify_jws(&front, out["token"].as_str().unwrap(), "JWT");
    assert_eq!(got, claims);
}

#[tokio::test]
async fn app_client_is_visible_to_the_front() {
    let front = Front::with_signer();
    let (id, secret) = app_client(&front, "mobile", "https://m.example.com/cb");
    let cfg = front.config();
    let c = cfg.clients.iter().find(|c| c.client_id == id).unwrap();
    assert_eq!(c.redirect_uris[0].as_str(), "https://m.example.com/cb");
    let want: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
    assert_eq!(
        c.secret_hash.as_ref().unwrap(),
        &Sha256Hex::from_bytes(&want)
    );
}
