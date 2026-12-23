//! The WebAuthn negative set: every fault, on every ceremony, is refused with the ceremony's
//! one uniform answer, leaves no user, credential, session, consumed invite, role grant or
//! journal event behind, counts exactly one failure and never answers 5xx.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::harness::{enrol_member, seed_member, session_tokens, signed_in};
use crate::ceremony::harness::{Browser, Front, START};
use crate::ceremony::invite::tests::{new_invite, seed, token};
use crate::cookies::FormPurpose;
use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_types::Ulid;
use serde_json::{json, Value};

const ORIGIN: &str = "https://auth.example.com";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ceremony {
    Enrol,
    Reinvite,
    SignIn,
    AddPasskey,
    Reauth,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    WrongOrigin,
    WrongRpId,
    ReusedChallenge,
    ExpiredChallenge,
    WrongCredential,
    NoUv,
    Malformed,
}

const FAULTS: [Fault; 7] = [
    Fault::WrongOrigin,
    Fault::WrongRpId,
    Fault::ReusedChallenge,
    Fault::ExpiredChallenge,
    Fault::WrongCredential,
    Fault::NoUv,
    Fault::Malformed,
];

impl Ceremony {
    fn registers(self) -> bool {
        matches!(self, Self::Enrol | Self::Reinvite | Self::AddPasskey)
    }

    /// The code every refused finish answers with.
    fn uniform(self) -> &'static str {
        match self {
            Self::Enrol | Self::Reinvite => "invite_invalid",
            _ => "passkey_failed",
        }
    }

    fn finish_path(self) -> &'static str {
        match self {
            Self::Enrol | Self::Reinvite => "/r/shop/invite/finish",
            Self::SignIn => "/r/shop/sign-in/finish",
            Self::AddPasskey => "/r/shop/account/passkeys/add/finish",
            Self::Reauth => "/r/shop/account/reauth/finish",
        }
    }

    fn start_path(self) -> &'static str {
        match self {
            Self::Enrol | Self::Reinvite => "/r/shop/invite/start",
            Self::SignIn => "/r/shop/sign-in/start",
            Self::AddPasskey => "/r/shop/account/passkeys/add/start",
            Self::Reauth => "/r/shop/account/reauth/start",
        }
    }

    fn page(self) -> Option<&'static str> {
        match self {
            Self::Enrol | Self::Reinvite => Some("/r/shop/invite"),
            Self::SignIn => Some("/r/shop/sign-in"),
            _ => None,
        }
    }

    fn purposes(self) -> (FormPurpose, FormPurpose) {
        match self {
            Self::AddPasskey => (FormPurpose::AddStart, FormPurpose::AddFinish),
            _ => (FormPurpose::ReauthStart, FormPurpose::ReauthFinish),
        }
    }
}

fn attr(html: &str, name: &str) -> String {
    html.split(&format!("{name}=\""))
        .nth(1)
        .unwrap_or_else(|| panic!("no {name} in {html}"))
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}

/// What a start returned, and the token its finish needs.
struct Started {
    ceremony: Value,
    options: Value,
    finish_token: String,
}

/// One realm set up for a ceremony: the member's authenticator, and (for the ceremonies that
/// need one) a second member's.
struct Rig {
    front: Front,
    c: Ceremony,
    auth: TestAuthenticator,
    other: TestAuthenticator,
    other_cred: Option<String>,
}

impl Rig {
    async fn new(c: Ceremony, n: u8) -> (Rig, Browser) {
        let front = Front::new();
        let (mut auth, mut other) = (TestAuthenticator::new(), TestAuthenticator::new());
        let mut other_cred = None;
        let b = match c {
            Ceremony::Enrol => {
                seed(&front, new_invite(1, &token('a'), START)).await;
                front.browser()
            }
            Ceremony::Reinvite => {
                let user = Ulid::from_bytes([5; 16]);
                seed_member(&front, &user);
                let mut inv = new_invite(1, &token('a'), START);
                inv.for_user_id = Some(user);
                seed(&front, inv).await;
                front.browser()
            }
            Ceremony::SignIn => {
                enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
                other_cred = Some(enrol_member(&front, &mut other, 2, &Knobs::default()).await);
                front.browser()
            }
            Ceremony::AddPasskey | Ceremony::Reauth => {
                enrol_member(&front, &mut auth, 1, &Knobs::default()).await;
                other_cred = Some(enrol_member(&front, &mut other, 2, &Knobs::default()).await);
                signed_in(&front, &mut auth).await
            }
        };
        let rig = Rig {
            front,
            c,
            auth,
            other,
            other_cred,
        };
        (rig, b.on_ip(n))
    }

    async fn start(&self, b: &mut Browser) -> Started {
        let (start_token, finish_token, extra) = match self.c.page() {
            Some(page) => {
                let (status, html, _) = b.get(page).await;
                assert_eq!(status, StatusCode::OK, "{html}");
                let extra = match self.c {
                    Ceremony::SignIn => json!({}),
                    _ => json!({"token": token('a')}),
                };
                (
                    attr(&html, "data-start-token"),
                    attr(&html, "data-finish-token"),
                    extra,
                )
            }
            None => {
                let (s, f) = session_tokens(&self.front, b, self.c.purposes());
                (s, f, json!({}))
            }
        };
        let mut body = json!({"form_token": start_token});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (status, v, _) = b.post_json(self.c.start_path(), body).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        Started {
            ceremony: v["ceremony"].clone(),
            options: v["options"].clone(),
            finish_token,
        }
    }

    /// The member's authenticator answering the options.
    fn answer(&mut self, s: &Started, knobs: &Knobs) -> Value {
        if self.c.registers() {
            self.auth.register(&s.options, ORIGIN, knobs)
        } else {
            self.auth.authenticate(&s.options, ORIGIN, knobs)
        }
    }

    async fn finish(&self, b: &mut Browser, s: &Started, credential: Value) -> (StatusCode, Value) {
        let mut body = json!({"form_token": s.finish_token, "ceremony": s.ceremony,
                              "credential": credential});
        let extra = match self.c {
            Ceremony::Enrol | Ceremony::Reinvite => json!({"display_name": "Cy"}),
            Ceremony::SignIn => json!({"txn": null}),
            _ => json!({}),
        };
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (status, v, _) = b.post_json(self.c.finish_path(), body).await;
        (status, v)
    }

    /// Makes `cred` a credential the realm already holds, or swaps it for another member's.
    fn wrong_credential(&mut self, s: &Started, cred: Value) -> Value {
        let id_hex = |c: &Value| {
            let raw = B64.decode(c["rawId"].as_str().unwrap()).unwrap();
            raw.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        match self.c {
            Ceremony::Enrol | Ceremony::Reinvite => {
                let row = seed_member(&self.front, &Ulid::from_bytes([9; 16]));
                self.front.sql(&format!(
                    "UPDATE credentials SET credential_id = x'{}' WHERE rowid = {row}",
                    id_hex(&cred)
                ));
                cred
            }
            Ceremony::AddPasskey => {
                self.front.sql(&format!(
                    "UPDATE credentials SET credential_id = x'{}' WHERE rowid = \
                     (SELECT MIN(rowid) FROM credentials)",
                    id_hex(&cred)
                ));
                cred
            }
            Ceremony::SignIn => {
                let mine = self
                    .auth
                    .authenticate(&s.options, ORIGIN, &Knobs::default());
                let mut theirs = self.other.authenticate(&s.options, ORIGIN, &self.pick());
                theirs["response"]["userHandle"] = mine["response"]["userHandle"].clone();
                theirs
            }
            Ceremony::Reauth => self.other.authenticate(&s.options, ORIGIN, &self.pick()),
        }
    }

    fn pick(&self) -> Knobs {
        Knobs {
            pick: self.other_cred.clone(),
            ..Knobs::default()
        }
    }

    /// Everything a refused finish must leave as it was.
    fn counts(&self) -> [i64; 8] {
        [
            "SELECT COUNT(*) FROM users",
            "SELECT COUNT(*) FROM credentials",
            "SELECT COUNT(*) FROM sessions",
            "SELECT COALESCE(SUM(counter), 0) FROM credentials",
            "SELECT COUNT(*) FROM invites WHERE consumed_at IS NOT NULL",
            "SELECT COUNT(*) FROM user_roles",
            "SELECT COALESCE(SUM(realm_admin), 0) FROM users",
            "SELECT COUNT(*) FROM journal_outbox",
        ]
        .map(|q| self.front.query_i64(q))
    }

    /// Failures counted against the address, and `signin.failed` audit records.
    fn failures(&self) -> (i64, i64) {
        (
            self.front
                .query_i64("SELECT COALESCE(SUM(count), 0) FROM rate_buckets"),
            self.front
                .query_i64("SELECT COUNT(*) FROM audit WHERE event = 'signin.failed'"),
        )
    }

    fn rows(&self, table: &str) -> i64 {
        self.front
            .query_i64(&format!("SELECT COUNT(*) FROM {table}"))
    }
}

/// Re-encodes `cred.response.<field>` as the first half of its bytes.
fn truncated(mut cred: Value, c: Ceremony) -> Value {
    let field = if c.registers() {
        "attestationObject"
    } else {
        "authenticatorData"
    };
    let raw = B64
        .decode(cred["response"][field].as_str().unwrap())
        .unwrap();
    cred["response"][field] = json!(B64.encode(&raw[..raw.len() / 2]));
    cred
}

fn assert_uniform(c: Ceremony, f: Fault, status: StatusCode, v: &Value) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{c:?} {f:?}: {v}");
    assert_eq!(v["error"]["code"], c.uniform(), "{c:?} {f:?}: {v}");
}

/// Sets up the ceremony, starts it, applies the fault and finishes. Everything the refusal
/// must leave alone is asserted here; the final status and body are returned.
async fn run(c: Ceremony, f: Fault, n: u8) -> (StatusCode, Value) {
    let (mut rig, mut b) = Rig::new(c, n).await;
    let s = rig.start(&mut b).await;
    let mut knobs = Knobs::default();
    match f {
        Fault::WrongOrigin => knobs.origin = Some("https://evil.example.com".into()),
        Fault::WrongRpId => knobs.rp_id = Some("evil.example.com".into()),
        Fault::NoUv => knobs.uv = false,
        _ => {}
    }
    let cred = rig.answer(&s, &knobs);
    let cred = match f {
        Fault::WrongCredential => rig.wrong_credential(&s, cred),
        _ => cred,
    };
    if f == Fault::ReusedChallenge {
        let mut replay = b.fork();
        let (status, v) = rig.finish(&mut b, &s, cred.clone()).await;
        assert_eq!(status, StatusCode::OK, "{c:?} first finish: {v}");
        let (before, failed) = (rig.counts(), rig.failures());
        let (status, v) = rig.finish(&mut replay, &s, cred).await;
        assert_uniform(c, f, status, &v);
        assert_eq!(rig.counts(), before, "{c:?} {f:?}");
        assert_eq!(rig.rows("ceremonies"), 0);
        assert_counted(&rig, f, failed);
        return (status, v);
    }
    if f == Fault::ExpiredChallenge {
        rig.front.clock.advance(301);
    }
    let (before, failed) = (rig.counts(), rig.failures());
    let (status, v) = if f == Fault::Malformed {
        malformed(&mut rig, &mut b, &s, cred).await
    } else {
        rig.finish(&mut b, &s, cred).await
    };
    assert_uniform(c, f, status, &v);
    assert_eq!(rig.counts(), before, "{c:?} {f:?}");
    assert_eq!(rig.rows("ceremonies"), 0, "{c:?} {f:?}");
    assert_counted(&rig, f, failed);
    assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR);
    (status, v)
}

/// A consumed finish counts one failure. An authentication whose ceremony row was found also
/// writes one `signin.failed` record; a missing or expired row writes none. Every faulty
/// sign-in here names the member, so it also takes one record from that member's budget.
fn assert_counted(rig: &Rig, f: Fault, (buckets, audited): (i64, i64)) {
    let c = rig.c;
    let audits = matches!(c, Ceremony::SignIn | Ceremony::Reauth)
        && !matches!(f, Fault::ReusedChallenge | Fault::ExpiredChallenge);
    let budget = i64::from(audits && c == Ceremony::SignIn);
    let want = (buckets + 1 + budget, audited + i64::from(audits));
    assert_eq!(rig.failures(), want, "{c:?} {f:?}");
}

/// The three malformed credentials, in the order that keeps the ceremony alive as long as
/// possible. A shape the request parser refuses never reaches the ceremony: `bad_request`, the
/// row survives and nothing is counted. A well-formed credential whose WebAuthn content is
/// wrong is a finish attempt: the row is consumed and the uniform answer returned.
async fn malformed(
    rig: &mut Rig,
    b: &mut Browser,
    s: &Started,
    cred: Value,
) -> (StatusCode, Value) {
    let failed = rig.failures();
    let mut garbled = cred.clone();
    garbled["response"]["clientDataJSON"] = json!("not base64 !!");
    for bad in [json!({"id": "x"}), garbled] {
        let (status, v) = rig.finish(b, s, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["code"], "bad_request", "{v}");
        assert_eq!(
            rig.rows("ceremonies"),
            1,
            "a malformed request kept the row"
        );
        assert_eq!(rig.failures(), failed, "nothing was counted");
    }
    rig.finish(b, s, truncated(cred, rig.c)).await
}

async fn negative_set(c: Ceremony) {
    for (i, f) in FAULTS.into_iter().enumerate() {
        let (status, _) = run(c, f, u8::try_from(i + 20).unwrap()).await;
        assert!(status.is_client_error(), "{c:?} {f:?}: {status}");
    }
}

#[tokio::test]
async fn webauthn_negative_set_enrol() {
    negative_set(Ceremony::Enrol).await;
}

#[tokio::test]
async fn webauthn_negative_set_reinvite() {
    negative_set(Ceremony::Reinvite).await;
}

#[tokio::test]
async fn webauthn_negative_set_sign_in() {
    negative_set(Ceremony::SignIn).await;
}

#[tokio::test]
async fn webauthn_negative_set_add_passkey() {
    negative_set(Ceremony::AddPasskey).await;
}

#[tokio::test]
async fn webauthn_negative_set_reauth() {
    negative_set(Ceremony::Reauth).await;
}
