//! The conformance-suite shims, compiled only with `test-hooks`, which a release
//! build cannot enable (`compile_error!` in `lib.rs`; CI's `release-feature-guard` proves it).
//! They exist because the suite's `oidcc` plans send no PKCE and its HtmlUnit browser cannot
//! perform WebAuthn (README in `conformance/`). Both are off unless `front` is started with
//! `--conformance-pkce-waiver <client_id>` or `--conformance-autologin <user_id>`.
use crate::oidc::authorize::params::{Prompt, Request};
use crate::oidc::authorize::txn::Pending;
use crate::oidc::authorize::{error, issue, lost_error, unavailable};
use crate::pages::PageCtx;
use crate::realm_ctx::RealmCtx;
use crate::session::{cookie, SessionCtx};
use axum::http::header::SET_COOKIE;
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nbm_store::{credentials, sessions};
use nbm_types::{ClientId, ErrorCode, NbmError, UserId};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeSet;

const ROUTE: &str = "/r/{realm}/authorize";
/// Stands in for the verifier of a waived client that sent no challenge; its S256 is
/// supplied as the missing challenge, so a verifier that is sent can never match it.
const NO_VERIFIER: &str = "conformance-pkce-waiver-verifier-0123456789";

#[derive(Debug, Clone, Default)]
pub struct Conformance {
    /// Signed in, with no ceremony, for any `/authorize` that needs one (never `prompt=none`).
    pub autologin: Option<UserId>,
    /// Clients that may omit `code_challenge` and `code_verifier`.
    pub pkce_waiver: BTreeSet<ClientId>,
}

impl Conformance {
    /// `query`, with a challenge added when a waived client sent none.
    #[must_use]
    pub fn with_challenge<'q>(&self, query: &'q str) -> Cow<'q, str> {
        let pairs: Vec<_> = form_urlencoded::parse(query.as_bytes()).collect();
        let has = |name: &str| pairs.iter().any(|(k, _)| k == name);
        let waived = pairs
            .iter()
            .find(|(k, _)| k == "client_id")
            .and_then(|(_, v)| ClientId::parse(v).ok())
            .is_some_and(|c| self.pkce_waiver.contains(&c));
        if !waived || has("code_challenge") {
            return Cow::Borrowed(query);
        }
        let mut q = form_urlencoded::Serializer::new(query.to_owned());
        q.append_pair(
            "code_challenge",
            &URL_SAFE_NO_PAD.encode(Sha256::digest(NO_VERIFIER)),
        );
        if !has("code_challenge_method") {
            q.append_pair("code_challenge_method", "S256");
        }
        Cow::Owned(q.finish())
    }

    /// The verifier a waived `client` is taken to have sent when it sent none.
    #[must_use]
    pub fn missing_verifier(&self, client: &ClientId) -> Option<&'static str> {
        self.pkce_waiver.contains(client).then_some(NO_VERIFIER)
    }

    /// For a request that would need a ceremony (no live session, or a fresh one wanted),
    /// signs the autologin user in (a new session, or the live one re-authenticated now) and
    /// answers as `authorize/continue` would. `None` when this shim does not apply.
    pub async fn autologin(
        &self,
        realm: &RealmCtx,
        ctx: &PageCtx,
        req: &Request,
        live: Option<&SessionCtx>,
        fresh: bool,
    ) -> Option<Response> {
        let user = self.autologin?;
        let silent = live.is_some_and(|s| s.user_id == user) && !fresh;
        if silent || req.enrolment.is_some() || req.prompt == Prompt::None {
            return None;
        }
        let live = live.filter(|s| s.user_id == user);
        let (session, set) = match sign_in(realm, user, live).await {
            Ok(v) => v,
            Err(e) => return Some(unavailable(realm, ctx, ROUTE, &e)),
        };
        let p = Pending::new(req.clone(), false, None);
        let mut resp = match issue::code(realm, &session, &p, &session.amr, None).await {
            Ok(Ok(code)) => issue::success(realm, ctx, &p, &code),
            Ok(Err(lost)) => {
                let (code, description) = lost_error(lost);
                error(
                    realm,
                    ctx,
                    &p.redirect_uri,
                    code,
                    description,
                    p.state.as_deref(),
                )
            }
            Err(e) => return Some(unavailable(realm, ctx, ROUTE, &e)),
        };
        if let Some(c) = set {
            resp.headers_mut().append(SET_COOKIE, c);
        }
        Some(resp)
    }
}

/// The session to answer from, and its `Set-Cookie` when it is new. The shim writes no
/// journal events: it runs only in the conformance box.
async fn sign_in(
    realm: &RealmCtx,
    user: UserId,
    live: Option<&SessionCtx>,
) -> Result<(SessionCtx, Option<axum::http::HeaderValue>), NbmError> {
    let (now, amr) = (realm.clock.now(), sessions::amr_for(false));
    if let Some(s) = live {
        let hash = s.hash;
        realm
            .store
            .write(move |tx| sessions::set_auth_time(tx, &hash, now, amr))
            .await?;
        return Ok((
            SessionCtx {
                auth_time: now,
                amr: amr.to_owned(),
                ..s.clone()
            },
            None,
        ));
    }
    let value = cookie::new_secret()?;
    let hash = cookie::hash(&value);
    let public_sid = crate::ceremony::engine::random_ulid()?;
    let secs = |v: u64| {
        i64::try_from(v).map_err(|_| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                "a session lifetime overflows",
                "",
            )
        })
    };
    let (idle, absolute) = (
        secs(realm.config.realm.idle_seconds)?,
        secs(realm.config.realm.absolute_seconds)?,
    );
    let row = realm
        .store
        .write(move |tx| {
            let row = credentials::list(tx, &user)?.first().map(|c| c.row);
            let Some(credential_row) = row else {
                return Ok(None);
            };
            let new = sessions::NewSession {
                hash,
                public_sid,
                user_id: user,
                now,
                idle_seconds: idle,
                absolute_seconds: absolute,
                credential_row,
                amr,
            };
            sessions::create(tx, &new)?;
            Ok(Some(credential_row))
        })
        .await?
        .ok_or_else(|| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                "the autologin user has no passkey row",
                "seed the user with a credential",
            )
        })?;
    let session = SessionCtx {
        hash,
        cookie: value.clone(),
        public_sid,
        user_id: user,
        auth_time: now,
        credential_row: Some(row),
        amr: amr.to_owned(),
    };
    Ok((
        session,
        Some(cookie::set_session(&value, &realm.slug, absolute)),
    ))
}
