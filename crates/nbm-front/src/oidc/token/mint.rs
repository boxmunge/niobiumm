//! Token signing through the signer (contract §4.5): one connection, an ID token and an access
//! token. The front holds no key; it only builds claims.
use crate::http::state::AppState;
use crate::realm_ctx::RealmCtx;
use nbm_proto::{SignerClient, SignerRequest, TokenKind};
use nbm_types::{ErrorCode, NbmError};
use serde_json::Value;
use std::future::Future;

/// The two signed tokens of a grant response.
pub struct Minted {
    pub id_token: String,
    pub access_token: String,
}

async fn sign(
    c: &mut SignerClient,
    realm: &RealmCtx,
    kind: TokenKind,
    claims: Value,
) -> Result<String, NbmError> {
    let realm_id = realm.realm_id;
    let out = c
        .call(SignerRequest::Sign {
            realm_id,
            kind,
            claims,
        })
        .await?;
    match out.get("token").and_then(Value::as_str) {
        Some(t) => Ok(t.to_owned()),
        None => Err(NbmError::new(
            ErrorCode::Internal,
            None,
            "the signer answered sign without a token",
            "check that the signer and front images are the same release",
        )),
    }
}

/// Signs `claims_id` as an ID token and `claims_at` as an access token over one connection.
///
/// # Errors
/// The signer is unreachable, refuses, or answers without a token.
pub async fn sign_both(
    state: &AppState,
    realm: &RealmCtx,
    claims_id: Value,
    claims_at: Value,
) -> Result<Minted, NbmError> {
    let mut c = state.signer().connect().await?;
    let id_token = sign(&mut c, realm, TokenKind::IdToken, claims_id).await?;
    let access_token = sign(&mut c, realm, TokenKind::AccessToken, claims_at).await?;
    Ok(Minted {
        id_token,
        access_token,
    })
}

/// As [`sign_both`], and on failure runs `cleanup` with the error, answering with what it
/// returns. Both run as a task of their own, so a request that stops waiting (the handler
/// timeout, a client gone) still finishes the cleanup: a grant that committed and was not
/// delivered is always undone or revoked.
///
/// # Errors
/// What `cleanup` returns.
pub async fn sign_both_or_clean_up<F, Fut>(
    state: &AppState,
    realm: &RealmCtx,
    claims_id: Value,
    claims_at: Value,
    cleanup: F,
) -> Result<Minted, NbmError>
where
    F: FnOnce(RealmCtx, NbmError) -> Fut + Send + 'static,
    Fut: Future<Output = NbmError> + Send,
{
    let (state, realm) = (state.clone(), realm.clone());
    let task = tokio::spawn(async move {
        match sign_both(&state, &realm, claims_id, claims_at).await {
            Ok(m) => Ok(m),
            Err(e) => Err(cleanup(realm, e).await),
        }
    });
    match task.await {
        Ok(r) => r,
        Err(e) => match e.try_into_panic() {
            Ok(p) => std::panic::resume_unwind(p),
            Err(e) => Err(NbmError::new(
                ErrorCode::Internal,
                None,
                format!("the signing task ended without an answer: {e}"),
                "Report this as a bug.",
            )),
        },
    }
}
