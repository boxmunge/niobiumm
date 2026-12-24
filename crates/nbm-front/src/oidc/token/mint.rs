//! Token signing through the signer (contract §4.5): one connection, an ID token and an access
//! token. The front holds no key; it only builds claims.
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::source_share::QueueSource;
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
    let both = async {
        let mut c = state.signer().connect().await?;
        let id_token = sign(&mut c, realm, TokenKind::IdToken, claims_id).await?;
        let access_token = sign(&mut c, realm, TokenKind::AccessToken, claims_at).await?;
        Ok(Minted {
            id_token,
            access_token,
        })
    };
    // Both calls together end by the request's deadline, not one call timeout each.
    let left = crate::deadline::bounded(crate::http::state::SIGNER_CALL_TIMEOUT.saturating_mul(2));
    tokio::time::timeout(left, both).await.unwrap_or_else(|_| {
        Err(NbmError::new(
            ErrorCode::Internal,
            None,
            "the signer did not sign within the request's time",
            "the signer is slow to answer; check its health and load",
        ))
    })
}

/// As [`sign_both`], and on failure runs `cleanup` with the error, answering with what it
/// returns. Both run detached ([`detached`]): when the request stopped waiting (the handler
/// timeout, a client gone) the cleanup still runs, and it runs too when signing succeeded but
/// the tokens could no longer be handed over, so a grant that committed and was not delivered
/// is always undone or revoked.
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
    F: FnOnce(RealmCtx, NbmError) -> Fut + Send + Clone + 'static,
    Fut: Future<Output = NbmError> + Send,
{
    let (state, realm) = (state.clone(), realm.clone());
    let (on_error, late) = (cleanup.clone(), realm.clone());
    // The signing keeps the request's deadline in its own task; the cleanup does not, so it
    // always gets to undo the grant.
    let deadline = crate::deadline::current();
    let work = async move {
        let signed =
            crate::deadline::carry(deadline, sign_both(&state, &realm, claims_id, claims_at));
        match signed.await {
            Ok(m) => Ok(m),
            Err(e) => Err(on_error(realm, e).await),
        }
    };
    detached(work, move |out| async move {
        if out.is_ok() {
            let e = cleanup(late.clone(), not_delivered()).await;
            undelivered(&late, &e);
        }
    })
    .await?
}

/// The error a cleanup is given for tokens signed but never handed to the client.
#[must_use]
pub fn not_delivered() -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        "the request stopped waiting before its tokens were handed over",
        "Nothing to do: the grant was undone, and the client may retry.",
    )
}

/// Logs what the cleanup of an undelivered grant answered.
pub fn undelivered(realm: &RealmCtx, e: &NbmError) {
    realm.logger.emit(
        Line::new(
            Level::Warn,
            "grant_not_delivered",
            format!(
                "a grant was not delivered and was cleaned up: {}",
                e.message
            ),
        )
        .realm(&realm.slug),
    );
}

/// Runs `work` as a task of its own, so it finishes whether or not the request still waits,
/// and hands its answer to the request. When the request has stopped waiting, `late` runs on
/// the answer instead, in the same task. The task keeps the request's store-queue source, so
/// its store work counts in that source's share whether or not the request still waits.
///
/// # Errors
/// `internal` when the task ended without an answer; a panic in it is resumed here.
pub async fn detached<T, W, L, LF>(work: W, late: L) -> Result<T, NbmError>
where
    T: Send + 'static,
    W: Future<Output = T> + Send + 'static,
    L: FnOnce(T) -> LF + Send + 'static,
    LF: Future<Output = ()> + Send,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    let source = QueueSource::current();
    let task = tokio::spawn(QueueSource::scope_opt(source, async move {
        if let Err(out) = tx.send(work.await) {
            late(out).await;
        }
    }));
    if let Ok(out) = rx.await {
        return Ok(out);
    }
    match task.await {
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(e) => Err(ended(&e.to_string())),
        Ok(()) => Err(ended("no answer was sent")),
    }
}

fn ended(why: &str) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        format!("the grant task ended without an answer: {why}"),
        "Report this as a bug.",
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[tokio::test]
    async fn detached_work_and_its_late_step_keep_the_requests_store_queue_source() {
        let src = QueueSource::of(std::net::IpAddr::from([192, 0, 2, 7]));
        let got = src
            .scope(detached(async { QueueSource::current() }, |_| async {}))
            .await
            .unwrap();
        assert_eq!(got, Some(src));
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        let request = src.scope(detached(
            async move {
                wait.await.unwrap();
            },
            move |()| async move {
                tx.send(QueueSource::current()).unwrap();
            },
        ));
        // The request stops waiting before the work ends: the late step runs in its source.
        drop(tokio::time::timeout(std::time::Duration::from_millis(10), request).await);
        go.send(()).unwrap();
        assert_eq!(rx.await.unwrap(), Some(src));
    }
}
