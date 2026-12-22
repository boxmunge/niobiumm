//! Signer calls for the configuration ops: generating a key, and running signer steps from
//! inside the store pool's blocking job (the journal commit's hook is synchronous).
use crate::ctx::Ctx;
use nbm_jws::PublicJwk;
use nbm_proto::SignerRequest;
use nbm_types::{ErrorCode, NbmError, RealmId};
use tokio::sync::{mpsc, oneshot};

/// Makes one new key for the realm.
///
/// # Errors
/// The signer's refusal, or `internal` when its reply has no valid `public_jwk`.
pub(crate) async fn generate_key(ctx: &Ctx, realm_id: RealmId) -> Result<PublicJwk, NbmError> {
    let r = ctx
        .signer
        .call(SignerRequest::KeyGenerate { realm_id })
        .await?;
    r.get("public_jwk")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .ok_or_else(|| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                "The signer's key.generate reply has no valid public_jwk.",
                "Check the signer and admin are the same version.",
            )
        })
}

/// The kids of the keys the signer holds for the realm.
///
/// # Errors
/// The signer's refusal, or `internal` when its reply is malformed.
pub(crate) async fn key_list(
    ctx: &Ctx,
    realm_id: RealmId,
) -> Result<std::collections::BTreeSet<String>, NbmError> {
    let reply = ctx.signer.call(SignerRequest::KeyList { realm_id }).await?;
    reply
        .get("keys")
        .and_then(|k| k.as_array())
        .and_then(|keys| {
            keys.iter()
                .map(|k| k.get("kid")?.as_str().map(str::to_owned))
                .collect()
        })
        .ok_or_else(|| {
            NbmError::new(
                ErrorCode::Internal,
                None,
                "The signer's key.list reply is malformed.",
                "Check the signer and admin are the same version.",
            )
        })
}

type Call = (Vec<SignerRequest>, oneshot::Sender<Result<(), NbmError>>);

/// Lets a blocking job make signer calls, which run on the async side.
pub(crate) struct Bridge(mpsc::UnboundedSender<Call>);

impl Bridge {
    /// Runs the requests in order, stopping at the first failure.
    ///
    /// # Errors
    /// The signer's refusal, or `internal` when the async side has gone.
    pub(crate) fn run(&self, reqs: Vec<SignerRequest>) -> Result<(), NbmError> {
        let gone = || {
            NbmError::new(
                ErrorCode::Internal,
                None,
                "The signer step could not be run: admin's request task has ended.",
                "Restart admin to finish the operation.",
            )
        };
        let (tx, rx) = oneshot::channel();
        self.0.send((reqs, tx)).map_err(|_| gone())?;
        rx.blocking_recv().map_err(|_| gone())?
    }
}

/// Runs `job` on the store pool with a [`Bridge`] to the signer, and returns its result.
pub(crate) async fn with_signer<T: Send + 'static>(
    ctx: &Ctx,
    job: impl FnOnce(&Bridge) -> T + Send + 'static,
) -> T {
    let (tx, mut rx) = mpsc::unbounded_channel::<Call>();
    let pool = ctx.pool.clone();
    let task = tokio::spawn(async move { pool.run(move || job(&Bridge(tx))).await });
    while let Some((reqs, reply)) = rx.recv().await {
        let mut out = Ok(());
        for req in reqs {
            if let Err(e) = ctx.signer.call(req).await {
                out = Err(e);
                break;
            }
        }
        // The job may have stopped waiting; its own result tells the story then.
        let _ = reply.send(out);
    }
    match task.await {
        Ok(v) => v,
        Err(e) => match e.try_into_panic() {
            Ok(p) => std::panic::resume_unwind(p),
            Err(_) => std::panic::resume_unwind(Box::new("signer job cancelled")),
        },
    }
}
