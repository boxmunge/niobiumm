//! `asset.put` (contract §6.22): stores one brand image for a ready realm. Not journaled;
//! writes a `brand.asset_stored` audit record when the image is new.
use super::apply::{not_ready, refuse_state, Requester};
use super::read::resolve;
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::state::{inspect, RealmState};
use base64::Engine;
use nbm_store::assets;
use nbm_types::{NbmError, RealmSlug};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
    data: String,
}

pub async fn asset_put(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    let Args { realm, data } = parse_args(&req.args)?;
    let (id, _, too_new) = resolve(ctx, &realm)?;
    if too_new {
        return Err(not_ready("journal_too_new"));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data.as_bytes())
        .map_err(|e| {
            NbmError::invalid(
                format!("The data is not standard base64 with padding ({e})."),
                "Encode the image file with standard base64 (RFC 4648 section 4), with padding.",
            )
            .at("/args/data")
        })?;
    let who = Requester {
        actor: req.actor.clone(),
        request_id: req.id.clone(),
        system: false,
    };
    let _realm = ctx.locks.lock(&id).await;
    super::realm_op::no_open_intent(&ctx.paths, &id, realm.as_str())?;
    let (paths, now) = (ctx.paths.clone(), ctx.clock.now());
    ctx.pool
        .run(move || {
            let state = inspect(&paths, &id, false, now).state;
            if state != RealmState::Ready {
                return Err(refuse_state(state));
            }
            let out = assets::put(&paths.config_dir(), &id, &bytes).map_err(|e| {
                if e.field.is_none() && e.code != nbm_types::ErrorCode::Internal {
                    e.at("/args/data")
                } else {
                    e
                }
            })?;
            if out.stored {
                let details = json!({"sha256": out.sha256, "media_type": out.media_type.as_str(),
                                     "bytes": out.bytes});
                super::apply::audit(&paths, &id, &who, now, "brand.asset_stored", details)?;
            }
            Ok(
                json!({"sha256": out.sha256, "media_type": out.media_type.as_str(),
                      "bytes": out.bytes, "stored": out.stored}),
            )
        })
        .await
}
