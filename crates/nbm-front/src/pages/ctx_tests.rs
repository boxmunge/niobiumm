#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::{Look, PageCtx};
use crate::http::gate_host::{GateHostCtx, RealmState};
use crate::http::test_env::Env;
use crate::mw::headers::CspNonce;
use crate::realm_ctx::RealmCtx;
use axum::extract::FromRequestParts;
use axum::http::Request;
use nbm_types::Host;
use std::sync::Arc;

fn parts() -> axum::http::request::Parts {
    Request::builder().body(()).unwrap().into_parts().0
}

fn look(ctx: &PageCtx) -> (&'static str, bool) {
    match &ctx.look {
        Look::Builtin => ("builtin", false),
        Look::Realm {
            absolute_images, ..
        } => ("realm", *absolute_images),
    }
}

#[tokio::test]
async fn extractor_picks_look_in_order() {
    let env = Env::new();
    let (state, cap) = env.state();
    let nonce = CspNonce("n".into());

    let mut p = parts();
    let rejection = PageCtx::from_request_parts(&mut p, &state)
        .await
        .err()
        .unwrap();
    assert_eq!(rejection.status(), 500);
    assert_eq!(cap.lines()[0]["event"], "wiring_bug");

    let mut p = parts();
    p.extensions.insert(nonce.clone());
    let ctx = PageCtx::from_request_parts(&mut p, &state).await.unwrap();
    assert_eq!(look(&ctx), ("builtin", false));

    let gate = |config| GateHostCtx {
        realm_id: env.id,
        slug: env.config.realm.slug.clone(),
        host: Host::parse("app.example.com").unwrap(),
        config,
        state: RealmState::Ready,
        realm: None,
    };
    let mut p = parts();
    p.extensions.insert(nonce.clone());
    p.extensions.insert(gate(None));
    let ctx = PageCtx::from_request_parts(&mut p, &state).await.unwrap();
    assert_eq!(look(&ctx), ("builtin", false));

    let cfg = Arc::new(env.config.clone());
    let mut p = parts();
    p.extensions.insert(nonce.clone());
    p.extensions.insert(gate(Some(cfg.clone())));
    let ctx = PageCtx::from_request_parts(&mut p, &state).await.unwrap();
    assert_eq!(look(&ctx), ("realm", true));

    let (store, _) = state.stores().get(&env.id).await.unwrap();
    let realm = RealmCtx {
        realm_id: env.id,
        slug: cfg.realm.slug.clone(),
        host: cfg.realm.auth_host.clone(),
        config: cfg.clone(),
        store,
        restore_epoch: None,
        rate_salt: [0; 32],
        clock: state.clock().clone(),
        logger: state.logger().clone(),
        browser_failures: state.browser_failures().clone(),
    };
    let mut p = parts();
    p.extensions.insert(nonce);
    p.extensions.insert(gate(Some(cfg)));
    p.extensions.insert(realm);
    let ctx = PageCtx::from_request_parts(&mut p, &state).await.unwrap();
    assert_eq!(look(&ctx), ("realm", false));
}
