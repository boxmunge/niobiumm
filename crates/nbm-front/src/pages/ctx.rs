//! What a page needs beyond its content: the request's nonce, whose look it wears and where
//! its form may post.
use crate::http::gate_host::GateHostCtx;
use crate::http::page::wiring_bug;
use crate::http::state::AppState;
use crate::mw::headers::{CspNonce, Origin};
use crate::realm_ctx::RealmCtx;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::response::Response;
use nbm_store::RealmConfig;
use nbm_types::Sha256Hex;
use std::sync::Arc;

/// Whose brand a page wears.
#[derive(Clone)]
pub enum Look {
    /// The built-in look, for requests that belong to no realm.
    Builtin,
    /// A realm's brand. `absolute_images` makes image URLs point at the auth host, for pages
    /// served on a gate host.
    Realm {
        config: Arc<RealmConfig>,
        absolute_images: bool,
    },
}

#[derive(Clone)]
pub struct PageCtx {
    pub nonce: CspNonce,
    pub look: Look,
    pub form_action: Option<Origin>,
}

impl PageCtx {
    #[must_use]
    pub fn builtin(nonce: CspNonce) -> Self {
        Self::new(nonce, Look::Builtin)
    }

    /// A page on the realm's auth host: images are relative.
    #[must_use]
    pub fn realm(nonce: CspNonce, config: Arc<RealmConfig>) -> Self {
        Self::new(
            nonce,
            Look::Realm {
                config,
                absolute_images: false,
            },
        )
    }

    /// A page on a gate host: images come from the auth host.
    #[must_use]
    pub fn gate(nonce: CspNonce, config: Arc<RealmConfig>) -> Self {
        Self::new(
            nonce,
            Look::Realm {
                config,
                absolute_images: true,
            },
        )
    }

    fn new(nonce: CspNonce, look: Look) -> Self {
        Self {
            nonce,
            look,
            form_action: None,
        }
    }

    /// Lets the page's form post to `origin` (the CSP `form-action` source).
    #[must_use]
    pub fn with_form_action(mut self, origin: Origin) -> Self {
        self.form_action = Some(origin);
        self
    }

    pub(super) fn config(&self) -> Option<&RealmConfig> {
        match &self.look {
            Look::Builtin => None,
            Look::Realm { config, .. } => Some(config),
        }
    }

    /// The URL of a brand image under this look.
    pub(super) fn image_url(&self, sha: &Sha256Hex) -> Option<String> {
        let Look::Realm {
            config,
            absolute_images,
        } = &self.look
        else {
            return None;
        };
        let origin = if *absolute_images {
            format!("https://{}", config.realm.auth_host)
        } else {
            String::new()
        };
        Some(format!("{origin}/r/{}/brand/{sha}", config.realm.slug))
    }
}

impl FromRequestParts<AppState> for PageCtx {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        let nonce = parts
            .extensions
            .get::<CspNonce>()
            .cloned()
            .ok_or_else(|| wiring_bug(state, parts, "the CSP nonce"))?;
        if let Some(realm) = parts.extensions.get::<RealmCtx>() {
            return Ok(Self::realm(nonce, Arc::clone(&realm.config)));
        }
        if let Some(GateHostCtx {
            config: Some(config),
            ..
        }) = parts.extensions.get::<GateHostCtx>()
        {
            return Ok(Self::gate(nonce, Arc::clone(config)));
        }
        Ok(Self::builtin(nonce))
    }
}

#[cfg(test)]
#[path = "ctx_tests.rs"]
mod tests;
