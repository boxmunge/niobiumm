//! Everything a realm endpoint needs, resolved once per request by the realm layer.
use crate::cache::store::RealmStore;
use crate::cookies::TxnPurpose;
use crate::cookies::{self, BoundCookie, FormPurpose, FormToken, MacKey, TxnExpect, TxnPayload};
use crate::http::state::AppState;
use crate::log::Logger;
use crate::rate_browser::BrowserFailures;
use axum::http::HeaderMap;
use nbm_store::RealmConfig;
use nbm_types::{Clock, Host, RealmId, RealmSlug};
use std::sync::Arc;

/// A ready realm: its configuration, its open store and the `meta` values requests need.
#[derive(Clone)]
pub struct RealmCtx {
    pub realm_id: RealmId,
    pub slug: RealmSlug,
    pub host: Host,
    pub config: Arc<RealmConfig>,
    pub store: RealmStore,
    pub restore_epoch: Option<i64>,
    pub rate_salt: [u8; 32],
    pub clock: Arc<dyn Clock + Send + Sync>,
    pub logger: Logger,
    pub browser_failures: Arc<BrowserFailures>,
}

impl RealmCtx {
    /// The one place a ready realm's context is built, for the realm layer and the gate
    /// layer alike. `host` is the realm's auth host.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn assemble(
        state: &AppState,
        realm_id: RealmId,
        slug: RealmSlug,
        auth_host: Host,
        config: Arc<RealmConfig>,
        store: RealmStore,
        restore_epoch: Option<i64>,
        rate_salt: [u8; 32],
    ) -> Self {
        Self {
            realm_id,
            slug,
            host: auth_host,
            config,
            store,
            restore_epoch,
            rate_salt,
            clock: state.clock().clone(),
            logger: state.logger().clone(),
            browser_failures: Arc::clone(state.browser_failures()),
        }
    }

    /// This realm's pending authorization transaction: the cookie named for this realm's
    /// slug, opened for [`TxnPurpose::Authz`] against this realm, this auth host, now and the
    /// realm's restore epoch. Another realm's cookie on the same host is never read.
    #[must_use]
    pub fn open_authz(&self, mac: &MacKey, headers: &HeaderMap) -> Option<TxnPayload> {
        let purpose = TxnPurpose::Authz;
        let value = cookies::cookie(headers, &purpose.cookie_name(&self.slug))?;
        mac.open(
            purpose,
            value,
            &TxnExpect {
                realm_id: &self.realm_id,
                host: &self.host,
                now: self.clock.now(),
                restore_epoch: self.restore_epoch,
            },
        )
    }

    /// Whether `token` is a live form token for `purpose` in this realm, bound to the value of
    /// cookie `bound_to`. A request without that cookie fails exactly like a bad token.
    #[must_use]
    pub fn form_token_ok(
        &self,
        mac: &MacKey,
        headers: &HeaderMap,
        purpose: FormPurpose,
        bound_to: &str,
        token: &str,
    ) -> bool {
        let Some(bound) = cookies::cookie(headers, bound_to).and_then(|v| BoundCookie::new(v).ok())
        else {
            return false;
        };
        FormToken::verify(mac, purpose, &self.realm_id, bound, token, self.clock.now())
    }
}
