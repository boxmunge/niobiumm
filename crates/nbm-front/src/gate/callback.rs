//! `GET /__boxmunge/gate/callback` on a protected host (contract §5.3). It finishes a gate
//! sign-in: it opens the browser's gate transaction, redeems the code with the same two
//! functions as `/token`, and creates a gate session bound to this host, the realm
//! and the realm session, in the transaction that re-checks that session. It
//! mints no token and creates no refresh family.
//!
//! Answers: `303` to the transaction's return path with the gate cookie; the
//! failure page (`400`, `gate-failed`) for anything wrong with the request, the transaction or
//! the code, clearing the transaction unless it is valid and only `state` differs (another tab's live sign-in stays intact); `503` for a store error. With the
//! signer down it redeems nothing.
//!
//! Never logged: the query, the code, `state`, `nonce`, the verifier or either cookie value.
use crate::cookies::{self, TxnExpect, TxnPurpose};
use crate::gate::redirect::{return_path, GateTxn};
use crate::gate::{self, callback_uri, cookie};
use crate::http::gate_host::{GateHostCtx, RealmState};
use crate::http::page;
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::headers::CspNonce;
use crate::mw::request_id::{ClientIp, RequestId};
use crate::oidc::token::grant::{code_matches, take_code};
use crate::pages::{respond, PageCtx};
use crate::rate::{Decision, RateKey, GATE_CALLBACK};
use crate::realm_ctx::RealmCtx;
use crate::session::cookie::{hash, new_secret};
use axum::extract::{RawQuery, State};
use axum::http::header::{LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use nbm_store::gate::{self as store_gate, NewGateSession};
use nbm_store::{refresh, sessions, ClientKind};
use nbm_types::{ClientId, ErrorCode, Host, NbmError};
use std::collections::HashMap;
use std::sync::Arc;
use subtle::ConstantTimeEq;

/// Why the callback did not set a session.
enum Fail {
    /// The request, transaction or code is wrong: the failure page, clearing the txn.
    Refused,
    /// The txn is valid but `state` is not its own: the failure page, and
    /// the txn stays, so a stale or forged callback cannot end another tab's live sign-in.
    OtherState,
    /// A store error or a misconfigured realm: `503`.
    Down(NbmError),
}

impl From<NbmError> for Fail {
    fn from(e: NbmError) -> Self {
        Self::Down(e)
    }
}

/// The authorize response's parameters. `clean` is false when any key repeats or `error` is
/// present; `state` is then the first value, so the state check can still come first.
struct Answer {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    clean: bool,
}

fn answer(query: Option<&str>) -> Answer {
    let mut seen: HashMap<String, String> = HashMap::new();
    let mut clean = true;
    for (k, v) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        // A repeat keeps the first value: `state` is read before `clean` is.
        if seen.contains_key(k.as_ref()) {
            clean = false;
        } else {
            seen.insert(k.into_owned(), v.into_owned());
        }
    }
    clean &= !seen.contains_key("error");
    Answer {
        code: seen.remove("code"),
        state: seen.remove("state"),
        iss: seen.remove("iss"),
        clean,
    }
}

/// The handler. Its order is fixed: the throttle, the realm's state,
/// the signer, the transaction, the parameters, the code, then one write.
pub async fn callback(
    State(state): State<AppState>,
    ctx: GateHostCtx,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    ip: ClientIp,
    nonce: CspNonce,
    rid: RequestId,
) -> Response {
    let key = RateKey::Ip(ip.rate_key());
    let now = state.clock().now();
    // A fixed limit, so no `throttled` line (spec §13).
    if let Decision::Throttled { retry_after } =
        state
            .volume()
            .gate_callback
            .allow(&ctx.realm_id, &key, now, GATE_CALLBACK)
    {
        return page::throttled(&nonce, retry_after);
    }
    let Some(realm) = ctx.realm.as_ref() else {
        return match ctx.state {
            RealmState::Maintenance => page::builtin(&gate::RESTORING, &nonce),
            // The configuration is missing or unusable; the cache has logged why.
            RealmState::Ready => page::maintenance(&nonce),
        };
    };
    // Nothing is redeemed or written, and the transaction cookie is kept.
    if !state.signer_health().is_up() {
        return gate::signer_down(&nonce);
    }
    if let Some(hider) = cookies::gate_hider(&headers) {
        return gate::cookie_unreadable(&state, realm, &nonce, &hider);
    }
    let cb = Callback {
        state: &state,
        realm,
        host: &ctx.host,
        nonce: &nonce,
        rid,
    };
    match cb.finish(query.as_deref(), &headers).await {
        Ok(resp) => resp,
        Err(Fail::Refused) => cb.failed(true),
        Err(Fail::OtherState) => cb.failed(false),
        Err(Fail::Down(e)) if e.code == ErrorCode::RealmNotReady => {
            page::builtin(&gate::RESTORING, &nonce)
        }
        Err(Fail::Down(e)) => cb.down(&e),
    }
}

struct Callback<'a> {
    state: &'a AppState,
    realm: &'a RealmCtx,
    host: &'a Host,
    nonce: &'a CspNonce,
    rid: RequestId,
}

fn internal(message: &str) -> NbmError {
    NbmError::new(ErrorCode::Internal, None, message, "report this as a bug")
}

impl Callback<'_> {
    /// The realm's one gate client.
    fn gate_client(&self) -> Result<ClientId, NbmError> {
        let mut gates = self
            .realm
            .config
            .clients
            .iter()
            .filter(|c| c.kind == ClientKind::Gate);
        match (gates.next(), gates.next()) {
            (Some(c), None) => Ok(c.client_id),
            _ => Err(internal(
                "the realm's configuration must hold exactly one gate client",
            )),
        }
    }

    /// The browser's gate transaction, opened for this realm, host and restore epoch.
    fn txn(&self, headers: &HeaderMap) -> Option<GateTxn> {
        let sealed = cookies::cookie(headers, cookie::TXN)?;
        let expect = TxnExpect {
            realm_id: &self.realm.realm_id,
            host: self.host,
            now: self.realm.clock.now(),
            restore_epoch: self.realm.restore_epoch,
        };
        let payload = self
            .state
            .mac()
            .open(TxnPurpose::GateTxn, sealed, &expect)?;
        GateTxn::from_data(&payload.data)
    }

    async fn finish(&self, query: Option<&str>, headers: &HeaderMap) -> Result<Response, Fail> {
        let gate_client = self.gate_client()?;
        let txn = self.txn(headers).ok_or(Fail::Refused)?;
        let a = answer(query);
        let state_ok = a
            .state
            .as_deref()
            .is_some_and(|s| bool::from(s.as_bytes().ct_eq(txn.state.as_bytes())));
        if !state_ok {
            return Err(Fail::OtherState);
        }
        // Only a request that proves the transaction's `state` can end it: a cross-site GET
        // with `?error=` or a repeated key must not.
        if !a.clean {
            return Err(Fail::Refused);
        }
        let iss_ok = a.iss.as_deref() == Some(self.realm.config.realm.issuer.as_str());
        let (true, Some(text)) = (iss_ok, a.code.as_deref()) else {
            return Err(Fail::Refused);
        };
        let code = take_code(self.realm, Some(text))
            .await?
            .ok_or(Fail::Refused)?;
        let uri = callback_uri(self.host.as_str());
        if !code_matches(&code, &gate_client, &uri, &txn.verifier)
            || code.nonce.as_deref() != Some(txn.nonce.as_str())
        {
            return Err(Fail::Refused);
        }
        let value = new_secret()?;
        let (now, epoch, user) = (
            self.realm.clock.now(),
            self.realm.restore_epoch,
            code.user_id,
        );
        let new = NewGateSession {
            cookie_hash: hash(&value),
            host: self.host.clone(),
            session_hash: code.session_hash,
            now,
        };
        // The realm session must be live for the code's user, with its credential,
        // in the transaction that creates the gate session.
        let max_age = self
            .realm
            .store
            .write(move |tx| {
                let live = sessions::live(tx, &new.session_hash, now, epoch)?;
                let Some(live) = live.filter(|l| l.user_id == user) else {
                    return Ok(None);
                };
                let Some(row) = live.credential_row else {
                    return Ok(None);
                };
                let max_age = live.absolute_expires_at.saturating_sub(now);
                if max_age < 1 || !refresh::credential_alive(tx, &user, row)? {
                    return Ok(None);
                }
                // Signing in to the host again replaces the session's older gate rows there.
                if !store_gate::create(tx, &new)? {
                    return Ok(None);
                }
                Ok(Some(max_age))
            })
            .await?
            .ok_or(Fail::Refused)?;
        // The return path was checked when it was sealed; checking again costs nothing.
        let to = HeaderValue::try_from(return_path(Some(&txn.ret)))
            .map_err(|_| internal("a return path is not a header value"))?;
        let mut resp = (StatusCode::SEE_OTHER, [(LOCATION, to)]).into_response();
        let h = resp.headers_mut();
        h.append(SET_COOKIE, cookie::set(&value, max_age)?);
        h.append(SET_COOKIE, cookie::clear_txn());
        Ok(resp)
    }

    /// The failure page in the realm's look; `clear` drops the transaction.
    fn failed(&self, clear: bool) -> Response {
        let ctx = PageCtx::gate(self.nonce.clone(), Arc::clone(&self.realm.config));
        let mut resp = respond(&gate::FAILED, &ctx, self.state.logger());
        if clear {
            resp.headers_mut().append(SET_COOKIE, cookie::clear_txn());
        }
        resp
    }

    /// A store error or a misconfigured realm: logged, then `503` in the realm's look.
    fn down(&self, e: &NbmError) -> Response {
        let realm = self.realm;
        self.state.logger().emit_coalesced(
            &format!("gate_callback_failed {}", realm.realm_id),
            Line::new(
                Level::Error,
                "gate_callback_failed",
                format!(
                    "the gate callback failed: {}: {}",
                    e.code.as_str(),
                    e.message
                ),
            )
            .request_id(self.rid.0)
            .realm(&realm.slug),
        );
        let ctx = PageCtx::gate(self.nonce.clone(), Arc::clone(&realm.config));
        respond(&crate::pages::Page::Maintenance, &ctx, self.state.logger())
    }
}

#[cfg(test)]
#[path = "callback_tests.rs"]
mod tests;
