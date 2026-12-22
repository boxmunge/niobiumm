//! The `/token` test fixture shared by the code-grant and refresh-grant tests: a front with a
//! real signer, an app client named `shop-app`, and a browser signed in as a member named Ann.
//! Codes come from real `GET /authorize` requests (silent sign-on).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use crate::ceremony::harness::{signed_in_as, Browser, Front};
use crate::http::router;
use crate::http::test_env::{body, proxied, AUTH};
use crate::oidc::harness::app_client;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use axum::Router;
use nbm_store::write_config;
use nbm_types::{ClientId, RedirectUri, Ulid};
use serde_json::Value;
use std::collections::BTreeSet;
use tower::ServiceExt;

pub(crate) const CB: &str = "https://shop.example.com/auth/callback";
pub(crate) const CB2: &str = "https://shop.example.com/other";
pub(crate) const VERIFIER: &str = "dBjftJeZ4CVP-mJ92K9qqUMuRoHf3VUnnl8kqo7XvRg";
/// `base64url(sha256(VERIFIER))`.
pub(crate) const CHALLENGE: &str = "qmNrTrZj6rqt1FbRXebkS2SRmGFoBowudXHd-Om_YHo";

pub(crate) type Got = (StatusCode, Value, HeaderMap);

pub(crate) struct Shop {
    pub(crate) front: Front,
    pub(crate) app: Router,
    pub(crate) client: ClientId,
    pub(crate) secret: String,
    pub(crate) user: Ulid,
    pub(crate) b: Browser,
}

/// A front with a real signer, an app client with `CB` and `CB2` registered, and a browser
/// signed in ten seconds ago as a member named Ann.
pub(crate) async fn shop() -> Shop {
    let front = Front::with_signer();
    let (client, secret) = app_client(&front, "shop-app", CB);
    let mut cfg = (*front.config()).clone();
    let c = cfg.clients.iter_mut().find(|c| c.client_id == client);
    c.unwrap()
        .redirect_uris
        .push(RedirectUri::parse(CB2).unwrap());
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    let user = Ulid::from_bytes([7; 16]);
    let b = signed_in_as(&front, &user, false, 10).await;
    let app = router::build(front.state.clone());
    Shop {
        front,
        app,
        client,
        secret,
        user,
        b,
    }
}

impl Shop {
    /// A fresh code from silent sign-on for `scope`, redirecting to `cb`.
    pub(crate) async fn code_for(&mut self, scope: &str, cb: &str) -> String {
        let q = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", &self.client.to_string()),
                ("redirect_uri", cb),
                ("scope", scope),
                ("state", "st"),
                ("nonce", "n0"),
                ("code_challenge", CHALLENGE),
                ("code_challenge_method", "S256"),
            ])
            .finish();
        let (status, _, h) = self.b.get(&format!("/r/shop/authorize?{q}")).await;
        assert_eq!(status, StatusCode::FOUND);
        let loc = h["location"].to_str().unwrap();
        let query = loc.split_once('?').unwrap().1;
        form_urlencoded::parse(query.as_bytes())
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned()
    }

    pub(crate) async fn code(&mut self, scope: &str) -> String {
        self.code_for(scope, CB).await
    }

    /// The exchange form for `code` as this client (post method), with `over` applied: a
    /// replaced value, or a name removed when the value is `None`.
    pub(crate) fn form(&self, code: &str, over: &[(&str, Option<&str>)]) -> String {
        let (id, secret) = (self.client.to_string(), self.secret.clone());
        let pairs: Vec<(&str, String)> = vec![
            ("grant_type", "authorization_code".into()),
            ("code", code.into()),
            ("redirect_uri", CB.into()),
            ("code_verifier", VERIFIER.into()),
            ("client_id", id),
            ("client_secret", secret),
        ];
        encode(pairs, over)
    }

    /// The refresh form for `token` as this client, with `scope` if given and `over` applied
    /// as in [`Shop::form`].
    pub(crate) fn refresh_form(
        &self,
        token: &str,
        scope: Option<&str>,
        over: &[(&str, Option<&str>)],
    ) -> String {
        let mut pairs: Vec<(&str, String)> = vec![
            ("grant_type", "refresh_token".into()),
            ("refresh_token", token.into()),
            ("client_id", self.client.to_string()),
            ("client_secret", self.secret.clone()),
        ];
        if let Some(s) = scope {
            pairs.push(("scope", s.into()));
        }
        encode(pairs, over)
    }

    pub(crate) async fn post(&self, form: String, header: Option<(&str, &str)>) -> Got {
        let mut b = proxied("POST", "/r/shop/token", AUTH)
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some((k, v)) = header {
            b = b.header(k, v);
        }
        let resp = self
            .app
            .clone()
            .oneshot(b.body(Body::from(form)).unwrap())
            .await
            .unwrap();
        let (status, headers) = (resp.status(), resp.headers().clone());
        let text = body(resp).await;
        let v = serde_json::from_str(&text).unwrap_or_else(|_| panic!("{status}: {text:?}"));
        (status, v, headers)
    }

    pub(crate) async fn exchange(&self, code: &str) -> Got {
        self.post(self.form(code, &[]), None).await
    }

    /// Refreshes `token` as this client, narrowing to `scope` if given.
    pub(crate) async fn refresh(&self, token: &str, scope: Option<&str>) -> Got {
        self.post(self.refresh_form(token, scope, &[]), None).await
    }

    pub(crate) fn families(&self) -> i64 {
        self.front.query_i64("SELECT count(*) FROM families")
    }
}

fn encode<'a>(mut pairs: Vec<(&'a str, String)>, over: &[(&'a str, Option<&str>)]) -> String {
    for (name, value) in over {
        pairs.retain(|(k, _)| k != name);
        if let Some(v) = value {
            pairs.push((name, (*v).to_owned()));
        }
    }
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

pub(crate) fn assert_invalid_grant(got: &Got) {
    assert_eq!(got.0, StatusCode::BAD_REQUEST, "{:?}", got.1);
    assert_eq!(got.1["error"], "invalid_grant");
    assert_eq!(got.2["cache-control"], "no-store");
}

pub(crate) fn keys(v: &Value) -> BTreeSet<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

pub(crate) fn set<'a>(names: &[&'a str]) -> BTreeSet<&'a str> {
    names.iter().copied().collect()
}

pub(crate) fn log_text(front: &Front) -> String {
    Value::Array(front.cap.lines()).to_string()
}
