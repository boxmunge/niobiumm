//! The `Gated` fixture: the shop (a real signer, the `shop-app` client and a browser signed in
//! as a member), plus an app client `site` allowing `member` and `ops` that owns three gate
//! routes, and helpers that call `/gate/check` the way the proxy's `forward_auth` does.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use crate::ceremony::harness::{signed_in_as, Browser};
use crate::gate::check::Nav;
use crate::http::test_env::{body, TOKEN};
use crate::oidc::harness::app_client;
use crate::oidc::shop::{shop, Shop};
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use nbm_store::{write_config, ClientKind, GateRouteEntry, RoleEntry, RoleState};
use nbm_types::{ClientId, Clock, Host, RedirectUri, RoleName, RouteId, Ulid};
use rusqlite::types::Value as Sql;
use rusqlite::Connection;
use tower::ServiceExt;

pub const SITE: &str = "site.example.com";
pub const STAGING: &str = "staging.site.example.com";
pub const GATE_CLIENT: &str = "cl_01jf0000000000000000000003";
pub const URI: &str = "/orders/7?tab=open";

pub type Got = (StatusCode, HeaderMap, String);

pub struct Gated {
    pub s: Shop,
    pub site: ClientId,
}

fn role(name: &str) -> RoleName {
    RoleName::parse(name).unwrap()
}

fn route(host: &str, id: &str, client: ClientId, roles: &[&str]) -> GateRouteEntry {
    GateRouteEntry {
        host: Host::parse(host).unwrap(),
        route_id: RouteId::parse(id).unwrap(),
        client_id: client,
        roles: roles.iter().map(|r| role(r)).collect(),
    }
}

impl Gated {
    pub async fn new() -> Self {
        let s = shop().await;
        let mut cfg = (*s.front.config()).clone();
        for r in ["member", "ops"] {
            cfg.roles.push(RoleEntry {
                name: role(r),
                state: RoleState::Active,
                disabled_at: None,
                created_at: 1_700_000_000,
            });
        }
        write_config(&s.front.env.paths.config_dir(), &cfg).unwrap();
        let (site, _) = app_client(&s.front, "site", "https://site.example.com/cb");
        let mut cfg = (*s.front.config()).clone();
        for c in &mut cfg.clients {
            if c.client_id == site {
                c.allowed_roles = vec![role("member"), role("ops")];
            }
            if c.kind == ClientKind::Gate {
                c.redirect_uris = [SITE, STAGING]
                    .iter()
                    .map(|h| RedirectUri::parse(&crate::gate::callback_uri(h)).unwrap())
                    .collect();
            }
        }
        cfg.gate_routes = vec![
            route(SITE, "web", site, &[]),
            route(SITE, "ops", site, &["ops"]),
            route(STAGING, "web", site, &[]),
        ];
        write_config(&s.front.env.paths.config_dir(), &cfg).unwrap();
        s.front.env.write_registry(&cfg);
        s.front.sql(&format!(
            "INSERT INTO user_roles VALUES ('{}', 'member')",
            s.user
        ));
        // No watcher runs in these tests; a test that wants the real verdict starts one.
        s.front.state.signer_health().force(Some(true));
        Self { s, site }
    }

    /// Another member, signed in ten seconds ago and holding `member`.
    pub async fn member(&self, n: u8) -> Browser {
        let user = Ulid::from_bytes([n; 16]);
        let b = signed_in_as(&self.s.front, &user, false, 10).await;
        self.s.front.sql(&format!(
            "INSERT INTO user_roles VALUES ('{user}', 'member')"
        ));
        b
    }

    /// A gate row for the fixture browser's session on `host`; returns the cookie value.
    pub async fn seed_gate(&self, host: &str) -> String {
        self.seed_gate_for(&self.s.b, host).await
    }

    pub async fn seed_gate_for(&self, b: &Browser, host: &str) -> String {
        let session = b.jar.get("__Host-nbm-s-shop").unwrap();
        let value = crate::session::cookie::new_secret().unwrap();
        let new = nbm_store::gate::NewGateSession {
            cookie_hash: crate::session::cookie::hash(&value),
            host: Host::parse(host).unwrap(),
            session_hash: crate::session::cookie::hash(session),
            now: self.s.front.clock.now(),
        };
        self.s
            .front
            .realm()
            .await
            .store
            .write(move |tx| nbm_store::gate::create(tx, &new))
            .await
            .unwrap();
        value
    }

    /// The check as `forward_auth` sends it, classified by `nav`.
    pub async fn check(&self, host: &str, route: &str, gate: Option<&str>, nav: Nav) -> Got {
        let mode = match nav {
            Nav::Navigation => "navigate",
            Nav::Other => "cors",
        };
        let mut h = forwarded(host, "GET", URI);
        h.push(("sec-fetch-mode".into(), mode.into()));
        if let Some(v) = gate {
            h.push(("cookie".into(), format!("__Host-bm-gate={v}")));
        }
        self.raw("GET", &format!("/gate/check?route={route}"), &h)
            .await
    }

    /// `/gate/check` with exactly the proxy token, client-IP headers and `headers`.
    pub async fn raw(&self, method: &str, target: &str, headers: &[(String, String)]) -> Got {
        send(&self.s.app, method, target, headers).await
    }

    pub fn snapshot(&self) -> Vec<String> {
        snapshot(&self.s.front.store_path())
    }

    pub fn gate_rows(&self) -> i64 {
        self.s.front.query_i64("SELECT count(*) FROM gate_sessions")
    }

    pub fn log_text(&self) -> String {
        self.s
            .front
            .cap
            .lines()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// The three forwarded headers `forward_auth` sets.
pub fn forwarded(host: &str, method: &str, uri: &str) -> Vec<(String, String)> {
    vec![
        ("x-forwarded-host".into(), host.into()),
        ("x-forwarded-method".into(), method.into()),
        ("x-forwarded-uri".into(), uri.into()),
    ]
}

pub async fn send(
    app: &axum::Router,
    method: &str,
    target: &str,
    headers: &[(String, String)],
) -> Got {
    let mut b = Request::builder()
        .method(method)
        .uri(target)
        .header("host", "front.internal")
        .header("x-idp-proxy", TOKEN)
        .header("x-forwarded-for", "192.0.2.10")
        .header("x-forwarded-proto", "https");
    for (k, v) in headers {
        b = b.header(k.as_str(), v.as_str());
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    (status, headers, body(resp).await)
}

/// Every row of every table of the store at `path`.
pub fn snapshot(path: &std::path::Path) -> Vec<String> {
    let c = Connection::open(path).unwrap();
    let mut names = c
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap();
    let names: Vec<String> = names
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut out = Vec::new();
    for t in names {
        let mut st = c.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let n = st.column_count();
        let rows = st
            .query_map([], |r| {
                (0..n)
                    .map(|i| r.get::<_, Sql>(i))
                    .collect::<Result<Vec<_>, _>>()
            })
            .unwrap();
        for row in rows {
            out.push(format!("{t}: {:?}", row.unwrap()));
        }
    }
    out
}

/// The page marker of an HTML answer.
pub fn marker(got: &Got) -> Option<&str> {
    got.2
        .split_once("<main data-page=\"")
        .and_then(|(_, rest)| rest.split('"').next())
}

/// Asserts a non-`200` `no-store` page with `marker`.
pub fn assert_page(got: &Got, status: StatusCode, want: &str) {
    assert_eq!(got.0, status, "{want}: {}", got.2);
    assert_eq!(marker(got), Some(want), "{}", got.2);
    assert_eq!(got.1["cache-control"], "no-store", "{want}");
}

/// The `Set-Cookie` values of an answer.
pub fn set_cookies(got: &Got) -> Vec<String> {
    got.1
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

pub const CLEARED: &str = "__Host-bm-gate=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0";

#[tokio::test]
async fn fixture_seeds_a_gate_session() {
    let g = Gated::new().await;
    let v = g.seed_gate(SITE).await;
    assert_eq!(v.len(), 43);
    assert_eq!(g.gate_rows(), 1);
    assert_eq!(
        GATE_CLIENT,
        g.s.front.config().clients[1].client_id.to_string()
    );
}
