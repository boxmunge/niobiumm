#![allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! The box the browser smoke test (`e2e/browser`) drives: the real binary with the realm
//! `acme` on `auth.example.com`, kept up while the browser runs. It is not a test of its
//! own and is ignored in normal runs; the smoke test starts it with `--ignored --nocapture`.
//!
//! Protocol, one line each way. Every line it writes for the driver starts with `NBM-E2E `
//! and is one JSON object; anything else on stdout is the test runner's.
//! - On start: `{"event":"ready","port":<front port>,"realm":"acme","proxy_token":"..."}`.
//! - `invite` -> `{"event":"invite","url":"https://auth.example.com/r/acme/invite#..."}`.
//! - `invite-admin` -> the same event, for an invite that makes a realm admin (named Ada).
//! - `age <seconds>` restarts front with its clock that far ahead -> `{"event":"aged","port":<new port>}`.
//! - `apps` adds app clients `shop` and `blog` (redirect `https://<label>.example.com/auth/callback`,
//!   post-logout redirect `https://<label>.example.com/signed-out`)
//!   -> `{"event":"apps","clients":{"shop":"cl_…","blog":"cl_…"}}`. Their secrets stay in the box.
//! - `enrolment` adds (once) the app client `club` (redirect `https://club.example.com/auth/callback`)
//!   whose `enrolment` grants `member`, and asks `/enrol` for a sign-up token as club's server
//!   -> `{"event":"enrolment","client":"cl_…","token":"nbmen_…"}`. The token is noted.
//! - `gate` adds (once) the client `site`, whose gate routes on `site.example.com` are `web` (no roles)
//!   and `ops` (role `ops`, which the invited members lack) -> `{"event":"gate","host":"site.example.com"}`.
//! - End of input stops the box; dropping the harness runs its secret scan over every log,
//!   so the exit status says whether anything the browser did leaked a noted secret.
mod support;
use base64::Engine as _;
use nbm_testkit::http::Req;
use nbm_testkit::Harness;
use nbm_testkit::Role;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::BufRead;
use support::browser::{invite, invite_admin, up, AUTH, PROXY_TOKEN, SITE, SLUG};

fn say(v: &Value) {
    println!("NBM-E2E {v}");
}

/// The realm's spec as the box last applied it, and the clients it minted (label to id and
/// secret). Every apply lists every client so far, since a client left out is removed.
struct Clients {
    spec: Value,
    minted: BTreeMap<String, (String, String)>,
}

impl Clients {
    fn new() -> Self {
        Self {
            spec: support::spec(SLUG, "app.example.com"),
            minted: BTreeMap::new(),
        }
    }

    /// Adds app client `label` (redirect `https://<label>.example.com/auth/callback`, role
    /// `member`, with `enrolment` when given) unless the box already has it; returns its id
    /// and secret. A new client is minted in the apply that adds it.
    fn add(&mut self, h: &Harness, label: &str, enrolment: Option<Value>) -> (String, String) {
        self.add_with(h, label, |client| {
            if let Some(e) = enrolment {
                client["enrolment"] = e;
            }
        })
    }

    /// [`Clients::add`], with `tweak` applied to the client before it is applied.
    fn add_with(
        &mut self,
        h: &Harness,
        label: &str,
        tweak: impl FnOnce(&mut Value),
    ) -> (String, String) {
        if let Some(c) = self.minted.get(label) {
            return c.clone();
        }
        let revision = h.admin("realm.status", json!({"realm": SLUG}))["revision"]
            .as_u64()
            .unwrap();
        let host = format!("{label}.example.com");
        let mut client = support::client(label, &host, &["member"], json!([]));
        client["post_logout_redirect_uris"] = json!([format!("https://{host}/signed-out")]);
        tweak(&mut client);
        self.spec["clients"].as_array_mut().unwrap().push(client);
        let args = support::apply_args(SLUG, revision, self.spec.clone(), Some(label));
        let r = h.admin("realm.apply", args);
        let secret = r["secret"]["client_secret"].as_str().unwrap().to_owned();
        h.note_secret(&secret);
        let id = r["secret"]["client_id"].as_str().unwrap().to_owned();
        self.minted.insert(label.to_owned(), (id, secret));
        self.minted[label].clone()
    }
}

/// Adds the client `site`, with its gate routes on [`SITE`] and the realm role `ops`.
fn gate(h: &Harness, clients: &mut Clients) -> Value {
    if !clients.minted.contains_key("site") {
        clients.spec["roles"]
            .as_array_mut()
            .unwrap()
            .push(json!("ops"));
    }
    clients.add_with(h, "site", |client| {
        client["allowed_roles"] = json!(["member", "ops"]);
        client["gate_routes"] = json!([
            {"host": SITE, "route_id": "web", "roles": []},
            {"host": SITE, "route_id": "ops", "roles": ["ops"]},
        ]);
    });
    json!({"event": "gate", "host": SITE})
}

/// A sign-up token for `club`, as its server asks `/enrol` for one.
fn enrolment(h: &Harness, clients: &mut Clients) -> Value {
    let (id, secret) = clients.add(h, "club", Some(json!({"roles": ["member"]})));
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"));
    let req = Req::new("POST", &format!("/r/{SLUG}/enrol"))
        .proxied(AUTH, PROXY_TOKEN)
        .header("Content-Type", "application/json")
        .header("Authorization", format!("Basic {basic}"))
        .body(json!({"name_hint": "Eve"}).to_string());
    let r = h.send(&req);
    assert_eq!(r.status, 201, "{}", r.text());
    let v: Value = serde_json::from_str(&r.text()).unwrap();
    let token = v["enrolment"].as_str().unwrap();
    h.note_secret(token);
    json!({"event": "enrolment", "client": id, "token": token})
}

#[test]
#[ignore = "started and driven over stdin by the browser smoke test in e2e/browser"]
fn browser_box() {
    let (mut h, _) = up();
    let mut clients = Clients::new();
    say(
        &json!({"event": "ready", "port": h.front_port, "realm": SLUG, "proxy_token": PROXY_TOKEN}),
    );
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("read a command");
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            [cmd @ ("invite" | "invite-admin")] => {
                let url = if *cmd == "invite" {
                    invite(&h, SLUG)
                } else {
                    invite_admin(&h, SLUG)
                };
                let token = url.split_once('#').expect("invite url has a fragment").1;
                h.note_secret(token);
                say(&json!({"event": "invite", "url": url}));
            }
            ["apps"] => {
                let mut ids = json!({});
                for label in ["shop", "blog"] {
                    ids[label] = json!(clients.add(&h, label, None).0);
                }
                say(&json!({"event": "apps", "clients": ids}));
            }
            ["enrolment"] => say(&enrolment(&h, &mut clients)),
            ["gate"] => say(&gate(&h, &mut clients)),
            ["age", secs] => {
                let secs: u32 = secs
                    .parse()
                    .unwrap_or_else(|_| panic!("age takes whole seconds, got {secs:?}"));
                h.kill(Role::Front);
                h.spawn(Role::Front, &[("NBM_TEST_CLOCK_OFFSET", &secs.to_string())]);
                say(&json!({"event": "aged", "port": h.front_port}));
            }
            _ => panic!("unknown command {line:?}"),
        }
    }
}
