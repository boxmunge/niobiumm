#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! A test browser over the real `front`: a cookie jar, `data-*` scraping and the WebAuthn
//! ceremonies driven by the in-house authenticator. Every secret it sees (cookies, form
//! tokens, ceremony ids, challenges, the invite token) goes to the harness's log scan.
use nbm_testkit::http::{Req, Resp};
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const AUTH: &str = "auth.example.com";
pub const ORIGIN: &str = "https://auth.example.com";
/// The protected host of the gate tests (`gate_e2e.rs`, the browser box's `gate` command).
pub const SITE: &str = "site.example.com";
pub const PROXY_TOKEN: &str = "abababababababababababababababababababababababababababababababab";

/// The value of attribute `name` in `html` (`name="…"`), exactly as written.
fn attr_of(html: &str, name: &str) -> Option<String> {
    let rest = html.split(&format!(" {name}=\"")).nth(1)?;
    Some(rest.split('"').next()?.to_owned())
}

/// A page the browser loaded.
pub struct Page(pub String);

impl Page {
    pub fn attr(&self, name: &str) -> String {
        attr_of(&self.0, name).unwrap_or_else(|| panic!("no {name} in {}", self.0))
    }

    /// The passkey rows and their names, in page order.
    pub fn passkeys(&self) -> Vec<(i64, String)> {
        self.0
            .split("<li data-passkey=\"")
            .skip(1)
            .map(|li| {
                let row = li.split('"').next().unwrap().parse().unwrap();
                let name = li
                    .split("value=\"")
                    .nth(1)
                    .unwrap()
                    .split('"')
                    .next()
                    .unwrap();
                (row, name.to_owned())
            })
            .collect()
    }
}

/// A ceremony that has started and holds the authenticator's answer, not yet sent.
pub struct Pending {
    pub path: String,
    pub body: Value,
}

pub struct Browser<'h> {
    h: &'h Harness,
    pub jar: BTreeMap<String, String>,
    ip: String,
}

impl<'h> Browser<'h> {
    pub fn new(h: &'h Harness, ip: &str) -> Self {
        Self {
            h,
            jar: BTreeMap::new(),
            ip: ip.to_owned(),
        }
    }

    /// A browser at `ip` with `jar`, for a harness whose roles were restarted (a `Browser`
    /// borrows it, so a jar outlives a stop as a value).
    pub fn with_jar(h: &'h Harness, ip: &str, jar: BTreeMap<String, String>) -> Self {
        Self {
            h,
            jar,
            ip: ip.to_owned(),
        }
    }

    pub fn req(&self, method: &str, path: &str) -> Req {
        let mut r = Req::new(method, path)
            .header("Host", AUTH)
            .header("X-Idp-Proxy", PROXY_TOKEN)
            .header("X-Forwarded-For", &self.ip)
            .header("X-Forwarded-Proto", "https");
        if !self.jar.is_empty() {
            let c: Vec<String> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
            r = r.header("Cookie", c.join("; "));
        }
        r
    }

    fn absorb(&mut self, resp: &Resp) {
        for c in resp.all("set-cookie") {
            let mut parts = c.split(';');
            let (name, value) = parts.next().unwrap().split_once('=').unwrap();
            if parts.any(|a| a.trim() == "Max-Age=0") {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    pub fn get_resp(&mut self, path: &str) -> Resp {
        let resp = self.h.send(&self.req("GET", path));
        self.absorb(&resp);
        resp
    }

    /// A `GET` of an HTML page; every form token on it is noted as a secret.
    pub fn get(&mut self, path: &str) -> Page {
        let resp = self.get_resp(path);
        self.page_of(path, &resp)
    }

    /// [`Browser::get`], timed on the wire alone (no wait for the log line).
    pub fn get_timed(&mut self, path: &str) -> (Page, std::time::Duration) {
        let req = self.req("GET", path);
        let t = std::time::Instant::now();
        let resp = nbm_testkit::http::send(self.h.front_port.expect("front runs"), &req);
        let took = t.elapsed();
        for c in resp.all("set-cookie") {
            if let Some((_, v)) = c.split(';').next().and_then(|p| p.split_once('=')) {
                self.h.note_secret(v);
            }
        }
        self.absorb(&resp);
        (self.page_of(path, &resp), took)
    }

    /// The `200` page of `resp`, with its form tokens noted.
    fn page_of(&self, path: &str, resp: &Resp) -> Page {
        assert_eq!(
            resp.status,
            200,
            "GET {path}: {} {:?} jar {:?}",
            resp.text(),
            resp.headers,
            self.jar
        );
        let html = resp.text();
        for chunk in html.split("token=\"").skip(1) {
            self.h.note_secret(chunk.split('"').next().unwrap());
        }
        Page(html)
    }

    /// A JSON `POST` with the `Origin` a browser sends.
    pub fn post_resp(&mut self, path: &str, body: &Value) -> Resp {
        let req = self
            .req("POST", path)
            .header("Origin", ORIGIN)
            .header("Content-Type", "application/json")
            .body(body.to_string());
        let resp = self.h.send(&req);
        self.absorb(&resp);
        resp
    }

    /// A JSON `POST`: the status and the parsed body (`Null` when empty).
    pub fn post(&mut self, path: &str, body: &Value) -> (u16, Value) {
        let resp = self.post_resp(path, body);
        let text = resp.text();
        let v = if text.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        (resp.status, v)
    }

    /// Notes the ceremony id and the challenge of a `start` reply.
    fn note_started(&self, v: &Value) {
        self.h
            .note_secret(v["ceremony"].as_str().expect("ceremony id"));
        let pk = &v["options"]["publicKey"];
        self.h
            .note_secret(pk["challenge"].as_str().expect("challenge"));
    }

    /// `POST start_path` with `start_body`, then answers the options with `answer`.
    fn start(
        &mut self,
        start_path: &str,
        start_body: &Value,
        finish_path: &str,
        finish_token: String,
        answer: impl FnOnce(&Value) -> Value,
        extra: Value,
    ) -> Result<Pending, (u16, Value)> {
        let (status, v) = self.post(start_path, start_body);
        if status != 200 {
            return Err((status, v));
        }
        self.note_started(&v);
        let mut body = json!({"form_token": finish_token, "ceremony": v["ceremony"],
                              "credential": answer(&v["options"])});
        for (k, x) in extra.as_object().unwrap() {
            body[k] = x.clone();
        }
        Ok(Pending {
            path: finish_path.to_owned(),
            body,
        })
    }

    pub fn finish(&mut self, p: &Pending) -> (u16, Value) {
        self.post(&p.path, &p.body)
    }

    /// The finish, timed on the wire alone (no wait for the log line, no cookie handling).
    pub fn finish_timed(&self, p: &Pending) -> (Resp, std::time::Duration) {
        let req = self
            .req("POST", &p.path)
            .header("Origin", ORIGIN)
            .header("Content-Type", "application/json")
            .body(p.body.to_string());
        let t = std::time::Instant::now();
        let resp = nbm_testkit::http::send(self.h.front_port.expect("front runs"), &req);
        (resp, t.elapsed())
    }

    /// Sends the finish to a front that is armed to abort on it; returns what came back
    /// (nothing, when the process died before replying).
    pub fn finish_expecting_abort(&self, p: &Pending) -> Vec<u8> {
        use std::io::{Read, Write};
        let req = self.req("POST", &p.path);
        let body = p.body.to_string();
        let mut head = format!("POST {} HTTP/1.1\r\n", p.path);
        for (k, v) in req.headers.iter() {
            head.push_str(&format!("{k}: {}\r\n", String::from_utf8_lossy(v)));
        }
        head.push_str(&format!(
            "Origin: {ORIGIN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        let mut s =
            std::net::TcpStream::connect(("127.0.0.1", self.h.front_port.expect("front runs")))
                .expect("connect");
        s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let _ = s.write_all(head.as_bytes());
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        out
    }

    /// The path of an invite URL and its token (the fragment, which a browser never sends).
    pub fn invite_parts(url: &str) -> (String, String) {
        let (head, token) = url.split_once('#').expect("invite url has a fragment");
        let path = head
            .strip_prefix("https://auth.example.com")
            .expect("auth host");
        (path.to_owned(), token.to_owned())
    }

    /// Opens the invite page and starts the ceremony with the token read from the fragment.
    pub fn start_enrol(
        &mut self,
        url: &str,
        auth: &mut TestAuthenticator,
        name: &str,
    ) -> Result<Pending, (u16, Value)> {
        let (path, token) = Self::invite_parts(url);
        self.h.note_secret(&token);
        let page = self.get(&path);
        self.start(
            &format!("{path}/start"),
            &json!({"form_token": page.attr("data-start-token"), "token": token}),
            &format!("{path}/finish"),
            page.attr("data-finish-token"),
            |o| auth.register(o, ORIGIN, &Knobs::default()),
            json!({"display_name": name}),
        )
    }

    pub fn enrol(&mut self, url: &str, auth: &mut TestAuthenticator, name: &str) -> (u16, Value) {
        let p = self.start_enrol(url, auth, name).expect("invite start");
        self.finish(&p)
    }

    pub fn start_sign_in(
        &mut self,
        realm: &str,
        auth: &mut TestAuthenticator,
    ) -> Result<Pending, (u16, Value)> {
        let path = format!("/r/{realm}/sign-in");
        let page = self.get(&path);
        self.start(
            &format!("{path}/start"),
            &json!({"form_token": page.attr("data-start-token")}),
            &format!("{path}/finish"),
            page.attr("data-finish-token"),
            |o| auth.authenticate(o, ORIGIN, &Knobs::default()),
            json!({"txn": null}),
        )
    }

    pub fn sign_in(&mut self, realm: &str, auth: &mut TestAuthenticator) -> (u16, Value) {
        let p = self.start_sign_in(realm, auth).expect("sign-in start");
        self.finish(&p)
    }

    pub fn account(&mut self, realm: &str) -> Page {
        self.get(&format!("/r/{realm}/account"))
    }

    pub fn start_add(
        &mut self,
        realm: &str,
        auth: &mut TestAuthenticator,
    ) -> Result<Pending, (u16, Value)> {
        let page = self.account(realm);
        let base = format!("/r/{realm}/account/passkeys/add");
        self.start(
            &format!("{base}/start"),
            &json!({"form_token": page.attr("data-start-token")}),
            &format!("{base}/finish"),
            page.attr("data-finish-token"),
            |o| auth.register(o, ORIGIN, &Knobs::default()),
            json!({}),
        )
    }

    pub fn reauth(&mut self, realm: &str, auth: &mut TestAuthenticator) -> (u16, Value) {
        let page = self.account(realm);
        let base = format!("/r/{realm}/account/reauth");
        let p = self
            .start(
                &format!("{base}/start"),
                &json!({"form_token": page.attr("data-reauth-start-token")}),
                &format!("{base}/finish"),
                page.attr("data-reauth-finish-token"),
                |o| auth.authenticate(o, ORIGIN, &Knobs::default()),
                json!({}),
            )
            .expect("reauth start");
        self.finish(&p)
    }

    /// An account action (`rename`, `remove`, `sign-out`, ...) with the account token.
    pub fn account_action(&mut self, realm: &str, action: &str, args: Value) -> (u16, Value) {
        let page = self.account(realm);
        let mut body = json!({"form_token": page.attr("data-account-token")});
        for (k, x) in args.as_object().unwrap() {
            body[k] = x.clone();
        }
        self.post(&format!("/r/{realm}/account/{action}"), &body)
    }
}

impl Browser<'_> {
    /// GETs `path` and follows front's `303`s, stopping at anything else: the app's `302`, a
    /// page or a refusal. A code in a final `Location` is noted as a secret.
    pub fn follow(&mut self, path: &str) -> Resp {
        let mut resp = self.get_resp(path);
        for _ in 0..4 {
            if resp.status != 303 {
                break;
            }
            let to = resp.header("location").expect("a 303 names its target");
            resp = self.get_resp(to);
        }
        assert_ne!(resp.status, 303, "a redirect loop from {path}");
        if let Some(code) = resp.header("location").and_then(|l| query_param(l, "code")) {
            self.h.note_secret(&code);
        }
        resp
    }

    /// `GET /r/<realm>/authorize` with `params`, followed as [`Browser::follow`] does: the
    /// app's `302` on silent sign-on, else the sign-in page.
    pub fn authorize(&mut self, realm: &str, params: &[(&str, &str)]) -> Resp {
        let q = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        self.follow(&format!("/r/{realm}/authorize?{q}"))
    }

    /// `GET /r/<realm>/end-session` with `params`, not followed: the `303` to a post-logout
    /// URI, the signed-out page, the confirmation page or the broken page.
    pub fn end_session(&mut self, realm: &str, params: &[(&str, &str)]) -> Resp {
        let q = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        self.get_resp(&format!("/r/{realm}/end-session?{q}"))
    }

    /// Runs the ceremony the realm's sign-in page asks for (a sign-in continuing the page's
    /// transaction, or confirm mode's recent authentication) and follows where it leads.
    pub fn sign_in_and_continue(&mut self, realm: &str, auth: &mut TestAuthenticator) -> Resp {
        let page = self.get(&format!("/r/{realm}/sign-in"));
        let confirm = page.attr("data-mode") == "confirm";
        let extra = if confirm {
            json!({})
        } else {
            let txn = page.attr("data-txn");
            self.h.note_secret(&txn);
            json!({"txn": Some(txn).filter(|t| !t.is_empty())})
        };
        let p = self
            .start(
                &page.attr("data-start-url"),
                &json!({"form_token": page.attr("data-start-token")}),
                &page.attr("data-finish-url"),
                page.attr("data-finish-token"),
                |o| auth.authenticate(o, ORIGIN, &Knobs::default()),
                extra,
            )
            .expect("sign-in start");
        let (status, v) = self.finish(&p);
        assert_eq!(status, 200, "{v}");
        let next = if confirm {
            page.attr("data-next-url")
        } else {
            v["next"].as_str().expect("a next path").to_owned()
        };
        self.follow(&next)
    }

    /// Runs the enrolment page's ceremony and follows where it leads: with `create`, a new
    /// passkey for a new member of that name; without, the sign-in of the member whose passkey
    /// `auth` holds, claiming the enrolment for them (contract §4.3 options 1 and 2).
    pub fn enrolment_and_continue(
        &mut self,
        realm: &str,
        auth: &mut TestAuthenticator,
        create: Option<&str>,
    ) -> Resp {
        let page = self.get(&format!("/r/{realm}/enrolment"));
        assert_eq!(page.attr("data-mode"), "enrolment");
        let txn = page.attr("data-txn");
        self.h.note_secret(&txn);
        let (start, finish) = match create {
            Some(_) => (page.attr("data-start-url"), page.attr("data-finish-url")),
            None => (
                page.attr("data-claim-start"),
                page.attr("data-claim-finish"),
            ),
        };
        let extra = match create {
            Some(name) => json!({"txn": txn, "display_name": name}),
            None => json!({"txn": txn}),
        };
        let p = self
            .start(
                &start,
                &json!({"form_token": page.attr("data-start-token"), "txn": txn}),
                &finish,
                page.attr("data-finish-token"),
                |o| match create {
                    Some(_) => auth.register(o, ORIGIN, &Knobs::default()),
                    None => auth.authenticate(o, ORIGIN, &Knobs::default()),
                },
                extra,
            )
            .expect("enrolment start");
        let (status, v) = self.finish(&p);
        assert_eq!(status, 200, "{v}");
        self.follow(v["next"].as_str().expect("a next path"))
    }

    /// Notes every cookie value the browser holds as a secret for the log scan.
    pub fn note_cookies(&self) {
        for v in self.jar.values() {
            self.h.note_secret(v);
        }
    }
}

/// The gate half of the browser: what Caddy's `forward_auth` and the protected host's own
/// paths do, with only the browser's `__Host-bm-gate*` cookies (host-only, so never sent to the
/// auth host in real life).
impl Browser<'_> {
    fn proxied(&self, method: &str, path: &str, host: &str) -> Req {
        let mut r = Req::new(method, path)
            .header("Host", host)
            .header("X-Idp-Proxy", PROXY_TOKEN)
            .header("X-Forwarded-For", &self.ip)
            .header("X-Forwarded-Proto", "https");
        let gate: Vec<String> = (self.jar.iter())
            .filter(|(k, _)| k.starts_with("__Host-bm-gate"))
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        if !gate.is_empty() {
            r = r.header("Cookie", gate.join("; "));
        }
        r
    }

    fn send_absorbing(&mut self, req: &Req) -> Resp {
        let resp = self.h.send(req);
        self.absorb(&resp);
        resp
    }

    /// The `forward_auth` subrequest for `route` on [`SITE`], for a request to `uri`, as a
    /// navigation or not (contract §5.1). `Set-Cookie` is kept, as Caddy copies it to the
    /// browser on a non-`2xx` answer.
    pub fn gate_check(&mut self, route: &str, uri: &str, navigation: bool) -> Resp {
        let (accept, mode) = if navigation {
            ("text/html", "navigate")
        } else {
            ("application/json", "cors")
        };
        let req = self
            .proxied("GET", &format!("/gate/check?route={route}"), AUTH)
            .header("X-Forwarded-Host", SITE)
            .header("X-Forwarded-Method", "GET")
            .header("X-Forwarded-Uri", uri)
            .header("Accept", accept)
            .header("Sec-Fetch-Mode", mode);
        self.send_absorbing(&req)
    }

    /// `GET path` on [`SITE`], a path of the gate's own (`/__boxmunge/gate/...`).
    pub fn site_get(&mut self, path: &str) -> Resp {
        let req = self.proxied("GET", path, SITE);
        self.send_absorbing(&req)
    }

    /// A form `POST` to `path` on [`SITE`] with `origin` as given (none sends no `Origin`).
    pub fn site_post(&mut self, path: &str, body: &str, origin: Option<&str>) -> Resp {
        let mut req = (self.proxied("POST", path, SITE))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body);
        if let Some(o) = origin {
            req = req.header("Origin", o);
        }
        self.send_absorbing(&req)
    }

    /// The gate sign-in for a navigation to `uri`: the check's `302`, the silent authorize
    /// (the browser holds a realm session) and the callback. Returns the check's answer when
    /// it is not a redirect, the authorize's when it does not lead to the callback, else the
    /// callback's. `state` and `nonce` are noted for the log scan, and the code by `follow`.
    pub fn follow_gate(&mut self, route: &str, uri: &str) -> Resp {
        let check = self.gate_check(route, uri, true);
        if check.status != 302 {
            return check;
        }
        let to = check.header("location").expect("a 302 names its target");
        for name in ["state", "nonce"] {
            self.h
                .note_secret(&query_param(to, name).expect("the redirect carries it"));
        }
        let path = to
            .strip_prefix(ORIGIN)
            .expect("authorize is on the auth host");
        let authorized = self.follow(path);
        let Some(back) = (authorized.status == 302)
            .then(|| authorized.header("location"))
            .flatten()
        else {
            return authorized;
        };
        let cb = back
            .strip_prefix(&format!("https://{SITE}"))
            .expect("the callback is on the site");
        self.site_get(cb)
    }
}

/// The decoded value of `name` in the query of `url`.
pub fn query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

pub const SLUG: &str = "acme";

/// A running box with the realm `acme` (gate host `app.example.com`) and its realm id.
pub fn up() -> (Harness, String) {
    let h = Harness::start(super::BIN, &[Role::Signer, Role::Admin, Role::Front]);
    let r = h.admin(
        "realm.apply",
        super::apply_args(SLUG, 0, super::spec(SLUG, "app.example.com"), Some(SLUG)),
    );
    h.note_secret(r["secret"]["client_secret"].as_str().unwrap());
    let id = r["realm_id"].as_str().unwrap().to_owned();
    (h, id)
}

/// A new invite for a member; the URL `invite.create` returns once.
pub fn invite(h: &Harness, realm: &str) -> String {
    invite_with(
        h,
        json!({"realm": realm, "roles": ["member"], "name_hint": "Ann"}),
    )
}

/// A new invite for a realm admin named Ada.
pub fn invite_admin(h: &Harness, realm: &str) -> String {
    invite_with(
        h,
        json!({"realm": realm, "roles": ["member"], "name_hint": "Ada", "realm_admin": true}),
    )
}

fn invite_with(h: &Harness, args: Value) -> String {
    h.admin("invite.create", args)["url"]
        .as_str()
        .unwrap()
        .to_owned()
}
