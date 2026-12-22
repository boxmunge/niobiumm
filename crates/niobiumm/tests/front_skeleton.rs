#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! The `front` skeleton end to end: the real binary behind the proxy contract, one realm
//! (`acme`: auth host `auth.example.com`, gate host `app.example.com`).
mod support;
use nbm_testkit::http::{Req, Resp};
use nbm_testkit::snapshot::StoreSnapshot;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use support::*;

const AUTH: &str = "auth.example.com";
const GATE: &str = "app.example.com";

fn token() -> String {
    "ab".repeat(32)
}

fn up() -> (Harness, String) {
    let h = Harness::start(BIN, &[Role::Signer, Role::Admin, Role::Front]);
    let r = h.admin(
        "realm.apply",
        apply_args("acme", 0, spec("acme", GATE), Some("acme")),
    );
    h.note_secret(r["secret"]["client_secret"].as_str().unwrap());
    let id = r["realm_id"].as_str().unwrap().to_owned();
    (h, id)
}

fn get(h: &Harness, path: &str, host: &str) -> Resp {
    h.send(&Req::get(path).proxied(host, &token()))
}

fn front_lines(h: &Harness) -> Vec<Value> {
    h.log(Role::Front)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn count(h: &Harness, event: &str) -> usize {
    front_lines(h)
        .iter()
        .filter(|l| l["event"] == event)
        .count()
}

fn nonce_of_header(r: &Resp) -> String {
    let csp = r.header("content-security-policy").expect("csp");
    let rest = csp.split("script-src 'nonce-").nth(1).expect("nonce");
    rest.split('\'').next().unwrap().to_owned()
}

fn nonce_of_body(r: &Resp) -> String {
    let t = r.text();
    let rest = t.split("nonce=\"").nth(1).expect("nonce in body");
    rest.split('"').next().unwrap().to_owned()
}

#[test]
fn proxy_token_required_except_healthz() {
    let (h, _) = up();
    let r = h.send(&Req::get("/healthz"));
    assert_eq!((r.status, r.text().trim()), (200, "ok"));
    for req in [
        Req::get("/r/acme/x").proxied(AUTH, &"cd".repeat(32)),
        Req::get("/r/acme/x")
            .header("Host", AUTH)
            .header("X-Forwarded-For", "192.0.2.10")
            .header("X-Forwarded-Proto", "https"),
    ] {
        let r = h.send(&req);
        assert_eq!(r.status, 403);
        assert!(r.body.is_empty());
        assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(r.header("x-frame-options"), Some("DENY"));
        assert_eq!(r.header("cache-control"), Some("no-store"));
    }
    let r = get(&h, "/r/acme/x", AUTH);
    assert_eq!(r.status, 404);
    assert!(r.text().contains("data-page=\"error\""));
}

#[test]
fn wrong_host_404() {
    let (h, _) = up();
    assert_eq!(get(&h, "/r/acme/x", "other.example.com").status, 404);
    assert_eq!(get(&h, "/__boxmunge/gate/signout", AUTH).status, 404);
    assert_eq!(
        h.send(
            &Req::get("/r/acme/x")
                .no_host()
                .header("X-Idp-Proxy", token())
                .header("X-Forwarded-For", "192.0.2.10")
                .header("X-Forwarded-Proto", "https")
        )
        .status,
        404
    );
}

#[test]
fn xff_zero_or_many_refused() {
    let (h, _) = up();
    let base = |path: &str, host: &str| {
        Req::get(path)
            .header("Host", host)
            .header("X-Idp-Proxy", token())
            .header("X-Forwarded-Proto", "https")
    };
    for (path, host, want) in [("/r/acme/x", AUTH, 400), ("/__boxmunge/gate/x", GATE, 503)] {
        let none = base(path, host);
        let comma = base(path, host).header("X-Forwarded-For", "192.0.2.1, 192.0.2.2");
        let two = base(path, host)
            .header("X-Forwarded-For", "192.0.2.1")
            .header("X-Forwarded-For", "192.0.2.2");
        for r in [none, comma, two] {
            assert_eq!(h.send(&r).status, want, "{path}");
        }
    }
    assert!(count(&h, "proxy_misconfigured") >= 1);
}

#[test]
fn csp_nonce_unique_per_response() {
    let (h, _) = up();
    let a = get(&h, "/r/acme/x", AUTH);
    let b = get(&h, "/r/acme/x", AUTH);
    assert_ne!(nonce_of_header(&a), nonce_of_header(&b));
    for r in [&a, &b] {
        assert_eq!(nonce_of_header(r), nonce_of_body(r));
    }
}

/// The realm the newest access line names, if any.
fn last_realm(h: &Harness) -> Option<String> {
    let l = front_lines(h)
        .into_iter()
        .rfind(|l| l["event"] == "request")
        .expect("an access line");
    l["realm"].as_str().map(str::to_owned)
}

#[test]
fn config_reload_on_inode_change() {
    let (h, _) = up();
    assert_eq!(get(&h, "/__boxmunge/gate/x", GATE).status, 404);
    assert_eq!(last_realm(&h).as_deref(), Some("acme"));
    // A second apply replaces the configuration file; `front` keeps running.
    let mut s = spec("acme", "app2.example.com");
    s["auth_host"] = json!(AUTH);
    h.admin("realm.apply", apply_args("acme", 1, s, None));
    assert_eq!(get(&h, "/__boxmunge/gate/x", GATE).status, 404);
    assert_eq!(last_realm(&h), None, "the old gate host is gone");
    assert_eq!(
        get(&h, "/__boxmunge/gate/x", "app2.example.com").status,
        404
    );
    assert_eq!(
        last_realm(&h).as_deref(),
        Some("acme"),
        "the new one routes"
    );
    assert_eq!(count(&h, "registry_disagrees"), 0);
    assert_eq!(count(&h, "config_invalid"), 0);
}

#[test]
fn bad_config_503_no_last_good() {
    let (h, id) = up();
    assert_eq!(get(&h, "/r/acme/x", AUTH).status, 404);
    let path = h.lib(&format!("config/{id}.json"));
    let good = std::fs::read(&path).unwrap();
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, b"{").unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    for _ in 0..20 {
        assert_eq!(get(&h, "/r/acme/x", AUTH).status, 503);
    }
    assert_eq!(count(&h, "config_invalid"), 1);
    std::fs::write(&tmp, &good).unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    assert_eq!(get(&h, "/r/acme/x", AUTH).status, 404);
}

fn assert_maintenance(r: &Resp) {
    assert_eq!(r.status, 503);
    assert!(r.text().contains("data-page=\"maintenance\""));
    assert!(r.header("content-security-policy").is_some());
}

#[test]
fn awaiting_finalise_served_as_maintenance() {
    let (h, id) = up();
    assert_eq!(get(&h, "/r/acme/x", AUTH).status, 404);
    let gen = h.lib(&format!("witness/{id}.gen"));
    let away = h.lib(&format!("witness/{id}.gen.away"));
    std::fs::rename(&gen, &away).unwrap();
    assert_maintenance(&get(&h, "/r/acme/x", AUTH));
    std::fs::rename(&away, &gen).unwrap();
    assert_eq!(get(&h, "/r/acme/x", AUTH).status, 404);
    // A head ahead of the store's own sequence number.
    let head = h.lib(&format!("witness/{id}.head"));
    let hash = "00".repeat(32);
    std::fs::write(&away, format!("{{\"hash\":\"{hash}\",\"seq\":1000000}}")).unwrap();
    std::fs::rename(&away, &head).unwrap();
    assert_maintenance(&get(&h, "/r/acme/x", AUTH));
}

#[test]
fn anonymous_paths_write_nothing() {
    let (h, id) = up();
    assert_eq!(get(&h, "/r/acme/x", AUTH).status, 404);
    let store = h.lib(&format!("data/realms/{id}.sqlite"));
    let before = StoreSnapshot::take(&store);
    let _ = get(&h, "/healthz", AUTH);
    get(&h, "/r/acme/x", AUTH);
    get(&h, "/r/acme/x", "other.example.com");
    get(&h, "/r/nosuch/x", AUTH);
    get(&h, "/__boxmunge/gate/x", GATE);
    // The admin pages (R33): anonymous reads go to sign in, and writes are refused.
    for path in [
        "/r/acme/admin",
        "/r/acme/admin/members/01jf1000000000000000000001",
    ] {
        let r = get(&h, path, AUTH);
        assert_eq!(r.status, 303, "{path}");
        assert_eq!(r.header("location"), Some("/r/acme/sign-in"), "{path}");
    }
    for action in ["members/state", "invites"] {
        let r = h.send(
            &Req::new("POST", &format!("/r/acme/admin/{action}"))
                .proxied(AUTH, &token())
                .header("Origin", "https://auth.example.com")
                .header("Content-Type", "application/json")
                .body("{}"),
        );
        assert_eq!(r.status, 401, "{action}: {}", r.text());
    }
    // Authorize (R33): an anonymous request seals its cookie and goes to sign in,
    // and its refusals, `prompt=none` and a continue with no transaction write nothing.
    let cid = h.admin("realm.status", json!({"realm": "acme"}))["clients"][0]["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let authorize = format!(
        "/r/acme/authorize?response_type=code&client_id={cid}&redirect_uri=https%3A%2F%2F\
         {GATE}%2Fauth%2Fcallback&scope=openid&state=s1&code_challenge={}&\
         code_challenge_method=S256",
        "A".repeat(43)
    );
    let r = get(&h, &authorize, AUTH);
    assert_eq!(r.status, 303, "{}", r.text());
    assert_eq!(r.header("location"), Some("/r/acme/sign-in"));
    let r = get(&h, &format!("{authorize}&prompt=none"), AUTH);
    assert_eq!(r.status, 302, "{}", r.text());
    assert_eq!(
        get(&h, "/r/acme/authorize?client_id=cl_x", AUTH).status,
        400
    );
    assert_eq!(get(&h, "/r/acme/authorize/continue", AUTH).status, 400);
    // The OIDC tail (R33): userinfo without a token, `/revoke` with bad client
    // authentication, and a GET and a bad POST to end-session write nothing.
    assert_eq!(get(&h, "/r/acme/userinfo", AUTH).status, 401);
    let revoke = Req::new("POST", "/r/acme/revoke")
        .proxied(AUTH, &token())
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Authorization", "Basic bm9uZTpub25l")
        .body("token=x");
    assert_eq!(h.send(&revoke).status, 401);
    assert_eq!(get(&h, "/r/acme/end-session", AUTH).status, 200);
    let bad = Req::new("POST", "/r/acme/end-session")
        .proxied(AUTH, &token())
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("form_token=bad");
    assert_eq!(h.send(&bad).status, 403);
    // The gate (R33): a check that starts a sign-in only seals a cookie, a fetch is
    // refused, an unknown route and a callback or sign-out with nothing behind them write nothing.
    let check = |route: &str, navigate: bool| {
        let (accept, mode) = if navigate {
            ("text/html", "navigate")
        } else {
            ("application/json", "cors")
        };
        h.send(
            &Req::get(&format!("/gate/check?route={route}"))
                .proxied(AUTH, &token())
                .header("X-Forwarded-Host", GATE)
                .header("X-Forwarded-Method", "GET")
                .header("X-Forwarded-Uri", "/docs")
                .header("Accept", accept)
                .header("Sec-Fetch-Mode", mode),
        )
    };
    let r = check("web-admin", true);
    assert_eq!(r.status, 302, "{}", r.text());
    assert!(r
        .all("set-cookie")
        .iter()
        .any(|c| c.starts_with("__Host-bm-gate-txn=")));
    let r = check("web-admin", false);
    assert_eq!(r.status, 401, "{}", r.text());
    assert!(r.all("set-cookie").is_empty());
    assert_eq!(check("no-such-route", true).status, 503);
    assert_eq!(get(&h, "/__boxmunge/gate/callback", GATE).status, 400);
    assert_eq!(get(&h, "/__boxmunge/gate/signout", GATE).status, 200);
    let signout = Req::new("POST", "/__boxmunge/gate/signout")
        .proxied(GATE, &token())
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("form_token=bad");
    assert_eq!(h.send(&signout).status, 403);
    let zeros = format!("/r/acme/brand/{}", "0".repeat(64));
    get(&h, &zeros, AUTH);
    let _ = h.send(&Req::new("POST", &zeros).proxied(AUTH, &token()));
    let _ = h.send(&Req::get("/r/acme/x").proxied(AUTH, &"cd".repeat(32)));
    let _ = h.send(
        &Req::get("/r/acme/x")
            .header("Host", AUTH)
            .header("X-Idp-Proxy", token()),
    );
    let big = vec![b'a'; 70_000];
    let _ = h.send(
        &Req::new("POST", "/r/acme/x")
            .proxied(AUTH, &token())
            .body(&big),
    );
    let gen = h.lib(&format!("witness/{id}.gen"));
    let away = h.lib(&format!("witness/{id}.gen.away"));
    std::fs::rename(&gen, &away).unwrap();
    assert_maintenance(&get(&h, "/r/acme/x", AUTH));
    std::fs::rename(&away, &gen).unwrap();
    let after = StoreSnapshot::take(&store);
    before.assert_unchanged_except(&after, &[]);
    // A refused token request moves only the failure buckets (spec §13's exception).
    let r = h.send(
        &Req::new("POST", "/r/acme/token")
            .proxied(AUTH, &token())
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(format!(
                "grant_type=authorization_code&code=nbmac_{}&client_id={cid}&client_secret=x",
                "A".repeat(43)
            )),
    );
    assert_eq!(r.status, 401, "{}", r.text());
    after.assert_unchanged_except(&StoreSnapshot::take(&store), &["rate_buckets"]);
}

#[test]
fn log_scan_finds_no_secrets() {
    let (h, _) = up();
    let tail = |n: u8| -> String {
        (0..43)
            .map(|i| char::from(b'A' + u8::try_from((i * 7 + u32::from(n)) % 26).unwrap()))
            .collect()
    };
    let (code, rt, pre, iv) = (
        format!("nbmac_{}", tail(1)),
        format!("nbmrt_{}", tail(2)),
        tail(3),
        format!("nbmiv_{}", tail(4)),
    );
    for s in [&code, &rt, &pre, &iv] {
        h.note_secret(s);
    }
    for host in [AUTH, "other.example.com"] {
        let _ = h.send(&Req::get(&format!("/r/acme/x?code={code}")).proxied(host, &token()));
        let _ = h.send(
            &Req::get("/r/acme/x")
                .proxied(host, &token())
                .header("Authorization", format!("Bearer {rt}"))
                .header("Cookie", format!("__Host-nbm-pre={pre}")),
        );
        let _ = h.send(
            &Req::new("POST", "/r/acme/x")
                .proxied(host, &token())
                .body(format!("invite={iv}")),
        );
    }
    assert!(h.scan_all().is_empty());
}

#[test]
fn stdout_logger_uses_the_offset_clock() {
    const TEN_YEARS: u64 = 315_360_000;
    let mut h = Harness::new(BIN);
    h.spawn(Role::Signer, &[]);
    h.spawn(Role::Admin, &[]);
    h.spawn(Role::Front, &[("NBM_TEST_CLOCK_OFFSET", "315360000")]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let want = i64::try_from((now + TEN_YEARS) / 31_556_952).unwrap() + 1970;
    let line = front_lines(&h)
        .into_iter()
        .next()
        .expect("a front log line");
    let year: i64 = line["ts"]
        .as_str()
        .unwrap()
        .split('-')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!((year - want).abs() <= 1, "ts {} vs year {want}", line["ts"]);
}
