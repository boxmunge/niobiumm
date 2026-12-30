//! The check (contract §5.1 rows 1–9; R18 unit half, R19, R39).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use super::Nav;
use crate::cookies::FormPurpose;
use crate::gate::fixture::{
    assert_page, forwarded, marker, send, set_cookies, snapshot, Gated, Got, CLEARED, SITE,
    STAGING, URI,
};
use crate::http::router;
use crate::http::state::AppState;
use crate::http::test_env::GEN;
use axum::http::StatusCode;
use nbm_store::sessions::{self, EndReason, EndScope};
use nbm_store::{write_config, write_registry, Registry, RegistryState, RoleState};
use nbm_types::{Clock, Host, Ulid};
use serde_json::json;

fn ok(got: &Got) {
    assert_eq!(got.0, StatusCode::OK, "{}", got.2);
}

fn assert_redirect(got: &Got) {
    assert_eq!(got.0, StatusCode::FOUND, "{}", got.2);
    let loc = got.1["location"].to_str().unwrap();
    assert!(
        loc.starts_with("https://auth.example.com/r/shop/authorize?"),
        "{loc}"
    );
}

fn json_401(got: &Got, host: &str) {
    assert_eq!(got.0, StatusCode::UNAUTHORIZED);
    assert_eq!(got.1["content-type"], "application/json");
    assert_eq!(
        got.2,
        format!(
            "{{\"error\":\"sign_in_required\",\"message\":\"Sign in at https://{host}/ to continue.\"}}"
        )
    );
    assert_eq!(got.1["cache-control"], "no-store");
}

#[tokio::test]
async fn row2_missing_or_repeated_forwarded_headers_misconfigured() {
    let g = Gated::new().await;
    let names = ["x-forwarded-host", "x-forwarded-method", "x-forwarded-uri"];
    let target = "/gate/check?route=web";
    for name in names {
        let full = forwarded(SITE, "GET", URI);
        let missing: Vec<_> = full.iter().filter(|(k, _)| k != name).cloned().collect();
        assert_page(
            &g.raw("GET", target, &missing).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "gate-misconfigured",
        );
        let mut doubled = full.clone();
        doubled.push(full.iter().find(|(k, _)| k == name).unwrap().clone());
        assert_page(
            &g.raw("GET", target, &doubled).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "gate-misconfigured",
        );
    }
    let full = forwarded(SITE, "GET", URI);
    for t in [
        "/gate/check",
        "/gate/check?route=web&route=web",
        "/gate/check?x=1",
    ] {
        assert_page(
            &g.raw("GET", t, &full).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "gate-misconfigured",
        );
    }
}

#[tokio::test]
async fn r18_check_fails_closed() {
    let g = Gated::new().await;
    let c = g.seed_gate(SITE).await;
    let f = &g.s.front;
    ok(&g.check(SITE, "web", Some(&c), Nav::Navigation).await);
    let unavailable = StatusCode::SERVICE_UNAVAILABLE;
    for (host, route) in [
        ("other.example.com", "web"),
        (SITE, "nope"),
        (SITE, "Web"),
        ("Site.example.com", "web"),
    ] {
        let got = g.check(host, route, Some(&c), Nav::Navigation).await;
        assert_page(&got, unavailable, "gate-unset");
    }

    // The registry says the realm awaits finalise.
    let cfg = f.config();
    let mut reg = Registry::build(std::slice::from_ref(&*cfg), &[]).unwrap();
    for e in reg.slugs.values_mut() {
        e.state = RegistryState::AwaitingFinalise;
    }
    write_registry(&f.env.paths.config_dir(), &reg).unwrap();
    let got = g.check(SITE, "web", Some(&c), Nav::Navigation).await;
    assert_page(&got, unavailable, "gate-restoring");
    f.env.write_registry(&cfg);
    ok(&g.check(SITE, "web", Some(&c), Nav::Navigation).await);

    // The store opens NotReady.
    let witness = nbm_store::witness::witness_gen_path(&f.env.paths.witness_dir(), &f.env.id);
    std::fs::remove_file(&witness).unwrap();
    let got = g.check(SITE, "web", Some(&c), Nav::Navigation).await;
    assert_page(&got, unavailable, "gate-restoring");
    nbm_store::witness::write_gen(&f.env.paths.witness_dir(), &f.env.id, GEN).unwrap();
    ok(&g.check(SITE, "web", Some(&c), Nav::Navigation).await);

    // The configuration is garbage.
    let path = f.env.paths.config(&f.env.id);
    std::fs::write(&path, b"{not json").unwrap();
    for nav in [Nav::Navigation, Nav::Other] {
        let got = g.check(SITE, "web", Some(&c), nav).await;
        assert_page(&got, unavailable, "maintenance");
    }
    write_config(&f.env.paths.config_dir(), &cfg).unwrap();
    ok(&g.check(SITE, "web", Some(&c), Nav::Navigation).await);

    // The store is unreadable: its data file is a directory (seen by a fresh process).
    let store = f.store_path();
    std::fs::remove_file(&store).unwrap();
    std::fs::create_dir(&store).unwrap();
    let (log, _) = crate::log::Logger::capture();
    let fresh = AppState::new(&f.env.front_config(), log).unwrap();
    let app = router::build(fresh);
    let mut hdrs = forwarded(SITE, "GET", URI);
    hdrs.push(("cookie".into(), format!("__Host-bm-gate={c}")));
    let got = send(&app, "GET", "/gate/check?route=web", &hdrs).await;
    assert_eq!(got.0, unavailable, "{}", got.2);
    assert_eq!(got.1["cache-control"], "no-store");
}

#[tokio::test]
async fn signer_outage_keeps_existing_gate_session_working() {
    let g = Gated::new().await;
    let c = g.seed_gate(SITE).await;
    let ended = g.member(41).await;
    let ended_c = g.seed_gate_for(&ended, SITE).await;
    let ended_user = Ulid::from_bytes([41; 16]);
    // The realm session ends without taking its gate row (the crash-window shape).
    g.s.front.sql(&format!(
        "UPDATE sessions SET ended_at = 1 WHERE user_id = '{ended_user}'"
    ));
    let health = g.s.front.state.signer_health().clone();
    health.force(Some(false));
    let before = g.snapshot();

    ok(&g.check(SITE, "web", Some(&c), Nav::Navigation).await);
    ok(&g.check(SITE, "web", Some(&c), Nav::Other).await);
    let got = g.check(SITE, "ops", Some(&c), Nav::Navigation).await;
    assert_page(&got, StatusCode::FORBIDDEN, "gate-forbidden");

    let got = g.check(SITE, "web", Some(&ended_c), Nav::Navigation).await;
    assert_page(&got, StatusCode::SERVICE_UNAVAILABLE, "gate-signer-down");
    assert!(got.1.get("location").is_none());
    assert_eq!(set_cookies(&got), [CLEARED]);

    let got = g.check(SITE, "web", None, Nav::Navigation).await;
    assert_page(&got, StatusCode::SERVICE_UNAVAILABLE, "gate-signer-down");
    assert_eq!(got.1["retry-after"], "5");
    assert!(got.1.get("set-cookie").is_none());
    assert!(
        got.2
            .contains("If you&#39;re already signed in, nothing changes.")
            || got
                .2
                .contains("If you&#x27;re already signed in, nothing changes."),
        "{}",
        got.2
    );
    json_401(&g.check(SITE, "web", None, Nav::Other).await, SITE);

    let after = g.snapshot();
    let gone: Vec<_> = before.iter().filter(|l| !after.contains(l)).collect();
    assert_eq!(gone.len(), 1, "{gone:?}");
    assert!(gone[0].starts_with("gate_sessions: "), "{gone:?}");
    assert!(
        after.iter().all(|l| before.contains(l)),
        "nothing else changed"
    );

    // The real verdict, from a watcher pinging the harness signer.
    let watcher = crate::http::signer_health::spawn_watcher(g.s.front.state.clone());
    health.force(None);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !health.is_up() {
        assert!(
            std::time::Instant::now() < deadline,
            "the signer never came up"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_redirect(&g.check(SITE, "web", None, Nav::Navigation).await);
    watcher.abort();
}

#[tokio::test]
async fn classification_table() {
    let g = Gated::new().await;
    let cases: [(&str, Option<&str>, Option<&str>, bool); 6] = [
        ("GET", Some("navigate"), None, true),
        ("HEAD", Some("navigate"), None, true),
        ("GET", None, Some("text/html,*/*"), true),
        ("GET", Some("cors"), Some("text/html"), false),
        ("GET", None, Some("*/*"), false),
        ("POST", Some("navigate"), Some("text/html"), false),
    ];
    for (method, mode, accept, nav) in cases {
        let mut hdrs = forwarded(SITE, method, URI);
        if let Some(m) = mode {
            hdrs.push(("sec-fetch-mode".into(), m.into()));
        }
        if let Some(a) = accept {
            hdrs.push(("accept".into(), a.into()));
        }
        let got = g.raw("GET", "/gate/check?route=web", &hdrs).await;
        if nav {
            assert_redirect(&got);
        } else {
            json_401(&got, SITE);
        }
    }
}

#[tokio::test]
async fn row6_non_navigation_json() {
    let g = Gated::new().await;
    json_401(&g.check(SITE, "web", None, Nav::Other).await, SITE);
    json_401(&g.check(STAGING, "web", None, Nav::Other).await, STAGING);
}

#[tokio::test]
async fn gate_cookie_bound_to_host() {
    let g = Gated::new().await;
    let c = g.seed_gate(SITE).await;
    ok(&g.check(SITE, "web", Some(&c), Nav::Navigation).await);
    assert_redirect(&g.check(STAGING, "web", Some(&c), Nav::Navigation).await);
    json_401(
        &g.check(STAGING, "web", Some(&c), Nav::Other).await,
        STAGING,
    );
    assert_eq!(g.gate_rows(), 1, "the site's row is untouched");
    ok(&g.check(SITE, "web", Some(&c), Nav::Navigation).await);
}

async fn assert_row7(g: &Gated, c: &str, what: &str) {
    let got = g.check(SITE, "web", Some(c), Nav::Navigation).await;
    assert_redirect(&got);
    assert!(set_cookies(&got).contains(&CLEARED.to_owned()), "{what}");
    let hash = crate::session::cookie::hash(c);
    let left: Vec<Vec<u8>> = g.s.front.sql_blobs("SELECT cookie_hash FROM gate_sessions");
    assert!(
        !left.contains(&hash.to_vec()),
        "{what}: the gate row is gone"
    );
}

#[tokio::test]
async fn check_after_realm_session_ends_redirects_and_deletes() {
    let mut g = Gated::new().await;
    let f = &g.s.front;

    // Account sign-out.
    let mut b = g.member(31).await;
    let c = g.seed_gate_for(&b, SITE).await;
    ok(&g.check(SITE, "web", Some(&c), Nav::Navigation).await);
    let cookie = b.jar.get("__Host-nbm-s-shop").cloned().unwrap();
    let token = crate::ceremony::harness::form_token(f, FormPurpose::Account, &cookie);
    let (s, v, _) = b
        .post_json("/r/shop/account/sign-out", json!({"form_token": token}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_row7(&g, &c, "account sign-out").await;

    // A disable by SQL, then `sessions::end` for the user.
    let b = g.member(32).await;
    let c = g.seed_gate_for(&b, SITE).await;
    let user = Ulid::from_bytes([32; 16]);
    f.sql(&format!(
        "UPDATE users SET state = 'disabled' WHERE user_id = '{user}'"
    ));
    let now = f.clock.now();
    f.realm()
        .await
        .store
        .write(move |tx| {
            sessions::end(tx, EndScope::User(&user), EndReason::SignoutEverywhere, now)
        })
        .await
        .unwrap();
    assert_row7(&g, &c, "disable").await;

    // The disable alone (no end): the row is live == false, deleted by the check.
    let b = g.member(33).await;
    let c = g.seed_gate_for(&b, SITE).await;
    f.sql(&format!(
        "UPDATE users SET state = 'disabled' WHERE user_id = '{}'",
        Ulid::from_bytes([33; 16])
    ));
    assert_row7(&g, &c, "disable by SQL only").await;

    // A credential removal: through the account page, then by SQL alone.
    let mut b = g.member(34).await;
    let c = g.seed_gate_for(&b, SITE).await;
    let u34 = Ulid::from_bytes([34; 16]);
    f.sql(&format!(
        "INSERT INTO credentials (user_id, credential_id, passkey, name, backup_eligible, \
         backup_state, counter, created_at, flagged_counter_regression) \
         VALUES ('{u34}', randomblob(16), x'00', 'second', 0, 0, 0, 1, 0)"
    ));
    let own = f.query_i64(&format!(
        "SELECT MIN(id) FROM credentials WHERE user_id = '{u34}'"
    ));
    let cookie = b.jar.get("__Host-nbm-s-shop").cloned().unwrap();
    let token = crate::ceremony::harness::form_token(f, FormPurpose::Account, &cookie);
    let (s, v, _) = b
        .post_json(
            "/r/shop/account/passkeys/remove",
            json!({"form_token": token, "passkey": own}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_row7(&g, &c, "credential removal").await;
    let b = g.member(35).await;
    let c = g.seed_gate_for(&b, SITE).await;
    f.sql(&format!(
        "DELETE FROM credentials WHERE user_id = '{}'",
        Ulid::from_bytes([35; 16])
    ));
    assert_row7(&g, &c, "credential deleted by SQL").await;

    // End-session with a hint, for the fixture browser.
    let c = g.seed_gate(SITE).await;
    ok(&g.check(SITE, "web", Some(&c), Nav::Navigation).await);
    let code = g.s.code("openid").await;
    let (s, v, _) = g.s.exchange(&code).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let hint = v["id_token"].as_str().unwrap().to_owned();
    let q = form_urlencoded::Serializer::new(String::new())
        .append_pair("id_token_hint", &hint)
        .finish();
    let (s, html, _) = g.s.b.get(&format!("/r/shop/end-session?{q}")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("data-page=\"signed-out\""), "{html}");
    let ended = format!(
        "SELECT count(*) FROM sessions WHERE user_id = '{}' AND ended_at IS NULL",
        g.s.user
    );
    assert_eq!(
        g.s.front.query_i64(&ended),
        0,
        "the hint ended the realm session"
    );
    assert_row7(&g, &c, "end-session").await;
}

#[tokio::test]
async fn row8_missing_roles_page() {
    let g = Gated::new().await;
    let c = g.seed_gate(SITE).await;
    for nav in [Nav::Navigation, Nav::Other] {
        let got = g.check(SITE, "ops", Some(&c), nav).await;
        assert_page(&got, StatusCode::FORBIDDEN, "gate-forbidden");
        assert!(
            got.2.contains("This page needs a role you don"),
            "{}",
            got.2
        );
        assert!(got.2.contains("at Shop: ops."), "{}", got.2);
        assert!(got.2.contains("Ask an administrator of Shop for access."));
        assert!(got
            .2
            .contains("href=\"https://auth.example.com/r/shop/account\""));
    }
    g.s.front.sql(&format!(
        "INSERT INTO user_roles VALUES ('{}', 'ops')",
        g.s.user
    ));
    ok(&g.check(SITE, "ops", Some(&c), Nav::Navigation).await);
    // A retired role counts as missing.
    let mut cfg = (*g.s.front.config()).clone();
    for r in &mut cfg.roles {
        if r.name.as_str() == "ops" {
            r.state = RoleState::Disabled;
            r.disabled_at = Some(1_700_000_001);
        }
    }
    write_config(&g.s.front.env.paths.config_dir(), &cfg).unwrap();
    let got = g.check(SITE, "ops", Some(&c), Nav::Navigation).await;
    assert_page(&got, StatusCode::FORBIDDEN, "gate-forbidden");
    // A role the owning client no longer allows counts as missing.
    let mut cfg = (*g.s.front.config()).clone();
    for r in &mut cfg.roles {
        r.state = RoleState::Active;
        r.disabled_at = None;
    }
    for cl in &mut cfg.clients {
        if cl.client_id == g.site {
            cl.allowed_roles.retain(|r| r.as_str() != "ops");
        }
    }
    write_config(&g.s.front.env.paths.config_dir(), &cfg).unwrap();
    let got = g.check(SITE, "ops", Some(&c), Nav::Navigation).await;
    assert_page(&got, StatusCode::FORBIDDEN, "gate-forbidden");
    ok(&g.check(SITE, "web", Some(&c), Nav::Navigation).await);
}

#[tokio::test]
async fn row8_forbidden_is_not_activity() {
    let g = Gated::new().await;
    let c = g.seed_gate(SITE).await;
    let f = &g.s.front;
    let seen = || {
        f.query_i64(&format!(
            "SELECT last_seen_at FROM sessions WHERE user_id = '{}'",
            g.s.user
        ))
    };
    let first = seen();
    f.clock.advance(61);
    let got = g.check(SITE, "ops", Some(&c), Nav::Navigation).await;
    assert_page(&got, StatusCode::FORBIDDEN, "gate-forbidden");
    assert_eq!(
        seen(),
        first,
        "contract 5.1: only a successful check is activity"
    );
}

#[tokio::test]
async fn row9_ok_touches_once_a_minute() {
    let g = Gated::new().await;
    let c = g.seed_gate(SITE).await;
    let f = &g.s.front;
    let seen = || {
        f.query_i64(&format!(
            "SELECT last_seen_at FROM sessions WHERE user_id = '{}'",
            g.s.user
        ))
    };
    let first = seen();
    f.clock.advance(30);
    let got = g.check(SITE, "web", Some(&c), Nav::Navigation).await;
    ok(&got);
    assert!(got.2.is_empty());
    assert!(got.1.get("content-type").is_none());
    assert!(got.1.get("set-cookie").is_none());
    assert!(
        got.1.keys().all(|k| !k.as_str().starts_with("x-boxmunge-")),
        "{:?}",
        got.1
    );
    assert_eq!(seen(), first, "no touch within the minute");
    f.clock.advance(31);
    ok(&g.check(SITE, "web", Some(&c), Nav::Other).await);
    assert_eq!(seen(), f.clock.now(), "touched");
}

#[tokio::test]
async fn row7_idle_expiry_non_navigation_deletes_and_clears() {
    let g = Gated::new().await;
    let c = g.seed_gate(SITE).await;
    let f = &g.s.front;
    f.clock.advance(120);
    f.sql(&format!(
        "UPDATE sessions SET idle_expires_at = {} WHERE user_id = '{}'",
        f.clock.now(),
        g.s.user
    ));
    let got = g.check(SITE, "web", Some(&c), Nav::Other).await;
    assert_eq!(got.0, StatusCode::UNAUTHORIZED);
    assert_eq!(set_cookies(&got), [CLEARED]);
    assert_eq!(g.gate_rows(), 0);
}

#[tokio::test]
async fn r19_colliding_route_ids_two_realms() {
    use crate::cache::fixtures::{realm, sample_config, REALM_B};
    let g = Gated::new().await;
    let f = &g.s.front;
    let shop_cfg = f.config();
    // A second realm, `club`, with route `web` on its own host.
    let club_host = "club.example.com";
    let mut club = sample_config(REALM_B, "club", "auth.club.example.com", &[club_host]);
    club.gate_routes[0].route_id = nbm_types::RouteId::parse("web").unwrap();
    club.gate_routes[0].roles.clear();
    let club_id = realm(REALM_B);
    let paths = &f.env.paths;
    write_config(&paths.config_dir(), &club).unwrap();
    crate::cache::fixtures::create_store(&paths.store(&club_id), &club_id, GEN).unwrap();
    nbm_store::witness::write_gen(&paths.witness_dir(), &club_id, GEN).unwrap();
    let reg = Registry::build(&[(*shop_cfg).clone(), club.clone()], &[]).unwrap();
    write_registry(&paths.config_dir(), &reg).unwrap();

    // A shop cookie whose hash club's store holds, on shop's host, bound to a live club session.
    let value = crate::session::cookie::new_secret().unwrap();
    let user = Ulid::from_bytes([51; 16]);
    let c = nbm_testkit::raw_store(paths.store(&club_id)).unwrap();
    c.execute_batch(&nbm_testkit::seed::member_sql(
        &user.to_string(),
        "Zed",
        false,
        1,
        f.clock.now(),
    ))
    .unwrap();
    drop(c);
    let row = f.env.paths.store(&club_id);
    let row: i64 = nbm_testkit::raw_store(row)
        .unwrap()
        .query_row("SELECT id FROM credentials", [], |r| r.get(0))
        .unwrap();
    let session = [9u8; 32];
    let now = f.clock.now();
    let (store, _) = f.state.stores().get(&club_id).await.unwrap();
    let club_value = crate::session::cookie::new_secret().unwrap();
    let rows = [(value.clone(), SITE), (club_value.clone(), club_host)];
    store
        .write(move |tx| {
            sessions::create(
                tx,
                &sessions::NewSession {
                    hash: session,
                    public_sid: Ulid::from_bytes([52; 16]),
                    user_id: user,
                    now,
                    idle_seconds: 3600,
                    absolute_seconds: 3600,
                    credential_row: row,
                    amr: sessions::amr_for(false),
                },
            )?;
            for (v, host) in &rows {
                nbm_store::gate::create(
                    tx,
                    &nbm_store::gate::NewGateSession {
                        cookie_hash: crate::session::cookie::hash(v),
                        host: Host::parse(host).unwrap(),
                        session_hash: session,
                        now,
                    },
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();
    let club_rows = snapshot(&paths.store(&club_id));

    json_401(&g.check(SITE, "web", Some(&value), Nav::Other).await, SITE);
    assert_redirect(&g.check(SITE, "web", Some(&value), Nav::Navigation).await);
    assert_eq!(
        snapshot(&paths.store(&club_id)),
        club_rows,
        "club's store is untouched"
    );
    // Club's own route `web` answers from club's store.
    ok(&g
        .check(club_host, "web", Some(&club_value), Nav::Other)
        .await);
    // And shop's cookie for shop still works on shop's route `web`.
    let shop_c = g.seed_gate(SITE).await;
    ok(&g.check(SITE, "web", Some(&shop_c), Nav::Other).await);
}

#[tokio::test]
async fn check_never_logs_request_data() {
    let g = Gated::new().await;
    let c = g.seed_gate(SITE).await;
    let secret_uri = "/zz-private-path?token=qq-private-value";
    let mut hdrs = forwarded(SITE, "GET", secret_uri);
    hdrs.push(("sec-fetch-mode".into(), "navigate".into()));
    let got = g.raw("GET", "/gate/check?route=web", &hdrs).await;
    assert_eq!(got.0, StatusCode::FOUND);
    let loc = got.1["location"].to_str().unwrap().to_owned();
    let state = form_urlencoded::parse(loc.split_once('?').unwrap().1.as_bytes())
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    ok(&g.check(SITE, "web", Some(&c), Nav::Navigation).await);
    let ended = g.member(61).await;
    let ended_c = g.seed_gate_for(&ended, SITE).await;
    g.s.front.sql(&format!(
        "UPDATE sessions SET ended_at = 1 WHERE user_id = '{}'",
        Ulid::from_bytes([61; 16])
    ));
    assert_redirect(&g.check(SITE, "web", Some(&ended_c), Nav::Navigation).await);
    let log = g.log_text();
    assert!(
        log.contains("/gate/check"),
        "the access line names the route"
    );
    for secret in [
        c.as_str(),
        ended_c.as_str(),
        "zz-private",
        "qq-private",
        &state,
    ] {
        assert!(!log.contains(secret), "{secret} leaked into the log");
    }
}

#[tokio::test]
async fn check_post_is_405_page() {
    let g = Gated::new().await;
    let got = g
        .raw(
            "POST",
            "/gate/check?route=web",
            &forwarded(SITE, "GET", URI),
        )
        .await;
    assert_eq!(got.0, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(marker(&got), Some("error"));
    assert_eq!(got.1["cache-control"], "no-store");
}

#[tokio::test]
async fn check_sets_log_realm() {
    let g = Gated::new().await;
    let _ = g.check(SITE, "web", None, Nav::Other).await;
    let lines = g.s.front.cap.lines();
    let access = lines
        .iter()
        .rev()
        .find(|l| l["event"] == "request")
        .unwrap();
    assert_eq!(access["realm"], "shop", "{access}");
}

/// A cookie whose quoting could hide the gate cookie inside its value is answered with a page
/// asking for the site's cookies to be cleared: never a sign-in loop, and nothing is written.
/// Quoting after the gate cookie never hides it.
#[tokio::test]
async fn quoting_that_could_hide_the_gate_cookie_asks_to_clear_cookies() {
    let g = Gated::new().await;
    let c = g.seed_gate(SITE).await;
    let before = g.snapshot();
    for line in [
        format!("x=\"a; __Host-bm-gate={c}"),
        format!("x=\"\\\"a; __Host-bm-gate={c}; z=\"y\""),
    ] {
        let mut h = forwarded(SITE, "GET", URI);
        h.push(("sec-fetch-mode".into(), "navigate".into()));
        h.push(("cookie".into(), line.clone()));
        let got = g.raw("GET", "/gate/check?route=web", &h).await;
        assert_page(&got, StatusCode::BAD_REQUEST, "gate-cookie-unreadable");
        assert!(got.1.get("location").is_none(), "{line}");
    }
    assert_eq!(before, g.snapshot());
    let log = g.log_text();
    assert!(log.contains("gate_cookie_unreadable"), "{log}");
    assert!(log.contains("cookie `x`") && !log.contains(&c), "{log}");
    let mut h = forwarded(SITE, "GET", URI);
    h.push(("cookie".into(), format!("__Host-bm-gate={c}; x=\"a")));
    ok(&g.raw("GET", "/gate/check?route=web", &h).await);
}

/// Ordinary app cookies with balanced quoting before the gate cookie never hide it, in one
/// `Cookie` header or split across two.
#[tokio::test]
async fn app_cookies_with_quotes_before_the_gate_cookie_pass() {
    let g = Gated::new().await;
    let c = g.seed_gate(SITE).await;
    for app in [r#"prefs="{\"a\": 1}""#, r#"prefs={"a":"b"}"#, r#"x="a b""#] {
        let gate = format!("__Host-bm-gate={c}");
        for cookies in [vec![format!("{app}; {gate}")], vec![app.to_owned(), gate]] {
            let mut h = forwarded(SITE, "GET", URI);
            for v in &cookies {
                h.push(("cookie".into(), v.clone()));
            }
            let got = g.raw("GET", "/gate/check?route=web", &h).await;
            assert_eq!(got.0, StatusCode::OK, "{cookies:?}: {}", got.2);
        }
    }
    assert!(!g.log_text().contains("gate_cookie_unreadable"));
}
