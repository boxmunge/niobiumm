//! The admin write engine, through a test-only probe route whose action grants the actor the
//! admin flag they already hold (one `realm_admin.granted` event and one audit row).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use super::{actor_in_tx, refusal, reply, run, AuditDraft, Deny, Effect};
use crate::cache::fixtures::create_store;
use crate::cache::fixtures::{realm as realm_id, sample_config, REALM_B};
use crate::ceremony::api::{self, JsonBody};
use crate::ceremony::harness::{form_token, signed_in_as, Browser, Front};
use crate::cookies::{BoundCookie, FormPurpose, FormToken};
use crate::http::state::AppState;
use crate::http::test_env::{body, proxied, AUTH, GEN};
use crate::mw::request_id::{ClientIp, RequestId};
use crate::realm_ctx::RealmCtx;
use crate::session::SessionCtx;
use crate::stage::FrontEvent;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing;
use axum::Router;
use nbm_store::member_admin::Refusal;
use nbm_store::witness::{witness_intent_path, write_gen, FLUSH_INTENT_OP};
use nbm_store::{write_config, write_registry, Registry};
use nbm_types::{Clock, Ulid};
use serde::Deserialize;
use serde_json::{json, Value};
use tower::ServiceExt;

const PROBE_ROUTE: &str = "/r/{realm}/admin/probe";
const PROBE: &str = "/r/shop/admin/probe";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeReq {
    form_token: String,
    /// The action writes, then refuses: the refusal must undo the write.
    #[serde(default)]
    deny_after_write: bool,
}

#[allow(clippy::too_many_arguments)]
async fn probe(
    State(state): State<AppState>,
    Path((_realm,)): Path<(String,)>,
    realm: RealmCtx,
    session: SessionCtx,
    ip: ClientIp,
    rid: RequestId,
    headers: HeaderMap,
    body: JsonBody,
) -> Response {
    let req: ProbeReq = match api::parse(&body.0) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let cookie = Some(session.cookie.as_str());
    let purpose = FormPurpose::Admin;
    if let Err(r) = api::guard(
        state.mac(),
        &realm,
        &headers,
        purpose,
        cookie,
        &req.form_token,
    ) {
        return r;
    }
    let deny = req.deny_after_write;
    let done = run(
        &state,
        &realm,
        &session,
        &rid,
        &ip,
        PROBE_ROUTE,
        move |tx, actor, _| {
            if deny {
                tx.execute("UPDATE users SET display_name = 'changed'", [])
                    .unwrap();
                return Ok(Err(Deny::InviteGone));
            }
            Ok(Ok(Effect {
                value: (),
                events: vec![FrontEvent::RealmAdminGranted {
                    user_id: actor.user_id,
                }],
                audits: vec![AuditDraft {
                    event: "realm_admin.granted",
                    target: actor.user_id.to_string(),
                    details: json!({}),
                }],
                ended_own_session: false,
            }))
        },
    )
    .await;
    match done {
        Ok(e) => reply(
            &realm,
            format!("/r/{}/admin", realm.slug),
            e.ended_own_session,
        ),
        Err(r) => r,
    }
}

pub(crate) fn probe_routes() -> Router<AppState> {
    Router::new().route("/admin/probe", routing::post(probe))
}

fn user(n: u8) -> Ulid {
    Ulid::from_bytes([n; 16])
}

fn cookie_of(b: &Browser) -> String {
    b.jar.get("__Host-nbm-s-shop").unwrap().clone()
}

fn admin_token(front: &Front, b: &Browser) -> String {
    form_token(front, FormPurpose::Admin, &cookie_of(b))
}

fn rows(front: &Front, table: &str) -> i64 {
    front.query_i64(&format!("SELECT COUNT(*) FROM {table}"))
}

/// Outbox and audit row counts.
fn written(front: &Front) -> (i64, i64) {
    (rows(front, "journal_outbox"), rows(front, "audit"))
}

async fn post(b: &mut Browser, token: &str) -> (StatusCode, Value, HeaderMap) {
    b.post_json(PROBE, json!({ "form_token": token })).await
}

fn code(v: &Value) -> &str {
    v["error"]["code"].as_str().unwrap()
}

/// A raw `POST` to `path` with `b`'s cookies, an optional `Origin`, any content type and body.
async fn raw(
    b: &Browser,
    path: &str,
    origin: Option<&str>,
    ctype: &str,
    text: &str,
) -> (StatusCode, String) {
    let cookies: Vec<String> = b.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let mut r = proxied("POST", path, AUTH)
        .header("cookie", cookies.join("; "))
        .header("content-type", ctype);
    if let Some(o) = origin {
        r = r.header("origin", o);
    }
    let resp = b
        .app_for_test()
        .oneshot(r.body(Body::from(text.to_owned())).unwrap())
        .await
        .unwrap();
    (resp.status(), body(resp).await)
}

#[tokio::test]
async fn admin_write_without_recent_auth_prompts() {
    let front = Front::new();
    let mut stale = signed_in_as(&front, &user(1), true, 901).await;
    let before = written(&front);
    let token = admin_token(&front, &stale);
    let (status, v, _) = post(&mut stale, &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(code(&v), "reauth_required");
    assert_eq!(written(&front), before);

    let mut fresh = signed_in_as(&front, &user(2), true, 900).await;
    let token = admin_token(&front, &fresh);
    let (status, v, _) = post(&mut fresh, &token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"next": "/r/shop/admin"}));
    assert_eq!(written(&front), (before.0 + 1, before.1 + 1));
    let audit = front.sql_text(
        "SELECT actor_kind || ' ' || actor_id || ' ' || event || ' ' || target || ' ' || \
         source_ip || ' ' || (request_id IS NOT NULL) FROM audit ORDER BY seq DESC LIMIT 1",
    );
    let u = user(2);
    assert_eq!(
        audit,
        format!("user {u} realm_admin.granted {u} 192.0.2.10 1")
    );
    let staged = String::from_utf8(
        front
            .sql_blobs("SELECT event_json FROM journal_outbox")
            .pop()
            .unwrap(),
    )
    .unwrap();
    assert!(
        staged.contains("\"event\":\"realm_admin.granted\""),
        "{staged}"
    );
    assert!(staged.contains(&format!(
        "\"claimed_actor\":{{\"id\":\"{u}\",\"kind\":\"user\"}}"
    )));
}

#[tokio::test]
async fn non_admin_write_forbidden_uniformly() {
    let front = Front::new();
    let mut member = signed_in_as(&front, &user(1), false, 0).await;
    let token = admin_token(&front, &member);
    let (s1, not_admin, _) = member
        .post_text(PROBE, json!({ "form_token": token }))
        .await;
    let mut admin = signed_in_as(&front, &user(2), true, 0).await;
    let (s2, bad_token, _) = admin
        .post_text(PROBE, json!({ "form_token": "nonsense" }))
        .await;
    assert_eq!((s1, s2), (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN));
    assert_eq!(not_admin, bad_token);
    assert!(not_admin.contains("\"code\":\"forbidden\""));
    assert_eq!(written(&front), (0, 0));
}

#[tokio::test]
async fn actor_demoted_between_load_and_write_refused() {
    let front = Front::new();
    // Demoted after the page (and its token) loaded.
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let token = admin_token(&front, &b);
    front.sql("UPDATE users SET realm_admin = 0");
    let (status, v, _) = post(&mut b, &token).await;
    assert_eq!((status, code(&v)), (StatusCode::FORBIDDEN, "forbidden"));
    // Signed out in another tab. The `SessionCtx` extractor answers this one before `run`;
    // the in-transaction re-check of an ended session is `actor_in_tx_rechecks_every_fact`.
    let mut b = signed_in_as(&front, &user(2), true, 0).await;
    let token = admin_token(&front, &b);
    front.sql(&format!(
        "UPDATE sessions SET ended_at = 1, end_reason = 'signout' WHERE user_id = '{}'",
        user(2)
    ));
    let (status, v, _) = post(&mut b, &token).await;
    assert_eq!(
        (status, code(&v)),
        (StatusCode::UNAUTHORIZED, "not_signed_in")
    );
    // Recent authentication gone stale.
    let mut b = signed_in_as(&front, &user(3), true, 0).await;
    let token = admin_token(&front, &b);
    let stale = front.clock.now() - 901;
    front.sql(&format!(
        "UPDATE sessions SET auth_time = {stale} WHERE user_id = '{}'",
        user(3)
    ));
    let (status, v, _) = post(&mut b, &token).await;
    assert_eq!(
        (status, code(&v)),
        (StatusCode::FORBIDDEN, "reauth_required")
    );
    assert_eq!(written(&front), (0, 0));
}

#[tokio::test]
async fn actor_in_tx_rechecks_every_fact() {
    let front = Front::new();
    let b = signed_in_as(&front, &user(1), true, 0).await;
    let hash = crate::session::cookie::hash(&cookie_of(&b));
    let realm = front.realm().await;
    let now = front.clock.now();
    let check = |now: i64| {
        let store = realm.store.clone();
        async move {
            store
                .read(move |tx| actor_in_tx(tx, &hash, now, None))
                .await
                .unwrap()
        }
    };
    let actor = check(now).await.unwrap();
    assert_eq!(
        (actor.user_id, actor.display_name.as_str()),
        (user(1), "Ann")
    );
    assert_eq!(actor.session_hash, hash);
    assert!(check(now + 900).await.is_ok());
    assert_eq!(check(now + 901).await, Err(Deny::ReauthRequired));
    front.sql("UPDATE users SET realm_admin = 0");
    assert_eq!(check(now).await, Err(Deny::NotAdmin));
    front.sql("UPDATE users SET realm_admin = 1, state = 'disabled'");
    assert_eq!(check(now).await, Err(Deny::NotSignedIn));
    front.sql("UPDATE users SET state = 'active'");
    assert!(check(now).await.is_ok());
    front.sql("UPDATE sessions SET ended_at = 1, end_reason = 'signout'");
    assert_eq!(check(now).await, Err(Deny::NotSignedIn));
}

#[tokio::test]
async fn account_token_refused_on_admin_route() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let token = form_token(&front, FormPurpose::Account, &cookie_of(&b));
    let (status, v, _) = post(&mut b, &token).await;
    assert_eq!((status, code(&v)), (StatusCode::FORBIDDEN, "forbidden"));
    assert_eq!(written(&front), (0, 0));
}

#[tokio::test]
async fn cross_origin_refused() {
    let front = Front::new();
    let b = signed_in_as(&front, &user(1), true, 0).await;
    let body = json!({ "form_token": admin_token(&front, &b) }).to_string();
    for origin in [None, Some("https://evil.example.com")] {
        let (status, text) = raw(&b, PROBE, origin, "application/json", &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{origin:?}");
        assert!(text.contains("\"code\":\"forbidden\""), "{text}");
    }
    assert_eq!(written(&front), (0, 0));
    // The same request from the page's own origin is accepted.
    let own = format!("https://{AUTH}");
    let (status, _) = raw(&b, PROBE, Some(&own), "application/json", &body).await;
    assert_eq!(status, StatusCode::OK);
}

/// Adds realm `other` on the same auth host, with an active admin signed in; returns its
/// session cookie value and the realm's id.
async fn other_realm_admin(front: &Front) -> (String, nbm_types::RealmId) {
    let paths = &front.env.paths;
    let id = realm_id(REALM_B);
    let cfg = sample_config(REALM_B, "other", AUTH, &[]);
    write_config(&paths.config_dir(), &cfg).unwrap();
    create_store(&paths.store(&id), &id, GEN).unwrap();
    crate::http::test_env::sync_config_copy(&paths.store(&id), &cfg);
    write_gen(&paths.witness_dir(), &id, GEN).unwrap();
    let reg = Registry::build(&[front.env.config.clone(), cfg], &[]).unwrap();
    write_registry(&paths.config_dir(), &reg).unwrap();
    let u = user(9);
    let now = front.clock.now();
    nbm_testkit::raw_store(paths.store(&id))
        .unwrap()
        .execute_batch(&nbm_testkit::seed::member_sql(
            &u.to_string(),
            "Oz",
            true,
            1,
            now,
        ))
        .unwrap();
    let secret = crate::session::cookie::new_secret().unwrap();
    let hash = crate::session::cookie::hash(&secret);
    let new = nbm_store::sessions::NewSession {
        hash,
        public_sid: Ulid::from_bytes([9; 16]),
        user_id: u,
        now,
        idle_seconds: 3_600,
        absolute_seconds: 3_600,
        credential_row: 1,
        amr: "hwk",
    };
    let (store, _) = front.state.stores().get(&id).await.unwrap();
    store
        .write(move |tx| nbm_store::sessions::create(tx, &new))
        .await
        .unwrap();
    (secret, id)
}

#[tokio::test]
async fn admin_of_other_realm_has_no_power() {
    let front = Front::new();
    let (secret, id) = other_realm_admin(&front).await;
    let mut b = front.browser();
    b.set_cookie("__Host-nbm-s-other", &secret);
    let mk = |realm| {
        FormToken::issue(
            front.state.mac(),
            FormPurpose::Admin,
            realm,
            BoundCookie::new(&secret).unwrap(),
            front.clock.now(),
        )
    };
    let (status, v, _) = b
        .post_json(PROBE, json!({ "form_token": mk(&front.env.id) }))
        .await;
    assert_eq!(
        (status, code(&v)),
        (StatusCode::UNAUTHORIZED, "not_signed_in")
    );
    assert_eq!(written(&front), (0, 0));
    // In its own realm the same cookie is an admin.
    let (status, v, _) = b
        .post_json("/r/other/admin/probe", json!({ "form_token": mk(&id) }))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn admin_malformed_bodies_refused_cleanly() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let own = format!("https://{AUTH}");
    let token = admin_token(&front, &b);
    // The probe has no `roles` or `user_id` field, so those shapes (a 1,000-entry `roles`
    // array, a non-ULID `user_id`) are asserted on the real endpoints, in the test of the same
    // name in `members_tests.rs`.
    let cases: Vec<(&str, String, StatusCode)> = vec![
        (
            "text/plain",
            json!({ "form_token": token }).to_string(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            "application/json",
            "{not json".into(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "application/json",
            json!({ "form_token": 5 }).to_string(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "application/json",
            json!({ "form_token": token, "x": 1 }).to_string(),
            StatusCode::BAD_REQUEST,
        ),
        ("application/json", "[]".into(), StatusCode::BAD_REQUEST),
        (
            "application/json",
            json!({ "form_token": token }).to_string() + "{}",
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (ctype, text, want) in cases {
        let (status, got) = raw(&b, PROBE, Some(&own), ctype, &text).await;
        let head: String = text.chars().take(40).collect();
        assert_eq!(status, want, "{ctype} {head}");
        let v: Value = serde_json::from_str(&got).unwrap();
        assert_eq!(code(&v), "bad_request");
    }
    let (status, _, _) = b.get(PROBE).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(written(&front), (0, 0));
    assert!(front
        .cap
        .lines()
        .iter()
        .all(|l| l["event"] != "request_rejected"));
}

/// Writes the realm's intent file with `bytes`.
fn intent(front: &Front, bytes: &[u8]) -> std::path::PathBuf {
    let path = witness_intent_path(&front.env.paths.witness_dir(), &front.env.id);
    std::fs::write(&path, bytes).unwrap();
    path
}

#[tokio::test]
async fn admin_write_refused_while_intent_open() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let token = admin_token(&front, &b);
    let mut path = None;
    // A page write refuses at once while an op is open; it never waits for the op.
    let start = std::time::Instant::now();
    for bytes in [
        &br#"{"args_redacted":{"user_id":"01jf0000000000000000000099"},"op":"member.disable","step":"appended"}"#[..],
        br#"{"op":"realm.prune","step":"lines_built"}"#,
        b"{}",
        b"not json",
    ] {
        path = Some(intent(&front, bytes));
        let (status, v, headers) = post(&mut b, &token).await;
        let shown = String::from_utf8_lossy(bytes);
        // A record that can't be read refuses the session itself (`admin_busy::ending`).
        if bytes.len() > 10 {
            assert_eq!(code(&v), "admin_busy", "{shown}");
            assert_eq!(headers["retry-after"], "2");
        }
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{shown}");
        assert_eq!(written(&front), (0, 0));
    }
    let took = start.elapsed();
    assert!(
        took < std::time::Duration::from_secs(2),
        "four refusals took {took:?}"
    );
    // Garbage is logged, once per realm.
    let unreadable = front
        .cap
        .lines()
        .iter()
        .filter(|l| l["event"] == "admin_record_unreadable")
        .count();
    assert_eq!(unreadable, 1);
    std::fs::remove_file(path.unwrap()).unwrap();
    let (status, v, _) = post(&mut b, &token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(written(&front), (1, 1));
}

#[tokio::test]
async fn admin_write_proceeds_while_flush_intent_open() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let token = admin_token(&front, &b);
    let flush = format!(r#"{{"op":"{FLUSH_INTENT_OP}","step":"store_committed"}}"#);
    intent(&front, flush.as_bytes());
    let (status, v, _) = post(&mut b, &token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(written(&front), (1, 1));
}

#[tokio::test]
async fn unreadable_intent_is_unavailable() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let token = admin_token(&front, &b);
    // A directory where the file should be: reading it is an I/O error.
    let path = witness_intent_path(&front.env.paths.witness_dir(), &front.env.id);
    std::fs::create_dir(&path).unwrap();
    let (status, _, _) = post(&mut b, &token).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(written(&front), (0, 0));
}

#[tokio::test]
async fn refusal_after_write_rolls_back() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let token = admin_token(&front, &b);
    let (status, v, _) = b
        .post_json(
            PROBE,
            json!({ "form_token": token, "deny_after_write": true }),
        )
        .await;
    assert_eq!((status, code(&v)), (StatusCode::CONFLICT, "invite_gone"));
    assert_eq!(front.sql_text("SELECT display_name FROM users"), "Ann");
    assert_eq!(written(&front), (0, 0));
}

#[tokio::test]
async fn store_failure_is_unavailable_and_logged_once() {
    let front = Front::new();
    let mut b = signed_in_as(&front, &user(1), true, 0).await;
    let token = admin_token(&front, &b);
    // Staging fails inside the transaction: the audit row rolls back with it.
    front.sql("DROP TABLE journal_outbox");
    let (status, v, _) = post(&mut b, &token).await;
    assert_eq!(
        (status, code(&v)),
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    );
    let lines = front.cap.lines();
    let ours: Vec<_> = lines
        .iter()
        .filter(|l| l["event"] == "admin_write_unavailable")
        .collect();
    assert_eq!(ours.len(), 1);
    assert_eq!(ours[0]["route"], PROBE_ROUTE);
    assert_eq!(rows(&front, "audit"), 0);
}

#[tokio::test]
async fn refusals_map_to_their_codes() {
    let front = Front::new();
    let realm = front.realm().await;
    let name = || "Bea".to_owned();
    let cases = [
        (Deny::NotSignedIn, 401, "not_signed_in"),
        (Deny::NotAdmin, 403, "forbidden"),
        (Deny::ReauthRequired, 403, "reauth_required"),
        (
            Deny::Refused(Refusal::LastActiveAdmin, name()),
            409,
            "last_admin",
        ),
        (
            Deny::Refused(Refusal::LastSignableAdmin, name()),
            409,
            "last_signable_admin",
        ),
        (
            Deny::Refused(Refusal::Disabled, name()),
            409,
            "member_disabled",
        ),
        (
            Deny::Refused(Refusal::NoSuchMember, name()),
            404,
            "no_such_member",
        ),
        (Deny::RoleInvalid, 400, "role_invalid"),
        (Deny::InviteGone, 409, "invite_gone"),
        (Deny::AdminBusy, 503, "admin_busy"),
    ];
    for (deny, status, want) in cases {
        let resp = refusal(&realm, deny);
        assert_eq!(resp.status().as_u16(), status, "{want}");
        let v: Value = serde_json::from_str(&body(resp).await).unwrap();
        assert_eq!(code(&v), want);
        if want == "role_invalid" {
            assert_eq!(v["error"]["field"], "roles");
        }
        if want == "last_admin" {
            let m = v["error"]["message"].as_str().unwrap();
            assert!(m.starts_with("Bea is the only active admin of "), "{m}");
        }
    }
}

#[tokio::test]
async fn reply_ending_own_session_clears_cookie() {
    let front = Front::new();
    let realm = front.realm().await;
    let resp = reply(&realm, "/r/shop/admin".into(), true);
    let cleared = resp.headers()["set-cookie"].to_str().unwrap().to_owned();
    assert!(cleared.starts_with("__Host-nbm-s-shop=") && cleared.contains("Max-Age=0"));
    assert_eq!(body(resp).await, r#"{"next":"/r/shop/sign-in"}"#);
    let resp = reply(&realm, "/r/shop/admin".into(), false);
    assert!(resp.headers().get("set-cookie").is_none());
    assert_eq!(body(resp).await, r#"{"next":"/r/shop/admin"}"#);
}
