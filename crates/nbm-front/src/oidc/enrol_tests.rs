//! `POST /r/<realm>/enrol` (contract §4.10).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::harness::Front;
use crate::http::router;
use crate::http::test_env::{body, proxied, AUTH};
use crate::oidc::harness::app_client;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use nbm_store::limits::Limits;
use nbm_store::{write_config, ClientKind, EnrolmentCfg, RoleEntry, RoleState};
use nbm_types::{ClientId, Clock, RoleName};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const PATH: &str = "/r/shop/enrol";

type Got = (StatusCode, Value, HeaderMap);

fn role(n: &str) -> RoleName {
    RoleName::parse(n).unwrap()
}

/// Edits the realm configuration on disk; the front's cache re-reads it.
fn edit(front: &Front, f: impl FnOnce(&mut nbm_store::RealmConfig)) {
    let mut cfg = (*front.config()).clone();
    f(&mut cfg);
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
}

/// The realm gains `member` (active) and `old` (disabled) beside `staff`.
fn with_roles(front: &Front) {
    edit(front, |cfg| {
        for (name, state) in [("member", RoleState::Active), ("old", RoleState::Disabled)] {
            cfg.roles.push(RoleEntry {
                name: role(name),
                state,
                disabled_at: None,
                created_at: 1,
            });
        }
    });
}

/// An app client whose `enrolment` grants `roles` (and name hints when `hint`).
fn enrolling(front: &Front, label: &str, roles: &[&str], hint: bool) -> (ClientId, String) {
    let (id, secret) = app_client(front, label, "https://app.example.com/cb");
    edit(front, |cfg| {
        let c = cfg.clients.iter_mut().find(|c| c.client_id == id).unwrap();
        c.enrolment = Some(EnrolmentCfg {
            roles: roles.iter().map(|r| role(r)).collect(),
            name_hint: hint,
        });
    });
    (id, secret)
}

fn set_limits(front: &Front, limits: Limits) {
    edit(front, |cfg| cfg.realm.limits = Some(limits));
}

/// One `/enrol` call with `body` as JSON and `Authorization` when given.
async fn call(app: &Router, body_v: &Value, auth: Option<String>) -> Got {
    let mut b = proxied("POST", PATH, AUTH).header("content-type", "application/json");
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::from(body_v.to_string())).unwrap())
        .await
        .unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let text = body(resp).await;
    let v = serde_json::from_str(&text).unwrap_or_else(|_| panic!("{status}: {text:?}"));
    (status, v, headers)
}

fn basic(id: &ClientId, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

/// `extra` with the post-method credentials added.
fn post(id: &ClientId, secret: &str, extra: Value) -> Value {
    let mut v = json!({"client_id": id.to_string(), "client_secret": secret});
    v.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    v
}

/// The `/enrol` error body: exactly `error`, `error_description` and `field`, never cached.
fn assert_error(got: &Got, status: StatusCode, error: &str, field: Option<&str>) {
    let (s, v, h) = got;
    assert_eq!(*s, status, "{v}");
    assert_eq!(v["error"], error, "{v}");
    assert!(v["error_description"].is_string(), "{v}");
    assert_eq!(v["field"], field.map_or(Value::Null, Value::from), "{v}");
    assert_eq!(v.as_object().unwrap().len(), 3, "{v}");
    assert_eq!(h["content-type"], "application/json");
    assert_eq!(h["cache-control"], "no-store");
}

fn rfc3339(secs: i64) -> String {
    crate::log::rfc3339(secs).unwrap()
}

#[tokio::test]
async fn enrol_returns_token_once_and_stores_hash() {
    let front = Front::new();
    with_roles(&front);
    let (id, secret) = enrolling(&front, "shop-app", &["member", "staff"], false);
    let app = router::build(front.state.clone());
    let now = front.clock.now();
    let (status, v, h) = call(&app, &post(&id, &secret, json!({})), None).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(v.as_object().unwrap().len(), 2, "{v}");
    let token = v["enrolment"].as_str().unwrap();
    let body = token.strip_prefix("nbmen_").unwrap();
    assert_eq!(body.len(), 43);
    assert!(body
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    assert_eq!(v["expires_at"], rfc3339(now + 900));

    let row = front.sql_text(
        "SELECT client_id || ' ' || created_by || ' ' || realm_admin || ' ' || roles || ' ' || \
         created_at || ' ' || expires_at || ' ' || hex(token_hash) FROM invites",
    );
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let hash: String = digest.iter().map(|b| format!("{b:02X}")).collect();
    assert_eq!(
        row,
        format!(
            "{id} {id} 0 [\"member\",\"staff\"] {now} {} {hash}",
            now + 900
        )
    );
    let audit = front.sql_text(
        "SELECT actor_kind || ' ' || actor_id || ' ' || event || ' ' || target || ' ' || details \
         FROM audit",
    );
    let invite = front.sql_text("SELECT invite_id FROM invites");
    assert_eq!(
        audit,
        format!("client {id} enrolment.created {invite} {{\"roles\":[\"member\",\"staff\"]}}")
    );

    let mut texts: Vec<(String, String)> = front
        .cap
        .lines()
        .iter()
        .map(|l| ("log".to_owned(), l.to_string()))
        .collect();
    texts.push(("audit".to_owned(), audit));
    let found = nbm_testkit::logscan::scan(&texts, &[token.to_owned(), secret]);
    assert!(found.is_empty(), "{found:?}");
}

#[tokio::test]
async fn enrol_client_auth_matches_token_endpoint() {
    let front = Front::new();
    let (id, secret) = enrolling(&front, "shop-app", &["staff"], false);
    let app = router::build(front.state.clone());
    let other = format!("nbmcs_{}", "A".repeat(43));

    let got = call(&app, &post(&id, &other, json!({})), None).await;
    assert_error(&got, StatusCode::UNAUTHORIZED, "invalid_client", None);
    let issuer = &front.config().realm.issuer;
    assert_eq!(
        got.2["www-authenticate"],
        format!("Basic realm=\"{issuer}\"")
    );

    let gate = front
        .config()
        .clients
        .iter()
        .find(|c| c.kind == ClientKind::Gate)
        .unwrap()
        .client_id;
    let got = call(&app, &post(&gate, &secret, json!({})), None).await;
    assert_error(&got, StatusCode::UNAUTHORIZED, "invalid_client", None);

    // Both methods at once, then neither.
    let got = call(
        &app,
        &post(&id, &secret, json!({})),
        Some(basic(&id, &secret)),
    )
    .await;
    assert_error(&got, StatusCode::UNAUTHORIZED, "invalid_client", None);
    let got = call(&app, &json!({}), None).await;
    assert_error(&got, StatusCode::UNAUTHORIZED, "invalid_client", None);

    let (status, v, _) = call(&app, &post(&id, &secret, json!({})), None).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    let (status, v, _) = call(&app, &json!({}), Some(basic(&id, &secret))).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    // `/enrol` calls never count towards the `/token` request volume.
    let realm_id = front.config().realm.realm_id;
    assert_eq!(front.state.volume().token_per_client.keys(&realm_id), 0);
}

#[tokio::test]
async fn enrol_without_enrolment_config_unauthorized_client() {
    let front = Front::new();
    let (id, secret) = app_client(&front, "plain", "https://app.example.com/cb");
    let app = router::build(front.state.clone());
    let got = call(&app, &post(&id, &secret, json!({})), None).await;
    assert_error(&got, StatusCode::FORBIDDEN, "unauthorized_client", None);
    assert_eq!(front.query_i64("SELECT count(*) FROM invites"), 0);
}

#[tokio::test]
async fn enrol_roles_subset_and_active() {
    let front = Front::new();
    with_roles(&front);
    let (id, secret) = enrolling(&front, "shop-app", &["member", "old"], false);
    let app = router::build(front.state.clone());
    for (extra, field) in [
        (json!({"roles": ["member", "staff"]}), "/roles/1"),
        (json!({"roles": ["old"]}), "/roles/0"),
        (json!({"roles": ["member", "nope"]}), "/roles/1"),
        (json!({"roles": "member"}), "/roles"),
        (json!({"roles": ["Not A Role"]}), "/roles/0"),
        (json!({"realm_admin": true}), "/realm_admin"),
    ] {
        let got = call(&app, &post(&id, &secret, extra.clone()), None).await;
        assert_error(
            &got,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some(field),
        );
    }
    assert_eq!(front.query_i64("SELECT count(*) FROM invites"), 0);
    let (status, v, _) = call(
        &app,
        &post(&id, &secret, json!({"roles": ["member", "member"]})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    assert_eq!(front.sql_text("SELECT roles FROM invites"), "[\"member\"]");

    // Not a JSON body at all.
    let req = proxied("POST", PATH, AUTH)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("authorization", basic(&id, &secret))
        .body(Body::from("roles=member"))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let (status, h) = (resp.status(), resp.headers().clone());
    let v: Value = serde_json::from_str(&body(resp).await).unwrap();
    assert_error(
        &(status, v, h),
        StatusCode::BAD_REQUEST,
        "invalid_request",
        None,
    );
}

#[tokio::test]
async fn enrol_name_hint_rules() {
    let front = Front::new();
    let (quiet, quiet_secret) = enrolling(&front, "quiet", &["staff"], false);
    let (id, secret) = enrolling(&front, "hinting", &["staff"], true);
    let app = router::build(front.state.clone());
    let got = call(
        &app,
        &post(&quiet, &quiet_secret, json!({"name_hint": "Sam"})),
        None,
    )
    .await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        Some("/name_hint"),
    );
    for bad in [json!(""), json!("x".repeat(65)), json!("Sam\n"), json!(7)] {
        let got = call(&app, &post(&id, &secret, json!({"name_hint": bad})), None).await;
        assert_error(
            &got,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("/name_hint"),
        );
    }
    let hint = "e\u{301}".repeat(64);
    let (status, v, _) = call(&app, &post(&id, &secret, json!({"name_hint": hint})), None).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    assert_eq!(
        front.sql_text("SELECT name_hint FROM invites"),
        "\u{e9}".repeat(64)
    );
}

#[tokio::test]
async fn enrol_ttl_bounds() {
    let front = Front::new();
    let (id, secret) = enrolling(&front, "shop-app", &["staff"], false);
    let app = router::build(front.state.clone());
    for bad in [json!(299), json!(1_209_601), json!("900"), json!(900.5)] {
        let got = call(&app, &post(&id, &secret, json!({"ttl_seconds": bad})), None).await;
        assert_error(
            &got,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("/ttl_seconds"),
        );
    }
    let now = front.clock.now();
    for ttl in [300, 1_209_600] {
        let (status, v, _) =
            call(&app, &post(&id, &secret, json!({"ttl_seconds": ttl})), None).await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
        assert_eq!(v["expires_at"], rfc3339(now + ttl));
    }
}

#[tokio::test]
async fn enrol_per_client_and_live_limits() {
    let front = Front::new();
    set_limits(
        &front,
        Limits {
            enrolments_per_client_per_10min: Some(10),
            ..Limits::default()
        },
    );
    let (id, secret) = enrolling(&front, "busy", &["staff"], false);
    let (calm, calm_secret) = enrolling(&front, "calm", &["staff"], false);
    let app = router::build(front.state.clone());
    for _ in 0..10 {
        let (status, v, _) = call(&app, &post(&id, &secret, json!({})), None).await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
        front.clock.advance(5);
    }
    // The oldest was created 50 s ago: it leaves the window in 550 s.
    let got = call(&app, &post(&id, &secret, json!({})), None).await;
    assert_error(
        &got,
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        None,
    );
    assert_eq!(got.2["retry-after"], "550");
    assert!(front
        .cap
        .lines()
        .iter()
        .any(|l| l["event"] == "throttled" && l["limit"] == "enrolments_per_client_per_10min"));
    let (status, v, _) = call(&app, &post(&calm, &calm_secret, json!({})), None).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    // One second before the oldest leaves the window the client is still refused; then not.
    front.clock.advance(549);
    let got = call(&app, &post(&id, &secret, json!({})), None).await;
    assert_eq!(got.2["retry-after"], "1");
    front.clock.advance(1);
    let (status, v, _) = call(&app, &post(&id, &secret, json!({})), None).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");

    let front = Front::new();
    set_limits(
        &front,
        Limits {
            live_enrolments_per_realm: Some(100),
            ..Limits::default()
        },
    );
    let (id, secret) = enrolling(&front, "busy", &["staff"], false);
    let app = router::build(front.state.clone());
    for _ in 0..100 {
        let (status, v, _) = call(&app, &post(&id, &secret, json!({})), None).await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
    }
    let got = call(&app, &post(&id, &secret, json!({})), None).await;
    assert_error(
        &got,
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        None,
    );
    assert_eq!(got.2["retry-after"], "60");
    assert_eq!(front.query_i64("SELECT count(*) FROM invites"), 100);
    assert!(front
        .cap
        .lines()
        .iter()
        .any(|l| l["event"] == "throttled" && l["limit"] == "live_enrolments_per_realm"));
}

/// One client fills only its share of the realm's live enrolments: the cap split evenly
/// between the enrolling clients. The others keep theirs.
#[tokio::test]
async fn enrol_one_client_fills_only_its_share_of_the_live_cap() {
    let front = Front::new();
    set_limits(
        &front,
        Limits {
            live_enrolments_per_realm: Some(100),
            ..Limits::default()
        },
    );
    let (id, secret) = enrolling(&front, "busy", &["staff"], false);
    let (calm, calm_secret) = enrolling(&front, "calm", &["staff"], false);
    let app = router::build(front.state.clone());
    for _ in 0..50 {
        let (status, v, _) = call(&app, &post(&id, &secret, json!({})), None).await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
    }
    let got = call(&app, &post(&id, &secret, json!({})), None).await;
    assert_error(
        &got,
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        None,
    );
    assert!(front
        .cap
        .lines()
        .iter()
        .any(|l| l["event"] == "enrolment_share_full"
            && l["msg"].as_str().unwrap().contains(&id.to_string())));
    let (status, v, _) = call(&app, &post(&calm, &calm_secret, json!({})), None).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
}

#[tokio::test]
async fn enrol_refusals_it_does_not_write_carry_field() {
    let front = Front::new();
    let app = router::build(front.state.clone());
    let req = proxied("GET", PATH, AUTH).body(Body::empty()).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let (status, h) = (resp.status(), resp.headers().clone());
    let v: Value = serde_json::from_str(&body(resp).await).unwrap();
    assert_error(
        &(status, v, h),
        StatusCode::METHOD_NOT_ALLOWED,
        "invalid_request",
        None,
    );
    let req = proxied("POST", PATH, AUTH)
        .header("content-type", "application/json")
        .header("content-length", 70_000)
        .body(Body::from(vec![b' '; 70_000]))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let (status, h) = (resp.status(), resp.headers().clone());
    let v: Value = serde_json::from_str(&body(resp).await).unwrap();
    assert_error(
        &(status, v, h),
        StatusCode::PAYLOAD_TOO_LARGE,
        "invalid_request",
        None,
    );
}

#[tokio::test]
async fn enrol_default_roles_must_be_active() {
    let front = Front::new();
    with_roles(&front);
    let (id, secret) = enrolling(&front, "shop-app", &["member", "old"], false);
    let app = router::build(front.state.clone());
    let got = call(&app, &post(&id, &secret, json!({})), None).await;
    assert_error(
        &got,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        Some("/roles"),
    );
    assert_eq!(front.query_i64("SELECT count(*) FROM invites"), 0);
}

#[tokio::test]
async fn enrol_unknown_member_echo_is_capped() {
    let front = Front::new();
    let app = router::build(front.state.clone());
    let long_ok = "k".repeat(64);
    let cases = [
        (json!({ long_ok.clone(): 1 }), Some(format!("/{long_ok}"))),
        (json!({ "k".repeat(65): 1 }), None),
        (json!({"a/b~c": 1}), None),
        (json!({"a`b": 1}), None),
        (json!({"a`, expected x": 1}), None),
        (json!({"caf\u{e9}": 1}), None),
    ];
    for (body_v, field) in cases {
        // Unauthenticated: the body is read first.
        let got = call(&app, &body_v, None).await;
        assert_error(
            &got,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            field.as_deref(),
        );
    }
}

#[tokio::test]
async fn with_field_fails_loudly_on_a_body_it_cannot_shape() {
    let (log, cap) = crate::log::Logger::capture();
    let mut resp = axum::response::Response::new(Body::from("not json"));
    *resp.status_mut() = StatusCode::BAD_REQUEST;
    let resp = super::with_field(&log, resp).await;
    let (status, h) = (resp.status(), resp.headers().clone());
    let v: Value = serde_json::from_str(&body(resp).await).unwrap();
    assert_error(
        &(status, v, h),
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        None,
    );
    assert!(cap
        .lines()
        .iter()
        .any(|l| l["event"] == "enrol_refusal_unshaped"));
}

/// An enrolment is created only under the configuration revision the request was checked
/// against: once the store holds a newer one (a rotation committed meanwhile), the request
/// is refused and creates nothing.
#[tokio::test]
async fn enrol_refused_when_the_configuration_moved_on_during_the_request() {
    let front = Front::new();
    with_roles(&front);
    let (id, secret) = enrolling(&front, "shop-app", &["member"], false);
    let app = router::build(front.state.clone());
    let rev = front.config().realm.revision;
    front.sql(&format!("UPDATE config_copy SET revision = {}", rev + 1));
    let (status, v, _) = call(&app, &post(&id, &secret, json!({})), None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(front.query_i64("SELECT COUNT(*) FROM invites"), 0);
}

/// Writes revision `rev + 1` of the configuration, changed by `f`, and commits that revision
/// in the store, as admin does; the request in flight still holds `decided`.
fn commit_next_revision(front: &Front, f: impl FnOnce(&mut nbm_store::RealmConfig)) {
    let mut cfg = (*front.config()).clone();
    cfg.realm.revision += 1;
    f(&mut cfg);
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    front.sql(&format!(
        "UPDATE config_copy SET revision = {}",
        cfg.realm.revision
    ));
}

async fn judged_again(
    front: &Front,
    decided: std::sync::Arc<nbm_store::RealmConfig>,
    client: ClientId,
) -> Result<(), nbm_types::NbmError> {
    let realm = front.realm().await;
    let (path, id) = (realm.store.config_path(), realm.realm_id);
    realm
        .store
        .write(move |tx| super::still_allowed(tx, &decided, &path, &id, client, &[role("member")]))
        .await
}

/// A configuration change that leaves the client and its roles alone (another role added,
/// say) does not refuse an enrolment decided under the revision before it.
#[tokio::test]
async fn enrol_goes_through_a_revision_that_changes_something_else() {
    let front = Front::new();
    with_roles(&front);
    let (id, _) = enrolling(&front, "shop-app", &["member"], false);
    let decided = front.config();
    commit_next_revision(&front, |cfg| {
        cfg.roles.push(RoleEntry {
            name: role("extra"),
            state: RoleState::Active,
            disabled_at: None,
            created_at: 2,
        });
    });
    judged_again(&front, decided, id).await.unwrap();
}

/// A change to the client's enrolment, or to a role it names, still refuses it for a retry.
#[tokio::test]
async fn enrol_refused_when_the_revision_changes_its_client_or_roles() {
    let front = Front::new();
    with_roles(&front);
    let (id, _) = enrolling(&front, "shop-app", &["member"], false);
    let decided = front.config();
    commit_next_revision(&front, |cfg| {
        let r = cfg
            .roles
            .iter_mut()
            .find(|r| r.name == role("member"))
            .unwrap();
        r.state = RoleState::Disabled;
    });
    let err = judged_again(&front, decided.clone(), id).await.unwrap_err();
    assert_eq!(err.code, nbm_types::ErrorCode::RealmNotReady);
    commit_next_revision(&front, |cfg| {
        let c = cfg.clients.iter_mut().find(|c| c.client_id == id).unwrap();
        c.enrolment = None;
    });
    let err = judged_again(&front, decided, id).await.unwrap_err();
    assert_eq!(err.code, nbm_types::ErrorCode::RealmNotReady);
}

/// A commit that changes the client without a new revision (a secret rotation) still refuses
/// an enrolment decided before it, for a retry under the new secret.
#[tokio::test]
async fn enrol_refused_when_its_client_secret_rotated_at_the_same_revision() {
    let front = Front::new();
    with_roles(&front);
    let (id, _) = enrolling(&front, "shop-app", &["member"], false);
    let decided = front.config();
    edit(&front, |cfg| {
        let c = cfg.clients.iter_mut().find(|c| c.client_id == id).unwrap();
        c.prev_secret_hash = None;
        c.secret_hash = Some(nbm_types::Sha256Hex::from_bytes(
            &Sha256::digest(b"new").into(),
        ));
        c.secrets_invalidated = true;
    });
    assert_eq!(front.config().realm.revision, decided.realm.revision);
    let err = judged_again(&front, decided, id).await.unwrap_err();
    assert_eq!(err.code, nbm_types::ErrorCode::RealmNotReady);
    // Under the configuration in force it goes through.
    judged_again(&front, front.config(), id).await.unwrap();
}
