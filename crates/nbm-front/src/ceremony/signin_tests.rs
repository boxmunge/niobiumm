#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::harness::{enrol_member, Browser, Front};
use crate::cookies::{TxnPayload, TxnPurpose};
use crate::pages::msg::Msg;
use crate::session::cookie;
use axum::http::{HeaderMap, StatusCode};
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_types::Clock;
use serde_json::{json, Value};

const ORIGIN: &str = "https://auth.example.com";
const AUTHZ: &str = "__Host-nbm-authz-shop";

/// What a browser holds after loading the sign-in page.
struct Page {
    html: String,
    start: String,
    finish: String,
    txn: Option<String>,
}

fn attr(html: &str, name: &str) -> Option<String> {
    Some(
        html.split(&format!("{name}=\""))
            .nth(1)?
            .split('"')
            .next()?
            .to_owned(),
    )
}

async fn load(b: &mut Browser) -> Page {
    let (status, html, _) = b.get("/r/shop/sign-in").await;
    assert_eq!(status, StatusCode::OK, "{html}");
    Page {
        start: attr(&html, "data-start-token").unwrap(),
        finish: attr(&html, "data-finish-token").unwrap(),
        // An empty `data-txn` means the sign-in continues no authorization.
        txn: attr(&html, "data-txn").filter(|t| !t.is_empty()),
        html,
    }
}

async fn start(b: &mut Browser, p: &Page) -> Value {
    let (status, v, _) = b
        .post_json("/r/shop/sign-in/start", json!({"form_token": p.start}))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v
}

async fn finish(
    b: &mut Browser,
    p: &Page,
    ceremony: &Value,
    credential: Value,
    txn: Option<&str>,
) -> (StatusCode, Value, HeaderMap) {
    b.post_json(
        "/r/shop/sign-in/finish",
        json!({"form_token": p.finish, "ceremony": ceremony, "credential": credential,
               "txn": txn}),
    )
    .await
}

/// Load, start and finish one sign-in, passing the page's own `data-txn` along.
async fn sign_in(
    b: &mut Browser,
    auth: &mut TestAuthenticator,
    knobs: &Knobs,
) -> (StatusCode, Value, HeaderMap) {
    let p = load(b).await;
    let v = start(b, &p).await;
    let cred = auth.authenticate(&v["options"], ORIGIN, knobs);
    finish(b, &p, &v["ceremony"], cred, p.txn.as_deref()).await
}

fn count(front: &Front, table: &str) -> i64 {
    front.query_i64(&format!("SELECT COUNT(*) FROM {table}"))
}

fn audit(front: &Front) -> Vec<String> {
    let c = nbm_testkit::raw_store(front.store_path()).unwrap();
    let mut s = c.prepare("SELECT event FROM audit ORDER BY seq").unwrap();
    let rows = s.query_map([], |r| r.get(0)).unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

/// An authz transaction cookie value for this realm with id `id`.
fn authz(front: &Front, id: &str) -> String {
    authz_for(front, id, 600)
}

fn authz_for(front: &Front, id: &str, lifetime: i64) -> String {
    let now = front.clock.now();
    let payload = TxnPayload {
        purpose: TxnPurpose::Authz,
        realm_id: front.env.id,
        host: front.env.config.realm.auth_host.clone(),
        id: id.to_owned(),
        created_at: now,
        expires_at: now + lifetime,
        // A pending authorization without an enrolment.
        data: json!({"c": "cl_01jf0000000000000000000000", "u": "https://app.example.com/cb",
                     "sp": false, "so": false, "x": "x", "f": false}),
    };
    front.state.mac().seal(TxnPurpose::Authz, &payload).unwrap()
}

const TXN_A: &str = "AAAAAAAAAAAAAAAAAAAAAA";
const TXN_B: &str = "BBBBBBBBBBBBBBBBBBBBBB";

/// The `reason` of the newest `signin.failed` audit record.
fn reason(front: &Front) -> String {
    let c = nbm_testkit::raw_store(front.store_path()).unwrap();
    let details: String = c
        .query_row(
            "SELECT details FROM audit WHERE event = 'signin.failed' ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let v: Value = serde_json::from_str(&details).unwrap();
    v["reason"].as_str().unwrap().to_owned()
}

fn failed(v: &Value) {
    assert_eq!(v["error"]["code"], "passkey_failed", "{v}");
}

/// A realm with one enrolled member and the authenticator that holds their passkey.
async fn member(knobs: &Knobs) -> (Front, TestAuthenticator, String) {
    let front = Front::new();
    let mut auth = TestAuthenticator::new();
    let id = enrol_member(&front, &mut auth, 1, knobs).await;
    (front, auth, id)
}

#[tokio::test]
async fn page_offers_conditional_ui_and_the_button() {
    let front = Front::new();
    let mut b = front.browser();
    let p = load(&mut b).await;
    assert!(
        p.html.contains("autocomplete=\"username webauthn\""),
        "{}",
        p.html
    );
    assert!(p.html.contains("data-mode=\"sign-in\""));
    assert!(p.txn.is_none());
    assert!(b.jar.contains_key("__Host-nbm-pre"));
    let v = start(&mut b, &p).await;
    assert_eq!(v["options"]["mediation"], "conditional");
    assert_eq!(v["options"]["publicKey"]["userVerification"], "required");
    assert!(v["options"]["publicKey"]["allowCredentials"]
        .as_array()
        .is_none_or(Vec::is_empty));
}

#[tokio::test]
async fn sign_in_creates_session_and_continues_authz() {
    let (front, mut auth, id) = member(&Knobs::default()).await;
    auth.set_counter(&id, 4);
    let mut b = front.browser();
    b.set_cookie(AUTHZ, &authz(&front, TXN_A));
    let p = load(&mut b).await;
    assert_eq!(p.txn.as_deref(), Some(TXN_A));
    let v = start(&mut b, &p).await;
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let (status, body, headers) = finish(&mut b, &p, &v["ceremony"], cred, Some(TXN_A)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"next": "/r/shop/authorize/continue"}));
    // The enrolment's session plus this one.
    assert_eq!(count(&front, "sessions"), 2);
    assert_eq!(
        front.query_i64(
            "SELECT COUNT(*) FROM credentials WHERE last_used_at IS NOT NULL AND counter = 5"
        ),
        1
    );
    assert_eq!(count(&front, "ceremonies"), 0);
    assert_eq!(audit(&front).last().unwrap(), "signin.succeeded");
    let set = headers.get("set-cookie").unwrap().to_str().unwrap();
    assert!(set.starts_with("__Host-nbm-s-shop="), "{set}");
    assert!(
        set.contains("; Secure; HttpOnly; SameSite=Lax; Path=/"),
        "{set}"
    );
    assert_eq!(headers.get_all("set-cookie").iter().count(), 1);
}

#[tokio::test]
async fn sign_in_without_txn_goes_to_account() {
    let (front, mut auth, _) = member(&Knobs::default()).await;
    let mut b = front.browser();
    let (status, body, headers) = sign_in(&mut b, &mut auth, &Knobs::default()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"next": "/r/shop/account"}));
    assert!(headers.get("set-cookie").is_some());
}

async fn sign_in_amr(be: bool) -> (i64, i64) {
    let knobs = Knobs {
        be,
        ..Knobs::default()
    };
    let (front, mut auth, _) = member(&knobs).await;
    let mut b = front.browser();
    let (status, body, _) = sign_in(&mut b, &mut auth, &knobs).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let n = |amr: &str| {
        front.query_i64(&format!(
            "SELECT COUNT(*) FROM sessions WHERE amr = '{amr}'"
        ))
    };
    (n(r#"["hwk","user"]"#), n(r#"["swk","user"]"#))
}

/// `["swk","user"]` when the credential is backup-eligible (a synced passkey).
#[tokio::test]
async fn synced_passkey_sign_in_gets_swk_amr() {
    assert_eq!(sign_in_amr(true).await, (0, 2));
}

/// `["hwk","user"]` when the credential is not backup-eligible.
#[tokio::test]
async fn device_bound_passkey_sign_in_gets_hwk_amr() {
    assert_eq!(sign_in_amr(false).await, (2, 0));
}

#[tokio::test]
async fn replaced_txn_says_replaced_session_stands() {
    let (front, mut auth, _) = member(&Knobs::default()).await;
    let mut b = front.browser();
    b.set_cookie(AUTHZ, &authz(&front, TXN_A));
    let p = load(&mut b).await;
    let v = start(&mut b, &p).await;
    // Another tab starts a newer authorization.
    b.set_cookie(AUTHZ, &authz(&front, TXN_B));
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let (status, body, headers) = finish(&mut b, &p, &v["ceremony"], cred, p.txn.as_deref()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "signin_replaced");
    assert_eq!(
        body["error"]["message"],
        Msg::SignInReplaced.text().unwrap()
    );
    assert_eq!(count(&front, "sessions"), 2);
    assert!(headers.get("set-cookie").is_some());
}

#[tokio::test]
async fn missing_authz_cookie_says_stale() {
    let (front, mut auth, _) = member(&Knobs::default()).await;
    let mut b = front.browser();
    b.set_cookie(AUTHZ, &authz(&front, TXN_A));
    let p = load(&mut b).await;
    let v = start(&mut b, &p).await;
    b.jar.remove(AUTHZ);
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let (status, body, headers) = finish(&mut b, &p, &v["ceremony"], cred, p.txn.as_deref()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "signin_stale");
    assert_eq!(body["error"]["message"], Msg::SigninStale.text().unwrap());
    assert_eq!(count(&front, "sessions"), 2);
    assert!(headers.get("set-cookie").is_some());
}

#[tokio::test]
async fn counter_regression_refuses_and_flags() {
    let (front, mut auth, id) = member(&Knobs::default()).await;
    auth.set_counter(&id, 4);
    let mut b = front.browser();
    let (status, body, _) = sign_in(&mut b, &mut auth, &Knobs::default()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    auth.set_counter(&id, 1);
    let sessions = count(&front, "sessions");
    let mut b2 = front.browser();
    let (status, body, _) = sign_in(&mut b2, &mut auth, &Knobs::default()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    failed(&body);
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM credentials WHERE flagged_counter_regression = 1"),
        1
    );
    assert_eq!(count(&front, "sessions"), sessions);
    let events = audit(&front);
    assert!(
        events.contains(&"credential.counter_regression".to_owned()),
        "{events:?}"
    );
    assert!(events.contains(&"signin.failed".to_owned()));
    // It looks like any other failure from outside.
    let mut b3 = front.browser();
    let p = load(&mut b3).await;
    let v = start(&mut b3, &p).await;
    front.sql("DELETE FROM credentials");
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let (_, unknown, _) = finish(&mut b3, &p, &v["ceremony"], cred, None).await;
    assert_eq!(unknown, body);
}

#[tokio::test]
async fn uv_missing_refused() {
    let (front, mut auth, _) = member(&Knobs::default()).await;
    let mut b = front.browser();
    let knobs = Knobs {
        uv: false,
        ..Knobs::default()
    };
    let (status, body, headers) = sign_in(&mut b, &mut auth, &knobs).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    failed(&body);
    assert_eq!(count(&front, "sessions"), 1);
    assert_eq!(count(&front, "ceremonies"), 0);
    assert!(headers.get("set-cookie").is_none());
    assert_eq!(audit(&front).last().unwrap(), "signin.failed");
    let c = nbm_testkit::raw_store(front.store_path()).unwrap();
    let details: String = c
        .query_row(
            "SELECT details FROM audit WHERE event = 'signin.failed'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&details).unwrap(),
        json!({"reason": "UserNotVerified"})
    );
}

#[tokio::test]
async fn r13_ceremony_bound_to_browser() {
    let (front, mut auth, _) = member(&Knobs::default()).await;
    let mut a = front.browser();
    let pa = load(&mut a).await;
    let v = start(&mut a, &pa).await;
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let mut other = front.browser();
    let pb = load(&mut other).await;
    let (status, body, _) = finish(&mut other, &pb, &v["ceremony"], cred.clone(), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    failed(&body);
    assert_eq!(count(&front, "ceremonies"), 1);
    let (status, body, _) = finish(&mut a, &pa, &v["ceremony"], cred, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn r13_handle_from_other_realm_not_found() {
    // The target realm has a member of its own; the credential presented belongs to another.
    let (front, _own, _) = member(&Knobs::default()).await;
    let elsewhere = Front::new();
    let mut auth = TestAuthenticator::new();
    enrol_member(&elsewhere, &mut auth, 2, &Knobs::default()).await;
    let mut b = front.browser();
    let (status, body, headers) = sign_in(&mut b, &mut auth, &Knobs::default()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    failed(&body);
    assert!(headers.get("set-cookie").is_none());
    assert_eq!(count(&front, "sessions"), 1);
    // The answer named no member of this realm: logged, never recorded.
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM audit WHERE event = 'signin.failed'"),
        0
    );
    assert!(front
        .cap
        .lines()
        .iter()
        .any(|l| l["event"] == "ceremony_failed"
            && l["msg"]
                .as_str()
                .unwrap()
                .ends_with("unknown_credential (no audit record: no_member)")));
}

/// The raw answer to a finish: status, body text, content type and length.
type Raw = (StatusCode, String, Option<String>, Option<String>);

async fn finish_raw(b: &mut Browser, p: &Page, ceremony: &Value, credential: Value) -> (Raw, bool) {
    let (status, text, headers) = b
        .post_text(
            "/r/shop/sign-in/finish",
            json!({"form_token": p.finish, "ceremony": ceremony, "credential": credential,
                   "txn": null}),
        )
        .await;
    let h = |n: &str| headers.get(n).map(|v| v.to_str().unwrap().to_owned());
    let cookie = headers.get("set-cookie").is_some();
    (
        (status, text, h("content-type"), h("content-length")),
        cookie,
    )
}

#[tokio::test]
async fn r30_failures_byte_identical() {
    // A credential deleted after its sign-in began, a disabled member, a credential from
    // another realm, and a passkey used without user verification.
    let (a, mut auth_a, _) = member(&Knobs::default()).await;
    let mut b = a.browser();
    let p = load(&mut b).await;
    let v = start(&mut b, &p).await;
    a.sql("DELETE FROM credentials");
    let cred = auth_a.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let unknown = finish_raw(&mut b, &p, &v["ceremony"], cred).await;

    let (c, mut auth_c, _) = member(&Knobs::default()).await;
    let mut b = c.browser();
    let p = load(&mut b).await;
    let v = start(&mut b, &p).await;
    c.sql("UPDATE users SET state = 'disabled'");
    let cred = auth_c.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let disabled = finish_raw(&mut b, &p, &v["ceremony"], cred).await;

    let (target, _own, _) = member(&Knobs::default()).await;
    let elsewhere = Front::new();
    let mut auth_e = TestAuthenticator::new();
    enrol_member(&elsewhere, &mut auth_e, 3, &Knobs::default()).await;
    let mut b = target.browser();
    let p = load(&mut b).await;
    let v = start(&mut b, &p).await;
    let cred = auth_e.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let foreign = finish_raw(&mut b, &p, &v["ceremony"], cred).await;

    let (d, mut auth_d, _) = member(&Knobs::default()).await;
    let mut b = d.browser();
    let p = load(&mut b).await;
    let v = start(&mut b, &p).await;
    let no_uv = Knobs {
        uv: false,
        ..Knobs::default()
    };
    let cred = auth_d.authenticate(&v["options"], ORIGIN, &no_uv);
    let unverified = finish_raw(&mut b, &p, &v["ceremony"], cred).await;

    for (raw, cookie) in [&unknown, &disabled, &foreign, &unverified] {
        assert_eq!(raw.0, StatusCode::BAD_REQUEST);
        assert_eq!(raw.2.as_deref(), Some("application/json"));
        assert!(!cookie);
        failed(&serde_json::from_str(&raw.1).unwrap());
        assert_eq!(raw, &unknown.0);
    }
    let name = &a.env.config.realm.display_name;
    let body: Value = serde_json::from_str(&unknown.0 .1).unwrap();
    assert_eq!(
        body["error"]["message"],
        Msg::SignInFailed.fill(&[("realm", name)]).unwrap()
    );
}

#[tokio::test]
async fn stale_session_cookie_does_not_break_sign_in() {
    let (front, mut auth, _) = member(&Knobs::default()).await;
    let mut b = front.browser();
    b.set_cookie("__Host-nbm-s-shop", &cookie::new_secret().unwrap());
    let before = front.query_i64("SELECT COUNT(*) FROM sessions WHERE ended_at IS NOT NULL");
    let (status, body, _) = sign_in(&mut b, &mut auth, &Knobs::default()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM sessions WHERE ended_at IS NOT NULL"),
        before
    );
    assert_eq!(count(&front, "sessions"), 2);
}

#[tokio::test]
async fn a_new_sign_in_supersedes_the_live_session() {
    let (front, mut auth, _) = member(&Knobs::default()).await;
    let mut b = front.browser();
    assert_eq!(
        sign_in(&mut b, &mut auth, &Knobs::default()).await.0,
        StatusCode::OK
    );
    assert_eq!(
        sign_in(&mut b, &mut auth, &Knobs::default()).await.0,
        StatusCode::OK
    );
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM sessions WHERE end_reason = 'superseded'"),
        1
    );
    assert_eq!(
        front.query_i64(
            "SELECT COUNT(*) FROM audit WHERE event = 'session.ended' \
             AND details LIKE '%\"reason\":\"superseded\"%'"
        ),
        1
    );
    let c = nbm_testkit::raw_store(front.store_path()).unwrap();
    let mut s = c
        .prepare("SELECT event_json FROM journal_outbox ORDER BY staging_id")
        .unwrap();
    let events: Vec<String> = s
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| {
            let v: Value = serde_json::from_slice(&r.unwrap()).unwrap();
            v["event"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(events.last().unwrap(), "session.ended", "{events:?}");
}

/// The superseded session's `session.ended` is about its own user alone: a different member
/// signing in on the same browser appears nowhere in it.
#[tokio::test]
async fn superseded_session_event_names_only_its_own_user() {
    let front = Front::new();
    let (mut ax, mut ay) = (TestAuthenticator::new(), TestAuthenticator::new());
    enrol_member(&front, &mut ax, 1, &Knobs::default()).await;
    enrol_member(&front, &mut ay, 2, &Knobs::default()).await;
    let c = nbm_testkit::raw_store(front.store_path()).unwrap();
    let ids: Vec<String> = c
        .prepare("SELECT user_id FROM users ORDER BY rowid")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let (x, y) = (&ids[0], &ids[1]);
    let mut b = front.browser();
    assert_eq!(
        sign_in(&mut b, &mut ax, &Knobs::default()).await.0,
        StatusCode::OK
    );
    let staged_before = front.query_i64("SELECT COUNT(*) FROM journal_outbox");
    assert_eq!(
        sign_in(&mut b, &mut ay, &Knobs::default()).await.0,
        StatusCode::OK
    );
    let ended: Vec<Value> = c
        .prepare("SELECT event_json FROM journal_outbox WHERE staging_id > ?1 ORDER BY staging_id")
        .unwrap()
        .query_map([staged_before], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| serde_json::from_slice::<Value>(&r.unwrap()).unwrap())
        .filter(|v| v["event"] == "session.ended")
        .collect();
    assert_eq!(ended.len(), 1, "{ended:?}");
    let e = &ended[0];
    assert_eq!(e["subject"]["user_id"], json!(x), "{e}");
    assert_eq!(e["claimed_actor"], json!({"kind": "user", "id": x}), "{e}");
    assert!(!e.to_string().contains(y.as_str()), "{e}");
}

/// While admin's removal of the member is recorded and not finished, their sign-in is
/// refused (`removal_pending`) and opens no session; a record that can't be read answers
/// `503` before any passkey is checked.
#[tokio::test]
async fn sign_in_refused_while_the_members_removal_is_pending() {
    use crate::admin_busy::put_record;
    let (front, mut auth, _) = member(&Knobs::default()).await;
    let realm = front.realm().await;
    let user = front.sql_text("SELECT user_id FROM users");
    let mut b = front.browser();
    let p = load(&mut b).await;
    let v = start(&mut b, &p).await;
    put_record(&realm, Some(("member.disable", json!({"user_id": user}))));
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let (status, body, headers) = finish(&mut b, &p, &v["ceremony"], cred, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    failed(&body);
    assert!(headers.get("set-cookie").is_none());
    assert_eq!(count(&front, "sessions"), 1);
    assert_eq!(reason(&front), "removal_pending");
    put_record(&realm, None);
    let v = start(&mut b, &p).await;
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let (status, _, _) = finish(&mut b, &p, &v["ceremony"], cred, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn disabled_between_start_and_finish_sign_in_refused() {
    let (front, mut auth, _) = member(&Knobs::default()).await;
    let mut b = front.browser();
    let p = load(&mut b).await;
    let v = start(&mut b, &p).await;
    front.sql("UPDATE users SET state = 'disabled'");
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let (status, body, headers) = finish(&mut b, &p, &v["ceremony"], cred, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    failed(&body);
    assert!(headers.get("set-cookie").is_none());
    assert_eq!(count(&front, "sessions"), 1);
    assert_eq!(reason(&front), "user_inactive");
    // The refusal consumed the ceremony and counted one failure, and took one record from
    // the named member's budget.
    assert_eq!(count(&front, "ceremonies"), 0);
    assert_eq!(count(&front, "rate_buckets"), 2);
    assert_eq!(front.query_i64("SELECT SUM(count) FROM rate_buckets"), 2);
    // The attempt only claimed to be the member: they are its target, not its actor.
    assert_eq!(
        front.query_i64(
            "SELECT COUNT(*) FROM audit WHERE event = 'signin.failed' \
             AND actor_kind = 'user' AND actor_id IS NULL AND target IS NOT NULL"
        ),
        1
    );
}

#[tokio::test]
async fn expired_authz_cookie_says_stale() {
    let (front, mut auth, _) = member(&Knobs::default()).await;
    let mut b = front.browser();
    b.set_cookie(AUTHZ, &authz_for(&front, TXN_A, 30));
    let p = load(&mut b).await;
    assert_eq!(p.txn.as_deref(), Some(TXN_A));
    let v = start(&mut b, &p).await;
    front.clock.advance(60);
    // The cookie is still sent, but past its expiry it is no transaction.
    let cred = auth.authenticate(&v["options"], ORIGIN, &Knobs::default());
    let (status, body, _) = finish(&mut b, &p, &v["ceremony"], cred, p.txn.as_deref()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "signin_stale");
    assert_eq!(count(&front, "sessions"), 2);
}

#[tokio::test]
async fn synced_passkey_at_zero_signs_in_twice() {
    let (front, mut auth, _) = member(&Knobs::default()).await;
    let synced = Knobs {
        fixed_counter: Some(0),
        ..Knobs::default()
    };
    for _ in 0..2 {
        let mut b = front.browser();
        let (status, body, _) = sign_in(&mut b, &mut auth, &synced).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(
        front.query_i64(
            "SELECT COUNT(*) FROM credentials WHERE counter = 0 AND last_used_at IS NOT NULL"
        ),
        1
    );
    assert_eq!(
        front.query_i64("SELECT COUNT(*) FROM credentials WHERE flagged_counter_regression = 1"),
        0
    );
}
