#![allow(
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]
//! R35: a data-only rollback after any journaled revocation is detected. A raw copy of the
//! store is taken, one revocation is made, and the box is stopped as boxmunge stops it
//! (`front` first, then `admin` by SIGTERM, whose final flush journals what `front` staged).
//! The journal then holds the revocation and the witness head moved past the copy, so the
//! copy put back is `awaiting_finalise` at `admin`, `front` and the gate. Putting the live
//! files back brings the realm back `ready` with the revocation still in force.
mod support;
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::Harness;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use support::admin_page::{admin_browser, admin_write};
use support::browser::{invite, Browser, SITE};
use support::oidc::{
    assert_error, authorize_path, code, exchange, grant, realm_with_routes, refresh, revoke,
    userinfo, App,
};
use support::restore::{
    assert_awaiting, assert_paused, put_store, raw_copy, save_store, signin_page, start_all,
    stop_all, ALL,
};

const REALM: &str = "acme";
const ANN: &str = "192.0.2.85";
const ADA: &str = "192.0.2.86";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Revocation {
    SignOut,
    SignOutEverywhere,
    FamilyRevoke,
    AccessTokenRevoke,
    InviteVoid,
    SecretRotation,
    KeyRotation,
}

impl Revocation {
    /// The journal event of the revocation (spec §4.2).
    fn event(self) -> &'static str {
        match self {
            Self::SignOut => "session.ended",
            Self::SignOutEverywhere => "signout.everywhere",
            Self::FamilyRevoke => "family.revoked",
            Self::AccessTokenRevoke => "jti.denied",
            Self::InviteVoid => "invite.voided",
            Self::SecretRotation => "client.secret_rotated",
            Self::KeyRotation => "keys.rotated",
        }
    }

    fn origin(self) -> &'static str {
        match self {
            Self::SecretRotation | Self::KeyRotation => "admin",
            _ => "front",
        }
    }

    fn needs_admin(self) -> bool {
        matches!(self, Self::SignOutEverywhere | Self::InviteVoid)
    }
}

/// What the case holds before the raw copy.
struct Prep {
    app: App,
    id: String,
    ann: BTreeMap<String, String>,
    ada: BTreeMap<String, String>,
    user_id: String,
    rt: String,
    at: String,
    /// `(invite_id, url)` for `InviteVoid`.
    invite: Option<(String, String)>,
}

fn prepare(h: &Harness, kind: Revocation) -> Prep {
    let app = realm_with_routes(
        h,
        REALM,
        json!([{"host": SITE, "route_id": "web", "roles": []}]),
    );
    let id = h.admin("realm.status", json!({"realm": REALM}))["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut ann = Browser::new(h, ANN);
    let (status, v) = ann.enrol(&invite(h, REALM), &mut TestAuthenticator::new(), "Ann");
    assert_eq!(status, 200, "{v}");
    let g = grant(h, &mut ann, &app);
    ann.note_cookies();
    let user_id = h.admin("member.list", json!({"realm": REALM}))["members"][0]["user_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ada = if kind.needs_admin() {
        let a = admin_browser(h, REALM, ADA, &mut TestAuthenticator::new());
        a.note_cookies();
        a.jar
    } else {
        BTreeMap::new()
    };
    let invite = (kind == Revocation::InviteVoid).then(|| {
        let r = h.admin(
            "invite.create",
            json!({"realm": REALM, "roles": ["member"], "name_hint": "Pat"}),
        );
        let url = r["url"].as_str().unwrap().to_owned();
        h.note_secret(&url);
        h.note_secret(&Browser::invite_parts(&url).1);
        (r["invite_id"].as_str().unwrap().to_owned(), url)
    });
    let tok = |n: &str| g[n].as_str().unwrap().to_owned();
    Prep {
        rt: tok("refresh_token"),
        at: tok("access_token"),
        app,
        id,
        ann: ann.jar,
        ada,
        user_id,
        invite,
    }
}

fn ok(r: (u16, Value), what: &str) {
    assert_eq!(r.0, 200, "{what}: {}", r.1);
}

/// Makes exactly the revocation `kind`, the way a member, realm admin or operator does.
fn revoke_it(h: &Harness, kind: Revocation, p: &Prep) {
    let mut ada = Browser::with_jar(h, ADA, p.ada.clone());
    match kind {
        Revocation::SignOut => {
            let mut ann = Browser::with_jar(h, ANN, p.ann.clone());
            ok(ann.account_action(REALM, "sign-out", json!({})), "sign-out");
        }
        Revocation::SignOutEverywhere => {
            let args = json!({"user_id": p.user_id});
            ok(
                admin_write(&mut ada, REALM, "members/sign-out-everywhere", args),
                "everywhere",
            );
        }
        Revocation::FamilyRevoke => {
            assert_eq!(revoke(h, REALM, &p.app, &p.rt, None).status, 200);
        }
        Revocation::AccessTokenRevoke => {
            let r = revoke(h, REALM, &p.app, &p.at, Some("access_token"));
            assert_eq!(r.status, 200);
        }
        Revocation::InviteVoid => {
            let args = json!({"invite_id": p.invite.as_ref().unwrap().0});
            ok(
                admin_write(&mut ada, REALM, "invites/revoke", args),
                "invite void",
            );
        }
        Revocation::SecretRotation => {
            let args = json!({"realm": REALM, "label": "shop", "revoke_previous": true});
            let r = h.admin("client.rotate", args);
            h.note_secret(r["client_secret"].as_str().unwrap());
        }
        Revocation::KeyRotation => {
            h.admin(
                "keys.rotate",
                json!({"realm": REALM, "retire_previous_now": true}),
            );
        }
    }
    ada.note_cookies();
}

/// The revocation `kind` is still in force.
fn assert_in_force(h: &Harness, kind: Revocation, p: &Prep) {
    let mut ann = Browser::with_jar(h, ANN, p.ann.clone());
    match kind {
        Revocation::SignOut | Revocation::SignOutEverywhere => {
            assert!(signin_page(&ann.follow(&authorize_path(&p.app))));
        }
        Revocation::FamilyRevoke => {
            assert_error(&refresh(h, REALM, &p.app, &p.rt), 400, "invalid_grant");
        }
        Revocation::AccessTokenRevoke | Revocation::KeyRotation => {
            let r = userinfo(h, REALM, Some(&p.at));
            assert_eq!(r.status, 401, "{}", r.text());
            let challenge = r.header("www-authenticate").expect("a challenge");
            assert!(
                challenge.ends_with("error=\"invalid_token\""),
                "{challenge}"
            );
        }
        Revocation::InviteVoid => {
            let url = &p.invite.as_ref().unwrap().1;
            let mut late = Browser::new(h, "192.0.2.87");
            let refused = late.start_enrol(url, &mut TestAuthenticator::new(), "Pat");
            let (status, v) = refused.err().expect("a voided invite started a ceremony");
            assert_eq!(
                (status, &v["error"]["code"]),
                (400, &json!("invite_invalid")),
                "{v}"
            );
            late.note_cookies();
        }
        Revocation::SecretRotation => {
            let fresh = code(&mut ann, &p.app);
            assert_error(&exchange(h, &p.app, &fresh), 401, "invalid_client");
        }
    }
    ann.note_cookies();
}

fn journal_lines(h: &Harness, id: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(h.lib(&format!("journal/{id}.jsonl"))).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn witness_seq(h: &Harness, id: &str) -> u64 {
    let text = std::fs::read_to_string(h.lib(&format!("witness/{id}.head"))).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    v["seq"].as_u64().unwrap()
}

/// The rollback scenario's steps 1–6 for `kind`.
fn rollback_case(kind: Revocation) {
    let mut h = Harness::start(support::BIN, &ALL);
    let p = prepare(&h, kind);
    support::wait_flushed(&h);
    let (lines_before, seq_before) = (journal_lines(&h, &p.id).len(), witness_seq(&h, &p.id));
    let raw = raw_copy(&mut h, &p.id, "raw");

    revoke_it(&h, kind, &p);
    // No wait for the flush: the stop's SIGTERM flushes what `front` staged.
    stop_all(&mut h);
    let lines = journal_lines(&h, &p.id);
    let new = &lines[lines_before..];
    assert!(
        new.iter()
            .any(|l| l["event"] == kind.event() && l["origin"] == kind.origin()),
        "{kind:?}: no {} from {} in {new:#?}",
        kind.event(),
        kind.origin()
    );
    assert!(
        witness_seq(&h, &p.id) > seq_before,
        "{kind:?}: the witness head moved"
    );

    let live = save_store(&h, &p.id, "live");
    put_store(&h, &p.id, &raw);
    start_all(&mut h);
    assert_awaiting(&h, REALM);
    assert_paused(&Browser::new(&h, "192.0.2.88").gate_check("web", "/docs", true));

    stop_all(&mut h);
    put_store(&h, &p.id, &live);
    start_all(&mut h);
    let s = h.admin("realm.status", json!({"realm": REALM}));
    assert_eq!(s["state"], "ready", "{kind:?}: {s}");
    assert_in_force(&h, kind, &p);
    assert!(h.scan_all().is_empty(), "{kind:?}: {:?}", h.scan_all());
}

#[test]
fn r35_sign_out_rollback_detected() {
    rollback_case(Revocation::SignOut);
}

#[test]
fn r35_sign_out_everywhere_rollback_detected() {
    rollback_case(Revocation::SignOutEverywhere);
}

#[test]
fn r35_family_revoke_rollback_detected() {
    rollback_case(Revocation::FamilyRevoke);
}

#[test]
fn r35_access_token_revoke_rollback_detected() {
    rollback_case(Revocation::AccessTokenRevoke);
}

#[test]
fn r35_invite_void_rollback_detected() {
    rollback_case(Revocation::InviteVoid);
}

#[test]
fn r35_secret_rotation_rollback_detected() {
    rollback_case(Revocation::SecretRotation);
}

#[test]
fn r35_key_rotation_rollback_detected() {
    rollback_case(Revocation::KeyRotation);
}
