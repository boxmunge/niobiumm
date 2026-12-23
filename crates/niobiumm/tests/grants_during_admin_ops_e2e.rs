#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! Grants (invite redeems) and sign-ins run without pause while ordinary admin ops run on the
//! same realm: an op's intent record exists only for moments, and front waits those out
//! rather than refusing.
mod support;
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::seed::member_sql;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use support::browser::{invite, Browser};
use support::oidc::realm;
use support::*;

const SLUG: &str = "shop";
const REDEEMS: usize = 24;

fn display_spec(n: u64) -> Value {
    let mut shop = client("shop", "shop.example.com", &["member"], json!([]));
    shop["post_logout_redirect_uris"] = json!([support::oidc::SIGNED_OUT]);
    json!({"auth_host": "auth.example.com", "display_name": format!("shop {n}"),
           "roles": ["member"], "clients": [shop]})
}

#[test]
fn grants_and_sign_ins_are_never_refused_during_ordinary_admin_ops() {
    let h = Harness::start(BIN, &[Role::Signer, Role::Admin, Role::Front]);
    realm(&h, SLUG);
    let id = h.admin("health", json!({}))["realms"][0]["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    sql(&h, &id, &member_sql(USER, "Una", false, 1, 3));
    let invites: Vec<String> = (0..REDEEMS).map(|_| invite(&h, SLUG)).collect();
    let mut member = Browser::new(&h, "192.0.2.60");
    let mut member_auth = TestAuthenticator::new();
    let (status, v) = member.enrol(&invite(&h, SLUG), &mut member_auth, "Mo");
    assert_eq!(status, 200, "{v}");
    let done = AtomicBool::new(false);

    let (redeems, sign_ins, ops) = std::thread::scope(|s| {
        let redeemer = s.spawn(|| {
            let mut failures = Vec::new();
            for (i, url) in invites.iter().enumerate() {
                let mut b = Browser::new(&h, &format!("192.0.2.{}", 70 + i));
                let (status, v) = b.enrol(url, &mut TestAuthenticator::new(), "Cy");
                if status != 200 {
                    failures.push(v);
                }
            }
            done.store(true, Ordering::SeqCst);
            failures
        });
        let signer_in = s.spawn(|| {
            let mut failures = Vec::new();
            while !done.load(Ordering::SeqCst) {
                let (status, v) = member.sign_in(SLUG, &mut member_auth);
                if status != 200 {
                    failures.push(v);
                }
            }
            failures
        });
        let who = json!({"realm": SLUG, "user_id": USER});
        let mut ops = 0_u64;
        while !done.load(Ordering::SeqCst) {
            h.admin("member.disable", who.clone());
            h.admin("member.enable", who.clone());
            let rev = h.admin("realm.status", json!({"realm": SLUG}))["revision"]
                .as_u64()
                .unwrap();
            h.admin(
                "realm.apply",
                apply_args(SLUG, rev, display_spec(ops), None),
            );
            h.admin("invite.create", json!({"realm": SLUG, "roles": ["member"]}));
            ops += 4;
        }
        (redeemer.join().unwrap(), signer_in.join().unwrap(), ops)
    });
    assert!(ops >= 8, "admin ops ran alongside: {ops}");
    assert!(redeems.is_empty(), "refused redeems: {redeems:?}");
    assert!(sign_ins.is_empty(), "refused sign-ins: {sign_ins:?}");
}
