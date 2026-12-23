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
const REDEEMS: usize = 80;
/// Rounds of four ordinary admin ops run while grants and sign-ins go on.
const ROUNDS: u64 = 8;
/// The member signs in at most once per this interval, so one address stays under the
/// realm's default `ceremony_starts_per_ip_per_min` (300) however fast the host runs.
const SIGN_IN_EVERY: std::time::Duration = std::time::Duration::from_millis(250);

/// The realm's spec for `round`: each round adds an unrelated role, so every apply commits a
/// new revision while grants decided under the previous one are in flight.
fn display_spec(round: u64) -> Value {
    let mut shop = client("shop", "shop.example.com", &["member"], json!([]));
    shop["post_logout_redirect_uris"] = json!([support::oidc::SIGNED_OUT]);
    let mut roles = vec![json!("member")];
    roles.extend((0..=round).map(|n| json!(format!("extra{n}"))));
    json!({"auth_host": "auth.example.com", "display_name": SLUG,
           "roles": roles, "clients": [shop]})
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
            let (mut failures, mut redeemed) = (Vec::new(), 0_usize);
            for (i, url) in invites.iter().enumerate() {
                if done.load(Ordering::SeqCst) {
                    break;
                }
                let mut b = Browser::new(&h, &format!("192.0.2.{}", 100 + i));
                let (status, v) = b.enrol(url, &mut TestAuthenticator::new(), "Cy");
                if status == 200 {
                    redeemed += 1;
                } else {
                    failures.push(v);
                }
            }
            (failures, redeemed)
        });
        let signer_in = s.spawn(|| {
            let (mut failures, mut signed_in) = (Vec::new(), 0_usize);
            while !done.load(Ordering::SeqCst) {
                let next = std::time::Instant::now() + SIGN_IN_EVERY;
                let (status, v) = match member.start_sign_in(SLUG, &mut member_auth) {
                    Ok(p) => member.finish(&p),
                    Err(refused) => refused,
                };
                if status == 200 {
                    signed_in += 1;
                } else {
                    failures.push(v);
                }
                std::thread::sleep(next.saturating_duration_since(std::time::Instant::now()));
            }
            (failures, signed_in)
        });
        let who = json!({"realm": SLUG, "user_id": USER});
        let mut ops = 0_u64;
        for _ in 0..ROUNDS {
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
        done.store(true, Ordering::SeqCst);
        (redeemer.join().unwrap(), signer_in.join().unwrap(), ops)
    });
    let (redeems, redeemed) = redeems;
    let (sign_ins, signed_in) = sign_ins;
    assert_eq!(ops, ROUNDS * 4);
    assert!(redeemed >= 4, "grants ran alongside: {redeemed}");
    assert!(signed_in >= 4, "sign-ins ran alongside: {signed_in}");
    assert!(redeems.is_empty(), "refused redeems: {redeems:?}");
    assert!(sign_ins.is_empty(), "refused sign-ins: {sign_ins:?}");
}
