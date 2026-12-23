//! Which roles a redeemed invite grants, and under which configuration.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]
use crate::ceremony::harness::{Front, START};
use crate::ceremony::invite::tests::{count, new_invite, redeem, seed, token};
use axum::http::StatusCode;
use nbm_store::config::{RoleEntry, RoleState};
use nbm_store::write_config;
use nbm_testkit::passkey::{Knobs, TestAuthenticator};
use nbm_types::{Clock, RoleName};

/// Adds `roles` (name, state, created_at) beside `staff` as a committed revision 2.
fn with_roles(front: &Front, roles: &[(&str, RoleState, i64)]) {
    let mut cfg = front.env.config.clone();
    cfg.roles
        .extend(roles.iter().map(|(name, state, created)| RoleEntry {
            name: RoleName::parse(name).unwrap(),
            state: *state,
            disabled_at: (*state == RoleState::Disabled).then_some(1_700_000_001),
            created_at: u64::try_from(*created).unwrap(),
        }));
    cfg.realm.revision = 2;
    write_config(&front.env.paths.config_dir(), &cfg).unwrap();
    front.sql("UPDATE config_copy SET revision = 2");
}

/// Redeems a fresh invite naming `roles` and `staff`; returns the roles the new user holds.
async fn redeem_naming(front: &Front, roles: &[&str]) -> Vec<String> {
    let tok = token('a');
    let mut inv = new_invite(1, &tok, front.clock.now());
    inv.roles = roles
        .iter()
        .chain(&["staff"])
        .map(|r| RoleName::parse(r).unwrap())
        .collect();
    seed(front, inv).await;
    let (mut b, mut auth) = (front.browser(), TestAuthenticator::new());
    let (status, v, _) = redeem(&mut b, &mut auth, &tok, "Cy", &Knobs::default()).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let held = front.sql_text(
        "SELECT group_concat(role, ',') FROM (SELECT role FROM user_roles ORDER BY role)",
    );
    held.split(',').map(str::to_owned).collect()
}

#[tokio::test]
async fn invite_does_not_grant_a_retired_role() {
    let front = Front::new();
    with_roles(&front, &[("old", RoleState::Disabled, START - 100)]);
    assert_eq!(redeem_naming(&front, &["old"]).await, ["staff"]);
}

#[tokio::test]
async fn invite_does_not_grant_a_role_created_after_it() {
    let front = Front::new();
    with_roles(&front, &[("fresh", RoleState::Active, START + 100)]);
    assert_eq!(redeem_naming(&front, &["fresh"]).await, ["staff"]);
}

#[tokio::test]
async fn invite_grants_an_active_role_that_existed_when_it_was_made() {
    let front = Front::new();
    with_roles(&front, &[("member", RoleState::Active, START)]);
    assert_eq!(
        redeem_naming(&front, &["member"]).await,
        ["member", "staff"]
    );
}

/// A redemption decided under one configuration revision grants nothing once the store
/// holds another: the whole finish rolls back.
#[tokio::test]
async fn redemption_refused_when_the_configuration_moved_on_during_the_request() {
    let front = Front::new();
    let tok = token('a');
    seed(&front, new_invite(1, &tok, front.clock.now())).await;
    front.sql("UPDATE config_copy SET revision = 9");
    let (mut b, mut auth) = (front.browser(), TestAuthenticator::new());
    let (status, v, _) = redeem(&mut b, &mut auth, &tok, "Cy", &Knobs::default()).await;
    assert_ne!(status, StatusCode::OK, "{v}");
    assert_eq!(count(&front, "users"), 0);
    assert_eq!(count(&front, "user_roles"), 0);
}
