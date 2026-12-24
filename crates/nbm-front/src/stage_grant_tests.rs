//! Grants judged again at commit when the realm's configuration revision moved while the
//! request was in flight.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
use super::tests::{env, insert_user, rt, two_events, ulid, Env, USER};
use super::*;
use nbm_store::RealmConfig;
use nbm_types::RoleName;
use std::fs;

/// Commits configuration revision 2 (the request still holds revision 1): `edit` changes it.
fn commit_revision_2(e: &Env, edit: impl FnOnce(&mut RealmConfig)) {
    let mut cfg = (*e.ctx.config).clone();
    cfg.realm.revision = 2;
    edit(&mut cfg);
    fs::create_dir_all(e.paths.config_dir()).unwrap();
    nbm_store::write_config(&e.paths.config_dir(), &cfg).unwrap();
    crate::http::test_env::sync_config_copy(&e.paths.store(&e.ctx.realm_id), &cfg);
}

fn assign_staff() -> Vec<Staged> {
    let user_id = ulid(USER);
    let mut ev = two_events();
    ev.push(Staged {
        event: FrontEvent::RoleAssigned {
            user_id,
            role: RoleName::parse("staff").unwrap(),
            enrolment: None,
        },
        actor: ClaimedActor::User(user_id),
    });
    ev
}

const APP: &str = "cl_01jf0000000000000000000002";

/// `assign_staff`, the role granted through the app client's enrolment.
fn enrol_staff() -> Vec<Staged> {
    let mut ev = assign_staff();
    if let Some(Staged {
        event: FrontEvent::RoleAssigned { enrolment, .. },
        ..
    }) = ev.last_mut()
    {
        *enrolment = Some(ClientId::parse(APP).unwrap());
    }
    ev
}

/// Revision 2 gives the app client an enrolment granting `roles`.
fn app_enrols(roles: &'static [&'static str]) -> impl FnOnce(&mut RealmConfig) {
    move |cfg| {
        cfg.clients[0].enrolment = Some(nbm_store::config::EnrolmentCfg {
            roles: roles.iter().map(|r| RoleName::parse(r).unwrap()).collect(),
            name_hint: false,
        });
    }
}

#[test]
fn an_enrolment_grant_the_new_revision_still_allows_goes_through() {
    let rt = rt();
    let e = env(&rt);
    commit_revision_2(&e, app_enrols(&["staff"]));
    rt.block_on(staged_write(&e.ctx, insert_user, enrol_staff()))
        .unwrap();
    assert_eq!(e.users(&rt), 1);
}

#[test]
fn an_enrolment_grant_of_a_role_the_new_revision_took_from_the_client_is_refused() {
    let rt = rt();
    let e = env(&rt);
    commit_revision_2(&e, app_enrols(&[]));
    let err = rt
        .block_on(staged_write(&e.ctx, insert_user, enrol_staff()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RealmNotReady, "{}", err.message);
    assert!(err.message.contains("staff"), "{}", err.message);
    assert_eq!(e.users(&rt), 0);
    // The same grant made outside an enrolment still holds: the role is active.
    rt.block_on(staged_write(&e.ctx, insert_user, assign_staff()))
        .unwrap();
}

#[test]
fn a_grant_still_valid_under_a_new_revision_goes_through() {
    let rt = rt();
    let e = env(&rt);
    commit_revision_2(&e, |cfg| {
        let mut extra = cfg.roles[0].clone();
        extra.name = RoleName::parse("auditor").unwrap();
        cfg.roles.push(extra);
    });
    rt.block_on(staged_write(&e.ctx, insert_user, assign_staff()))
        .unwrap();
    assert_eq!(e.users(&rt), 1);
}

#[test]
fn a_grant_the_new_revision_no_longer_allows_is_refused_with_the_reason() {
    let rt = rt();
    let e = env(&rt);
    commit_revision_2(&e, |cfg| {
        cfg.roles[0].state = nbm_store::config::RoleState::Disabled;
        cfg.roles[0].disabled_at = Some(1_700_000_001);
    });
    let err = rt
        .block_on(staged_write(&e.ctx, insert_user, assign_staff()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict, "{}", err.message);
    assert!(err.message.contains("staff"), "{}", err.message);
    assert_eq!(e.users(&rt), 0);
}

#[test]
fn a_store_ahead_of_the_configuration_file_is_refused_for_a_retry() {
    let rt = rt();
    let e = env(&rt);
    let mut cfg = (*e.ctx.config).clone();
    cfg.realm.revision = 3;
    crate::http::test_env::sync_config_copy(&e.paths.store(&e.ctx.realm_id), &cfg);
    let err = rt
        .block_on(staged_write(&e.ctx, insert_user, assign_staff()))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::RealmNotReady, "{}", err.message);
}
