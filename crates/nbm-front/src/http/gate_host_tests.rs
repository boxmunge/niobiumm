#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::http::test_env::{Env, AUTH, GATE};
use nbm_store::RegistryState;

fn host(s: &str) -> Host {
    Host::parse(s).unwrap()
}

#[tokio::test]
async fn resolve_ready_realm_has_ctx() {
    let env = Env::new();
    let (state, _) = env.state();
    let ctx = resolve(&state, &host(GATE), None).await.unwrap();
    assert_eq!(ctx.state, RealmState::Ready);
    assert_eq!(ctx.host.as_str(), GATE);
    assert_eq!(ctx.slug.as_str(), "shop");
    let realm = ctx.realm.expect("a ready realm has a ctx");
    assert_eq!(
        realm.host.as_str(),
        AUTH,
        "the realm ctx names the auth host"
    );
    assert_eq!(realm.realm_id, env.id);
}

#[tokio::test]
async fn resolve_unknown_host() {
    let env = Env::new();
    let (state, _) = env.state();
    for h in [AUTH, "other.example.com"] {
        let e = resolve(&state, &host(h), None).await.err().unwrap();
        assert_eq!(e, Unresolved::UnknownHost, "{h}");
    }
}

#[tokio::test]
async fn resolve_awaiting_finalise_has_no_ctx() {
    let env = Env::new();
    let mut reg = nbm_store::Registry::build(std::slice::from_ref(&env.config), &[]).unwrap();
    for e in reg.slugs.values_mut() {
        e.state = RegistryState::AwaitingFinalise;
    }
    nbm_store::write_registry(&env.paths.config_dir(), &reg).unwrap();
    let (state, _) = env.state();
    let ctx = resolve(&state, &host(GATE), None).await.unwrap();
    assert_eq!(ctx.state, RealmState::Maintenance);
    assert!(ctx.realm.is_none());
    assert!(ctx.config.is_some());
}

#[tokio::test]
async fn resolve_missing_config_has_no_ctx() {
    let env = Env::new();
    std::fs::remove_file(env.paths.config(&env.id)).unwrap();
    let (state, _) = env.state();
    let ctx = resolve(&state, &host(GATE), None).await.unwrap();
    assert!(ctx.config.is_none());
    assert!(ctx.realm.is_none());
}

#[tokio::test]
async fn resolve_registry_config_disagreement_is_unavailable() {
    let env = Env::new();
    let mut cfg = env.config.clone();
    cfg.gate_routes.clear();
    nbm_store::write_config(&env.paths.config_dir(), &cfg).unwrap();
    let (state, cap) = env.state();
    let e = resolve(&state, &host(GATE), None).await.err().unwrap();
    assert_eq!(e, Unresolved::Unavailable);
    assert_eq!(cap.lines()[0]["event"], "registry_disagrees");
}

#[tokio::test]
async fn resolve_cross_checks_the_registry_against_the_configuration() {
    let env = Env::new();
    env.registry_with_auth("elsewhere.example.com");
    let (state, cap) = env.state();
    let e = resolve(&state, &host(GATE), None).await.err().unwrap();
    assert_eq!(e, Unresolved::Unavailable);
    let line = &cap.lines()[0];
    assert_eq!(line["event"], "registry_disagrees");
    assert!(line["msg"].as_str().unwrap().contains("auth_host"));
}

/// The shop plus a second realm `club`, listed in the registry with the given auth host.
fn with_second_realm(env: &Env, club_cfg: &nbm_store::RealmConfig, club_auth: &str) {
    use crate::cache::fixtures::{realm, REALM_B};
    nbm_store::write_config(&env.paths.config_dir(), club_cfg).unwrap();
    let mut reg = nbm_store::Registry::build(&[env.config.clone(), club_cfg.clone()], &[]).unwrap();
    let entry = reg
        .slugs
        .values_mut()
        .find(|e| e.realm_id == realm(REALM_B));
    entry.unwrap().auth_host = host(club_auth);
    nbm_store::write_registry(&env.paths.config_dir(), &reg).unwrap();
}

#[tokio::test]
async fn resolve_host_another_realm_claims_is_unavailable() {
    use crate::cache::fixtures::{sample_config, REALM_B};
    let env = Env::new();
    // The registry maps GATE to the shop, but the club's configuration lists it too.
    let mut club = sample_config(
        REALM_B,
        "club",
        "auth.club.example.com",
        &["club.example.com"],
    );
    club.gate_routes[0].host = host(GATE);
    nbm_store::write_config(&env.paths.config_dir(), &club).unwrap();
    let mut reg = nbm_store::Registry::build(std::slice::from_ref(&env.config), &[]).unwrap();
    let other = nbm_store::Registry::build(std::slice::from_ref(&club), &[]).unwrap();
    reg.slugs.extend(other.slugs);
    nbm_store::write_registry(&env.paths.config_dir(), &reg).unwrap();
    let (state, cap) = env.state();
    let e = resolve(&state, &host(GATE), None).await.err().unwrap();
    assert_eq!(e, Unresolved::Unavailable);
    assert_eq!(cap.lines()[0]["event"], "registry_disagrees");
}

#[tokio::test]
async fn another_realms_unusable_configuration_holds_back_only_hosts_it_claimed() {
    use crate::cache::fixtures::{sample_config, REALM_B};
    let env = Env::new();
    let club = sample_config(REALM_B, "club", "auth.club.example.com", &[]);
    with_second_realm(&env, &club, "auth.club.example.com");
    let (state, cap) = env.state();
    assert!(resolve(&state, &host(GATE), None).await.is_ok());
    std::fs::write(env.paths.config(&club.realm.realm_id), b"{").unwrap();
    // The club's last good configuration did not list GATE: the shop keeps serving it.
    assert!(resolve(&state, &host(GATE), None).await.is_ok());
    assert!(cap.lines().iter().any(|l| l["event"] == "config_invalid"));
    // A process that never loaded the club's configuration goes by the registry.
    let (fresh, _) = env.state();
    assert!(resolve(&fresh, &host(GATE), None).await.is_ok());
}

#[tokio::test]
async fn host_an_unusable_configuration_last_claimed_is_unavailable() {
    use crate::cache::fixtures::{sample_config, REALM_B};
    let env = Env::new();
    let mut club = sample_config(
        REALM_B,
        "club",
        "auth.club.example.com",
        &["club.example.com"],
    );
    club.gate_routes[0].host = host(GATE);
    nbm_store::write_config(&env.paths.config_dir(), &club).unwrap();
    let mut reg = nbm_store::Registry::build(std::slice::from_ref(&env.config), &[]).unwrap();
    let other = nbm_store::Registry::build(std::slice::from_ref(&club), &[]).unwrap();
    reg.slugs.extend(other.slugs);
    nbm_store::write_registry(&env.paths.config_dir(), &reg).unwrap();
    let (state, cap) = env.state();
    assert!(resolve(&state, &host(GATE), None).await.is_err());
    std::fs::write(env.paths.config(&club.realm.realm_id), b"{").unwrap();
    let e = resolve(&state, &host(GATE), None).await.err().unwrap();
    assert_eq!(e, Unresolved::Unavailable);
    assert!(state.configs().get(&club.realm.realm_id).is_err());
    assert!(cap.lines().iter().any(|l| l["event"] == "config_invalid"));
}

#[tokio::test]
async fn resolve_host_that_is_an_auth_host_is_unavailable() {
    use crate::cache::fixtures::{sample_config, REALM_B};
    let env = Env::new();
    let club = sample_config(REALM_B, "club", "auth.club.example.com", &[]);
    with_second_realm(&env, &club, GATE);
    let (state, _) = env.state();
    let e = resolve(&state, &host(GATE), None).await.err().unwrap();
    assert_eq!(e, Unresolved::Unavailable);
}

#[tokio::test]
async fn resolve_store_not_ready_is_maintenance() {
    let env = Env::new();
    std::fs::remove_file(nbm_store::witness::witness_gen_path(
        &env.paths.witness_dir(),
        &env.id,
    ))
    .unwrap();
    let (state, _) = env.state();
    let ctx = resolve(&state, &host(GATE), None).await.unwrap();
    assert_eq!(ctx.state, RealmState::Maintenance);
    assert!(ctx.realm.is_none());
}

#[tokio::test]
async fn resolve_missing_store_file_is_maintenance() {
    // `RealmStores::get` has no error path today: a missing or unreadable store is a state.
    let env = Env::new();
    std::fs::remove_file(env.paths.store(&env.id)).unwrap();
    let (state, _) = env.state();
    let ctx = resolve(&state, &host(GATE), None).await.unwrap();
    assert_eq!(ctx.state, RealmState::Maintenance);
    assert!(ctx.realm.is_none());
}
