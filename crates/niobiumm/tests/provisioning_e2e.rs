#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Provisioning end to end: the real binary, two realms on one auth host, every provisioning op with
//! its args and reply checked against the contract schemas.
mod support;
use nbm_testkit::view::{assert_consistent, assert_root_consistent, realm_ids};
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use support::*;

fn create(h: &Harness, slug: &str, host: &str) -> (String, String) {
    let r = h.admin(
        "realm.apply",
        apply_args(slug, 0, spec(slug, host), Some(slug)),
    );
    assert_eq!(r["revision"], 1);
    (
        r["realm_id"].as_str().unwrap().to_owned(),
        r["secret"]["client_id"].as_str().unwrap().to_owned(),
    )
}

fn brand(logo: &str) -> Value {
    json!({"colors": {"accent": "#0b6e4f", "accent_text": "#ffffff", "background": "#f7f5f0",
                      "surface": "#ffffff", "text": "#1d1d1b", "muted_text": "#5c5c57"},
           "font": "system-serif", "radius": "small", "logo": {"sha256": logo, "alt": "Logo"},
           "text": {"en": {"sign_in_heading": "Sign in"}}})
}

#[test]
fn provisioning_e2e() {
    let mut h = Harness::start(BIN, &[Role::Signer, Role::Admin]);
    h.admin("ping", json!({}));
    h.admin("health", json!({}));
    // No realm is set aside at start-up: nothing to retry.
    assert_eq!(
        h.admin("realm.retry_start_up", json!({}))["retried"],
        json!([])
    );
    assert!(h.admin("realm.list", json!({}))["realms"]
        .as_array()
        .unwrap()
        .is_empty());

    // Two realms on one auth host, each with a client and a gate route.
    let (shop_id, shop_client) = create(&h, "shop", "shop.example.com");
    let (blog_id, _) = create(&h, "blog", "blog.example.com");
    assert_ne!(shop_id, blog_id);

    // Brand and assets: store images, apply a brand naming one, and replace it so the
    // clean-up removes the other.
    let first = put_asset(&h, "shop", 1);
    let mut s = spec("shop", "shop.example.com");
    s["brand"] = brand(&first);
    let r = h.admin("realm.apply", apply_args("shop", 1, s.clone(), None));
    assert_eq!(r["revision"], 2);
    let second = put_asset(&h, "shop", 2);
    s["brand"] = brand(&second);
    h.admin("realm.apply", apply_args("shop", 2, s, None));
    assert!(!h.lib(&format!("config/assets/{shop_id}/{first}")).exists());
    assert!(h.lib(&format!("config/assets/{shop_id}/{second}")).exists());
    let blog_logo = put_asset(&h, "blog", 3);
    let mut b = spec("blog", "blog.example.com");
    b["brand"] = brand(&blog_logo);
    h.admin("realm.apply", apply_args("blog", 1, b, None));

    // A refusal is a schema-valid error envelope.
    let e = h.admin_refused(
        "realm.apply",
        apply_args("shop", 1, spec("shop", "shop.example.com"), None),
    );
    assert_eq!(e["code"], "revision_conflict");

    // Roles retire and prune: a user holding a retired role loses it.
    let mut s = spec("shop", "shop.example.com");
    s["roles"] = json!(["admin", "member", "editor"]);
    s["brand"] = brand(&second);
    h.admin("realm.apply", apply_args("shop", 3, s, None));
    seed_families(&h, &shop_id, &shop_client);
    seed_roles(&h, &shop_id, &["editor", "member"]);
    let retire = json!({"auth_host": "auth.example.com", "display_name": "shop", "retire_roles": ["editor"]});
    h.admin("realm.apply", apply_args("shop", 4, retire, None));
    h.admin("realm.prune", json!({"realm": "shop"}));

    // Client secret and signing key rotation.
    let r = h.admin(
        "client.rotate",
        json!({"realm": "shop", "label": "shop", "revoke_previous": false, "revoke_families": true}),
    );
    assert_eq!(r["families_revoked"], 2);
    h.admin("client.rotate", json!({"realm": "blog", "label": "blog"}));
    h.admin("keys.rotate", json!({"realm": "blog"}));

    // A realm with a stored image, tombstoned: the clean-up removes the realm's image
    // directory (a non-empty `remove_dir_all`, measured for the seccomp profiles).
    let (scratch_id, _) = create(&h, "scratch", "scratch.example.com");
    let image = put_asset(&h, "scratch", 9);
    let images = h.lib(&format!("config/assets/{scratch_id}"));
    assert!(images.join(&image).exists());
    h.admin(
        "realm.tombstone",
        json!({"realm": "scratch", "confirm": "scratch"}),
    );
    assert!(!images.exists(), "the tombstone removes the realm's images");

    let status = |h: &Harness| {
        (
            h.admin("realm.status", json!({"realm": "shop"})),
            h.admin("realm.status", json!({"realm": "blog"})),
            h.admin("realm.list", json!({})),
        )
    };
    let before = status(&h);
    assert_eq!(
        before.2["realms"].as_array().unwrap().len(),
        2,
        "{}",
        before.2
    );
    h.admin("health", json!({}));

    // Admin dies and comes back: nothing changed.
    h.kill(Role::Admin);
    h.restart(Role::Admin);
    assert_eq!(status(&h), before);
    assert!(h.healthcheck(Role::Admin).0 && h.healthcheck(Role::Signer).0);

    // Both realms' journals verify, and every head agrees.
    let ids: Vec<String> = realm_ids(&h.root);
    for id in [&shop_id, &blog_id] {
        assert!(ids.contains(id));
        assert_consistent(&h.root, id);
    }
    h.kill(Role::Admin);
    assert_root_consistent(&h.root);
}
