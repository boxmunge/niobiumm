//! Shared views for the realm tests: a two-realm env and socket-reply readers.
use super::*;
use nbm_testkit::assert_success_envelope;

/// An env with two ready realms (`shop`, `blog`), the signer running, admin not yet started.
pub async fn two_realms() -> (Env, nbm_proto::SignerClient) {
    let env = Env::new();
    let mut signer = env.start_signer().await;
    env.make_realm(&mut signer, BLOG, "blog", RealmOpts::default())
        .await;
    env.make_realm(&mut signer, SHOP, "shop", RealmOpts::default())
        .await;
    (env, signer)
}

pub fn ok(op: &str, v: &Value) -> Value {
    assert_success_envelope(op, v);
    v["result"].clone()
}

pub fn health_realm(h: &Value, slug: &str) -> Value {
    h["realms"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["realm"] == slug)
        .unwrap()
        .clone()
}

pub fn codes(w: &Value) -> Vec<&str> {
    w.as_array()
        .unwrap()
        .iter()
        .map(|x| x["code"].as_str().unwrap())
        .collect()
}

pub async fn status_of(admin: &Admin, slug: &str) -> Value {
    ok(
        "realm.status",
        &admin.call("realm.status", json!({"realm": slug})).await,
    )
}
