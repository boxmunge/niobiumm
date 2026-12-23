#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! In-process signer tests: a real socket, real keys on a temp root.
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use nbm_jws::{thumbprint, verify_compact, PublicJwk};
use nbm_proto::SignerCode;
use nbm_signer::{Server, SignerConfig};
use nbm_types::Clock;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const REALM: &str = "rlm_01jf0000000000000000000000";
const OTHER_REALM: &str = "rlm_01jf0000000000000000000001";
const ISSUER: &str = "https://auth.example.com/r/shop";
const CLIENT: &str = "cl_01jf0000000000000000000002";
const SUB: &str = "01jf0000000000000000000003";
const JTI: &str = "01jf0000000000000000000004";
const SID: &str = "01jf0000000000000000000005";
const GID: &str = "01jf0000000000000000000006";
const T0: i64 = 1_800_000_000;

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Harness {
    root: tempfile::TempDir,
    clock: Arc<TestClock>,
}

fn my_gid() -> u32 {
    let d = tempfile::tempdir().unwrap();
    std::fs::metadata(d.path()).unwrap().gid()
}

fn my_uid() -> u32 {
    let d = tempfile::tempdir().unwrap();
    std::fs::metadata(d.path()).unwrap().uid()
}

impl Harness {
    fn sock(&self) -> PathBuf {
        self.root.path().join("run/niobiumm/signer/signer.sock")
    }
    fn keys_dir(&self) -> PathBuf {
        self.root.path().join("var/lib/niobiumm/keys")
    }
    async fn conn(&self) -> Conn {
        let s = UnixStream::connect(self.sock()).await.unwrap();
        let (r, w) = s.into_split();
        Conn {
            r: BufReader::new(r),
            w,
        }
    }
}

struct Conn {
    r: BufReader<tokio::net::unix::OwnedReadHalf>,
    w: tokio::net::unix::OwnedWriteHalf,
}

impl Conn {
    async fn raw(&mut self, line: &[u8]) -> Value {
        self.w.write_all(line).await.unwrap();
        self.w.write_all(b"\n").await.unwrap();
        let mut out = String::new();
        self.r.read_line(&mut out).await.unwrap();
        serde_json::from_str(&out).unwrap()
    }
    async fn call(&mut self, req: Value) -> Value {
        self.raw(req.to_string().as_bytes()).await
    }
    /// Returns the `result` of an ok response.
    async fn ok(&mut self, req: Value) -> Value {
        let r = self.call(req).await;
        assert_eq!(r["ok"], true, "{r}");
        r["result"].clone()
    }
    async fn err(&mut self, req: Value) -> String {
        let r = self.call(req).await;
        assert_eq!(r["ok"], false, "{r}");
        r["error"]["code"].as_str().unwrap().to_owned()
    }
}

async fn start_with(front: u32, admin: u32) -> Harness {
    let root = tempfile::tempdir().unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(T0)));
    let cfg = SignerConfig {
        root: root.path().to_path_buf(),
        front_uid: front,
        admin_uid: admin,
        gid: my_gid(),
    };
    let server = Server::bind_with_clock(cfg, clock.clone()).unwrap();
    tokio::spawn(server.serve());
    Harness { root, clock }
}

async fn start() -> Harness {
    let u = my_uid();
    start_with(u, u).await
}

/// Registers REALM, generates and activates a key; returns its public JWK.
async fn ready_realm(c: &mut Conn) -> PublicJwk {
    c.ok(json!({"op":"realm.register","realm_id":REALM,"issuer":ISSUER}))
        .await;
    let g = c.ok(json!({"op":"key.generate","realm_id":REALM})).await;
    let kid = g["kid"].as_str().unwrap().to_owned();
    c.ok(json!({"op":"key.activate","realm_id":REALM,"kid":kid}))
        .await;
    serde_json::from_value(g["public_jwk"].clone()).unwrap()
}

fn id_claims(iat: i64) -> Value {
    json!({"iss":ISSUER,"sub":SUB,"aud":CLIENT,"azp":CLIENT,"exp":iat+300,"iat":iat,
           "auth_time":iat-5,"amr":["hwk","user"],"sid":SID,"roles":["admin","staff"]})
}

fn at_claims(iat: i64) -> Value {
    json!({"iss":ISSUER,"sub":SUB,"aud":CLIENT,"client_id":CLIENT,"exp":iat+300,"iat":iat,
           "jti":JTI,"scope":"openid profile","auth_time":iat-5,"roles":["admin"],"gid":GID})
}

fn sign_req(kind: &str, claims: Value) -> Value {
    json!({"op":"sign","realm_id":REALM,"kind":kind,"claims":claims})
}

#[tokio::test]
async fn sign_roundtrip_both_kinds_and_header() {
    let h = start().await;
    let mut c = h.conn().await;
    let jwk = ready_realm(&mut c).await;
    let t = c.ok(sign_req("id_token", id_claims(T0))).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let payload = verify_compact(&t, std::slice::from_ref(&jwk), "JWT").unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&payload).unwrap(),
        id_claims(T0)
    );
    let t = c.ok(sign_req("access_token", at_claims(T0))).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    verify_compact(&t, &[jwk], "at+jwt").unwrap();
}

#[tokio::test]
async fn kid_is_rfc7638_thumbprint() {
    let h = start().await;
    let mut c = h.conn().await;
    let jwk = ready_realm(&mut c).await;
    assert_eq!(jwk.kid, thumbprint(&jwk));
    let file = h.keys_dir().join(REALM).join(format!("{}.key", jwk.kid));
    let meta = std::fs::metadata(&file).unwrap();
    assert_eq!(meta.len(), 32);
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
}

#[tokio::test]
async fn socket_mode_is_0660() {
    let h = start().await;
    let m = std::fs::metadata(h.sock()).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o660);
}

#[tokio::test]
async fn key_ops_refused_from_front_uid() {
    // This test's uid is the front uid only; admin is some other uid.
    let h = start_with(my_uid(), my_uid() + 1).await;
    let mut c = h.conn().await;
    for req in [
        json!({"op":"realm.register","realm_id":REALM,"issuer":ISSUER}),
        json!({"op":"key.generate","realm_id":REALM}),
        json!({"op":"key.list","realm_id":REALM}),
        json!({"op":"realm.drop","realm_id":REALM}),
    ] {
        assert_eq!(c.err(req).await, SignerCode::ForbiddenOp.as_str());
    }
    // ping is open to any known uid; sign is allowed for front (realm is unknown here).
    c.ok(json!({"op":"ping"})).await;
    assert_eq!(
        c.err(sign_req("id_token", id_claims(T0))).await,
        SignerCode::UnknownRealm.as_str()
    );
}

#[tokio::test]
async fn sign_refused_from_admin_only_uid_and_own_uid_may_only_ping() {
    let h = start_with(my_uid() + 1, my_uid()).await;
    let mut c = h.conn().await;
    assert_eq!(
        c.err(sign_req("id_token", id_claims(T0))).await,
        SignerCode::ForbiddenOp.as_str()
    );
    // The signer's own uid (its container's healthcheck) may ping and nothing else; a
    // uid that is neither the signer's nor a configured caller can't be made in-process.
    let h = start_with(my_uid() + 1, my_uid() + 2).await;
    let mut c = h.conn().await;
    c.ok(json!({"op":"ping"})).await;
    assert_eq!(
        c.err(json!({"op":"key.list","realm_id":REALM})).await,
        SignerCode::ForbiddenOp.as_str()
    );
    assert_eq!(
        c.err(sign_req("id_token", id_claims(T0))).await,
        SignerCode::ForbiddenOp.as_str()
    );
}

#[tokio::test]
async fn sign_refuses_unknown_realm() {
    let h = start().await;
    let mut c = h.conn().await;
    let req = json!({"op":"sign","realm_id":OTHER_REALM,"kind":"id_token","claims":id_claims(T0)});
    assert_eq!(c.err(req).await, SignerCode::UnknownRealm.as_str());
}

#[tokio::test]
async fn sign_refuses_registered_realm_without_active_key() {
    let h = start().await;
    let mut c = h.conn().await;
    c.ok(json!({"op":"realm.register","realm_id":REALM,"issuer":ISSUER}))
        .await;
    assert_eq!(
        c.err(sign_req("id_token", id_claims(T0))).await,
        SignerCode::NoActiveKey.as_str()
    );
}

#[tokio::test]
async fn sign_refuses_wrong_iss() {
    let h = start().await;
    let mut c = h.conn().await;
    ready_realm(&mut c).await;
    let mut cl = id_claims(T0);
    cl["iss"] = json!("https://evil.example.com/r/shop");
    assert_eq!(
        c.err(sign_req("id_token", cl)).await,
        SignerCode::WrongIss.as_str()
    );
}

#[tokio::test]
async fn sign_refuses_long_exp() {
    let h = start().await;
    let mut c = h.conn().await;
    ready_realm(&mut c).await;
    let mut cl = id_claims(T0);
    cl["exp"] = json!(T0 + 301);
    assert_eq!(
        c.err(sign_req("id_token", cl.clone())).await,
        SignerCode::LifetimeTooLong.as_str()
    );
    cl["exp"] = json!(T0 + 300);
    c.ok(sign_req("id_token", cl)).await;
}

#[tokio::test]
async fn sign_refuses_extra_claim_and_wrong_kind_claims() {
    let h = start().await;
    let mut c = h.conn().await;
    ready_realm(&mut c).await;
    let mut cl = id_claims(T0);
    cl["admin"] = json!(true);
    assert_eq!(
        c.err(sign_req("id_token", cl)).await,
        SignerCode::BadClaims.as_str()
    );
    // an access-token claim set is not an id token, and vice versa
    assert_eq!(
        c.err(sign_req("id_token", at_claims(T0))).await,
        SignerCode::BadClaims.as_str()
    );
    assert_eq!(
        c.err(sign_req("access_token", id_claims(T0))).await,
        SignerCode::BadClaims.as_str()
    );
}

#[tokio::test]
async fn sign_refuses_malformed_claims() {
    let h = start().await;
    let mut c = h.conn().await;
    ready_realm(&mut c).await;
    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut v = id_claims(T0);
        f(&mut v);
        v
    };
    let bad = [
        mutate(&|v| v["azp"] = json!("cl_01jf0000000000000000000009")),
        mutate(&|v| v["sub"] = json!("not-a-ulid")),
        mutate(&|v| v["amr"] = json!(["pwd"])),
        mutate(&|v| v["roles"] = json!(["staff", "admin"])),
        mutate(&|v| v["roles"] = json!(["Admin"])),
        mutate(&|v| v["exp"] = json!(1.5)),
        mutate(&|v| {
            v["roles"] = json!((0..65).map(|i| format!("r{i:02}")).collect::<Vec<_>>());
        }),
        mutate(&|v| {
            v.as_object_mut().unwrap().remove("sid");
        }),
        mutate(&|v| v["nonce"] = json!(5)),
        // sid and gid are ULIDs (contract: ids are ULIDs), not any short opaque string.
        mutate(&|v| v["sid"] = json!("sess1")),
        mutate(&|v| v["sid"] = json!(SID.to_uppercase())),
    ];
    for cl in bad {
        assert_eq!(
            c.err(sign_req("id_token", cl.clone())).await,
            SignerCode::BadClaims.as_str(),
            "{cl}"
        );
    }
    let mut big = id_claims(T0);
    big["nonce"] = json!("n".repeat(5000));
    assert_eq!(
        c.err(sign_req("id_token", big)).await,
        SignerCode::TooLarge.as_str()
    );
    // optional claims are accepted
    let mut ok = id_claims(T0);
    ok["nonce"] = json!("abc");
    ok["name"] = json!("Ada");
    c.ok(sign_req("id_token", ok)).await;
}

#[tokio::test]
async fn access_token_sid_and_gid_must_be_ulids() {
    let h = start().await;
    let mut c = h.conn().await;
    ready_realm(&mut c).await;
    for (k, v) in [("gid", "fam1"), ("sid", "sess1"), ("gid", "")] {
        let mut cl = at_claims(T0);
        cl[k] = json!(v);
        assert_eq!(
            c.err(sign_req("access_token", cl)).await,
            SignerCode::BadClaims.as_str(),
            "{k}={v}"
        );
    }
    let mut ok = at_claims(T0);
    ok["sid"] = json!(SID);
    c.ok(sign_req("access_token", ok)).await;
}

#[tokio::test]
async fn sign_refuses_iat_skew_61s() {
    let h = start().await;
    let mut c = h.conn().await;
    ready_realm(&mut c).await;
    assert_eq!(
        c.err(sign_req("id_token", id_claims(T0 + 61))).await,
        SignerCode::IatSkew.as_str()
    );
    assert_eq!(
        c.err(sign_req("id_token", id_claims(T0 - 61))).await,
        SignerCode::IatSkew.as_str()
    );
    c.ok(sign_req("id_token", id_claims(T0 + 60))).await;
    c.ok(sign_req("id_token", id_claims(T0 - 60))).await;
}

#[tokio::test]
async fn sign_rate_limit_per_aud() {
    let h = start().await;
    let mut c = h.conn().await;
    ready_realm(&mut c).await;
    let ping = c.ok(json!({"op":"ping"})).await;
    assert_eq!(ping["throttled"], false);
    assert_eq!(ping["audit_counts_only"], false);
    for _ in 0..100 {
        c.ok(sign_req("id_token", id_claims(T0))).await;
    }
    assert_eq!(
        c.err(sign_req("id_token", id_claims(T0))).await,
        SignerCode::Throttled.as_str()
    );
    let ping = c.ok(json!({"op":"ping"})).await;
    assert_eq!(ping["throttled"], true);
    assert_eq!(ping["throttled_realms"], json!([REALM]));
    // another audience in the same realm still has its own bucket
    let mut other = id_claims(T0);
    other["aud"] = json!("cl_01jf0000000000000000000005");
    other["azp"] = json!("cl_01jf0000000000000000000005");
    c.ok(sign_req("id_token", other)).await;
    // refill is 20/s; throttled flag clears after 60 quiet seconds
    h.clock.0.fetch_add(1, Ordering::SeqCst);
    c.ok(sign_req("id_token", id_claims(T0 + 1))).await;
    h.clock.0.fetch_add(58, Ordering::SeqCst);
    assert_eq!(c.ok(json!({"op":"ping"})).await["throttled"], true);
    h.clock.0.fetch_add(2, Ordering::SeqCst);
    let ping = c.ok(json!({"op":"ping"})).await;
    assert_eq!(ping["throttled"], false);
    assert_eq!(ping["throttled_realms"], json!([]));
}

#[tokio::test]
async fn access_token_scope_without_openid_refused() {
    let h = start().await;
    let mut c = h.conn().await;
    ready_realm(&mut c).await;
    // A token that merely starts with `openid` is not `openid`.
    for scope in [
        "profile",
        "offline_access profile",
        "openidx",
        "profile openidx",
        "xopenid",
    ] {
        let mut cl = at_claims(T0);
        cl["scope"] = json!(scope);
        assert_eq!(
            c.err(sign_req("access_token", cl)).await,
            SignerCode::BadClaims.as_str(),
            "{scope}"
        );
    }
    let mut cl = at_claims(T0);
    cl["scope"] = json!("profile openid");
    c.ok(sign_req("access_token", cl)).await;
}

#[tokio::test]
async fn sign_rate_limit_per_realm() {
    let h = start().await;
    let mut c = h.conn().await;
    ready_realm(&mut c).await;
    // 200/s per realm, burst 200, spread over many audiences so no aud bucket trips
    let mut signed = 0;
    for i in 0..300u32 {
        let aud = format!("cl_01jf{i:022}");
        let mut cl = id_claims(T0);
        cl["aud"] = json!(aud);
        cl["azp"] = json!(aud);
        let r = c.call(sign_req("id_token", cl)).await;
        if r["ok"] == true {
            signed += 1;
        } else {
            assert_eq!(r["error"]["code"], SignerCode::Throttled.as_str());
        }
    }
    assert_eq!(signed, 200);
}

#[tokio::test]
async fn keep_only_deletes_others() {
    let h = start().await;
    let mut c = h.conn().await;
    let active = ready_realm(&mut c).await.kid;
    let k2 = c.ok(json!({"op":"key.generate","realm_id":REALM})).await["kid"]
        .as_str()
        .unwrap()
        .to_owned();
    let k3 = c.ok(json!({"op":"key.generate","realm_id":REALM})).await["kid"]
        .as_str()
        .unwrap()
        .to_owned();
    // the active key must be kept
    assert_eq!(
        c.err(json!({"op":"key.keep_only","realm_id":REALM,"kids":[k2]}))
            .await,
        SignerCode::ActiveKey.as_str()
    );
    c.ok(json!({"op":"key.keep_only","realm_id":REALM,"kids":[active, k2]}))
        .await;
    let list = c.ok(json!({"op":"key.list","realm_id":REALM})).await;
    let kids: Vec<&str> = list["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    assert_eq!(kids.len(), 2);
    assert!(!kids.contains(&k3.as_str()));
    assert!(!h.keys_dir().join(REALM).join(format!("{k3}.key")).exists());
    let act: Vec<bool> = list["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["active"].as_bool().unwrap())
        .collect();
    assert_eq!(act.iter().filter(|a| **a).count(), 1);
}

#[tokio::test]
async fn delete_refuses_active_and_tolerates_missing() {
    let h = start().await;
    let mut c = h.conn().await;
    let active = ready_realm(&mut c).await.kid;
    assert_eq!(
        c.err(json!({"op":"key.delete","realm_id":REALM,"kids":[active]}))
            .await,
        SignerCode::ActiveKey.as_str()
    );
    let k2 = c.ok(json!({"op":"key.generate","realm_id":REALM})).await["kid"]
        .as_str()
        .unwrap()
        .to_owned();
    let gone = "A".repeat(43);
    c.ok(json!({"op":"key.delete","realm_id":REALM,"kids":[k2, gone]}))
        .await;
    assert!(!h.keys_dir().join(REALM).join(format!("{k2}.key")).exists());
    // a kid that could escape the realm directory is refused outright
    assert_eq!(
        c.err(json!({"op":"key.delete","realm_id":REALM,"kids":["../../x"]}))
            .await,
        SignerCode::BadRequest.as_str()
    );
}

#[tokio::test]
async fn activate_unknown_kid_and_realm_drop() {
    let h = start().await;
    let mut c = h.conn().await;
    ready_realm(&mut c).await;
    assert_eq!(
        c.err(json!({"op":"key.activate","realm_id":REALM,"kid":"B".repeat(43)}))
            .await,
        SignerCode::NotFound.as_str()
    );
    c.ok(json!({"op":"realm.drop","realm_id":REALM})).await;
    c.ok(json!({"op":"realm.drop","realm_id":REALM})).await; // idempotent
    assert!(!h.keys_dir().join(REALM).exists());
    assert_eq!(
        c.err(sign_req("id_token", id_claims(T0))).await,
        SignerCode::UnknownRealm.as_str()
    );
}

#[tokio::test]
async fn audit_line_has_no_claims_beyond_fields() {
    let h = start().await;
    let mut c = h.conn().await;
    let jwk = ready_realm(&mut c).await;
    let mut cl = id_claims(T0);
    cl["name"] = json!("Secret Name");
    cl["nonce"] = json!("secret-nonce");
    c.ok(sign_req("id_token", cl)).await;
    c.ok(sign_req("access_token", at_claims(T0))).await;
    let text = std::fs::read_to_string(h.keys_dir().join("signer-audit.jsonl")).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert!(!text.contains("Secret") && !text.contains("secret-nonce"));
    let uid = u64::from(my_uid());
    assert_eq!(
        lines[0],
        json!({"at":T0,"realm_id":REALM,"kind":"id_token","sub":SUB,"aud":CLIENT,
               "kid":jwk.kid,"caller_uid":uid})
    );
    assert_eq!(
        lines[1],
        json!({"at":T0,"realm_id":REALM,"kind":"access_token","sub":SUB,"aud":CLIENT,
               "jti":JTI,"kid":jwk.kid,"caller_uid":uid})
    );
    let mode = std::fs::metadata(h.keys_dir().join("signer-audit.jsonl"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[tokio::test]
async fn bad_lines_get_error_responses() {
    let h = start().await;
    let mut c = h.conn().await;
    let r = c.raw(b"not json").await;
    assert_eq!(r["error"]["code"], SignerCode::BadRequest.as_str());
    let r = c.raw(br#"{"op":"nope"}"#).await;
    assert_eq!(r["error"]["code"], SignerCode::BadRequest.as_str());
    c.ok(json!({"op":"ping"})).await; // connection still usable
                                      // oversize line: error, then the connection is closed
    let big = vec![b'x'; 70 * 1024];
    let r = c.raw(&big).await;
    assert_eq!(r["error"]["code"], SignerCode::TooLarge.as_str());
    let mut rest = String::new();
    assert_eq!(c.r.read_line(&mut rest).await.unwrap(), 0);
}

#[tokio::test]
async fn restart_keeps_realms_keys_and_active() {
    let root = tempfile::tempdir().unwrap();
    let u = my_uid();
    let root_path = root.path().to_path_buf();
    let cfg = || SignerConfig {
        root: root_path.clone(),
        front_uid: u,
        admin_uid: u,
        gid: my_gid(),
    };
    let clock = Arc::new(TestClock(AtomicI64::new(T0)));
    let server = Server::bind_with_clock(cfg(), clock.clone()).unwrap();
    let task = tokio::spawn(server.serve());
    let h = Harness {
        root,
        clock: clock.clone(),
    };
    let mut c = h.conn().await;
    let jwk = ready_realm(&mut c).await;
    drop(c);
    task.abort();
    let _ = task.await;
    // a stale socket file is replaced; the second signer finds the persisted state
    let server = Server::bind_with_clock(cfg(), clock).unwrap();
    tokio::spawn(server.serve());
    let mut c = h.conn().await;
    let t = c.ok(sign_req("id_token", id_claims(T0))).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    verify_compact(&t, &[jwk], "JWT").unwrap();
}

#[tokio::test]
async fn bind_refuses_non_socket_at_socket_path() {
    let root = tempfile::tempdir().unwrap();
    let sock = root.path().join("run/niobiumm/signer/signer.sock");
    std::fs::create_dir_all(sock.parent().unwrap()).unwrap();
    std::fs::write(&sock, b"x").unwrap();
    let u = my_uid();
    let err = Server::bind_with_clock(
        SignerConfig {
            root: root.path().to_path_buf(),
            front_uid: u,
            admin_uid: u,
            gid: my_gid(),
        },
        Arc::new(TestClock(AtomicI64::new(T0))),
    )
    .err()
    .unwrap();
    assert!(err.message.contains(sock.to_str().unwrap()), "{err}");
}

#[tokio::test]
async fn bind_names_an_audit_file_it_cannot_open() {
    let root = tempfile::tempdir().unwrap();
    let u = my_uid();
    let cfg = || SignerConfig {
        root: root.path().to_path_buf(),
        front_uid: u,
        admin_uid: u,
        gid: my_gid(),
    };
    let clock = Arc::new(TestClock(AtomicI64::new(T0)));
    drop(Server::bind_with_clock(cfg(), clock.clone()).unwrap());
    let held = root
        .path()
        .join("var/lib/niobiumm/keys/signer-audit.held.json");
    // An empty held set is never written, so the first start may leave no file.
    let _ = std::fs::remove_file(&held);
    std::fs::create_dir(&held).unwrap();
    let err = Server::bind_with_clock(cfg(), clock).err().unwrap();
    assert!(err.message.contains(held.to_str().unwrap()), "{err}");
    assert!(!err.fix.is_empty(), "{err}");
}

#[test]
fn release_refuses_equal_uids() {
    let cfg = SignerConfig {
        root: Path::new("/").to_path_buf(),
        front_uid: 7,
        admin_uid: 7,
        gid: 0,
    };
    assert!(cfg.validate_with(false).is_err());
    assert!(cfg.validate_with(true).is_ok());
    let distinct = SignerConfig {
        admin_uid: 8,
        ..cfg
    };
    assert!(distinct.validate_with(false).is_ok());
}

#[tokio::test]
async fn idle_connection_is_closed() {
    let root = tempfile::tempdir().unwrap();
    let u = my_uid();
    let server = Server::bind_with_clock(
        SignerConfig {
            root: root.path().to_path_buf(),
            front_uid: u,
            admin_uid: u,
            gid: my_gid(),
        },
        Arc::new(TestClock(AtomicI64::new(T0))),
    )
    .unwrap()
    .with_idle_timeout(std::time::Duration::from_millis(100));
    tokio::spawn(server.serve());
    let h = Harness {
        root,
        clock: Arc::new(TestClock(AtomicI64::new(T0))),
    };
    let mut c = h.conn().await;
    let mut line = String::new();
    assert_eq!(c.r.read_line(&mut line).await.unwrap(), 0);
}

#[tokio::test]
async fn connections_beyond_a_callers_share_are_refused_at_once() {
    let h = start().await;
    // front's share: each holds part of a line, as a slow or stuck client would.
    let mut held = Vec::new();
    for _ in 0..64 {
        let mut c = h.conn().await;
        c.w.write_all(&[b' '; 1000]).await.unwrap();
        held.push(c);
    }
    let mut c = h.conn().await;
    let mut line = String::new();
    tokio::time::timeout(std::time::Duration::from_secs(5), c.r.read_line(&mut line))
        .await
        .expect("an answer, not a wait")
        .unwrap();
    let r: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(r["error"]["code"], SignerCode::Throttled.as_str(), "{r}");
    // A closed connection frees its place.
    held.pop();
    for _ in 0..100 {
        let r = h.conn().await.call(json!({"op":"ping"})).await;
        if r["ok"] == true {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("no connection was admitted after one closed");
}

fn cfg_for(root: &Path) -> SignerConfig {
    let u = my_uid();
    SignerConfig {
        root: root.to_path_buf(),
        front_uid: u,
        admin_uid: u,
        gid: my_gid(),
    }
}

fn bind(root: &Path) -> Result<Server, nbm_types::NbmError> {
    Server::bind_with_clock(cfg_for(root), Arc::new(TestClock(AtomicI64::new(T0))))
}

#[tokio::test]
async fn socket_gets_configured_group() {
    let h = start().await;
    assert_eq!(std::fs::metadata(h.sock()).unwrap().gid(), my_gid());
}

#[tokio::test]
async fn missing_registry_with_key_dirs_refuses_and_deletes_nothing() {
    let h = start().await;
    let mut c = h.conn().await;
    let jwk = ready_realm(&mut c).await;
    let root = h.root.path().to_path_buf();
    // a second signer on a copy of the volume whose realms.json was lost
    let copy = tempfile::tempdir().unwrap();
    let dst = copy.path().join("var/lib/niobiumm/keys");
    std::fs::create_dir_all(dst.join(REALM)).unwrap();
    std::fs::copy(
        h.keys_dir().join(REALM).join(format!("{}.key", jwk.kid)),
        dst.join(REALM).join(format!("{}.key", jwk.kid)),
    )
    .unwrap();
    let err = bind(copy.path()).err().unwrap();
    assert!(
        err.message.contains("realms.json") && err.message.contains(REALM),
        "{err}"
    );
    assert!(dst.join(REALM).join(format!("{}.key", jwk.kid)).exists());
    drop(root);
}

#[tokio::test]
async fn startup_removes_temp_scalars_and_refuses_unexpected_files() {
    let h = start().await;
    let mut c = h.conn().await;
    let jwk = ready_realm(&mut c).await;
    drop(c);
    let realm_dir = h.keys_dir().join(REALM);
    let tmp = realm_dir.join(format!(".{}.key.tmp.123.4", jwk.kid));
    std::fs::write(&tmp, [7u8; 32]).unwrap();
    // the running signer holds the socket; a second bind on the same root replaces it
    bind(h.root.path()).unwrap();
    assert!(!tmp.exists());
    let stray = realm_dir.join(".notes");
    std::fs::write(&stray, b"x").unwrap();
    let err = bind(h.root.path()).err().unwrap();
    assert!(err.message.contains(".notes"), "{err}");
    std::fs::remove_file(&stray).unwrap();
    std::fs::write(realm_dir.join("README"), b"x").unwrap();
    assert!(bind(h.root.path()).is_err());
}
