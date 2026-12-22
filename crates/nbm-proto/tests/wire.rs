//! Wire-format and client tests for the signer protocol.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use nbm_proto::{CallError, SignerClient, SignerCode, SignerRequest, SignerResponse, TokenKind};
use nbm_types::{NbmError, RealmId};
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

const RID: &str = "rlm_01jf0000000000000000000000";

fn rid() -> RealmId {
    RealmId::parse(RID).unwrap()
}

fn cases() -> Vec<(SignerRequest, Value)> {
    vec![
        (
            SignerRequest::Sign {
                realm_id: rid(),
                kind: TokenKind::IdToken,
                claims: json!({"iss": "https://example.com", "sub": "u"}),
            },
            json!({"op":"sign","realm_id":RID,"kind":"id_token","claims":{"iss":"https://example.com","sub":"u"}}),
        ),
        (
            SignerRequest::Sign {
                realm_id: rid(),
                kind: TokenKind::AccessToken,
                claims: json!({}),
            },
            json!({"op":"sign","realm_id":RID,"kind":"access_token","claims":{}}),
        ),
        (
            SignerRequest::KeyGenerate { realm_id: rid() },
            json!({"op":"key.generate","realm_id":RID}),
        ),
        (
            SignerRequest::KeyActivate {
                realm_id: rid(),
                kid: "k1".into(),
            },
            json!({"op":"key.activate","realm_id":RID,"kid":"k1"}),
        ),
        (
            SignerRequest::KeyDelete {
                realm_id: rid(),
                kids: vec!["a".into(), "b".into()],
            },
            json!({"op":"key.delete","realm_id":RID,"kids":["a","b"]}),
        ),
        (
            SignerRequest::KeyKeepOnly {
                realm_id: rid(),
                kids: vec!["a".into()],
            },
            json!({"op":"key.keep_only","realm_id":RID,"kids":["a"]}),
        ),
        (
            SignerRequest::KeyList { realm_id: rid() },
            json!({"op":"key.list","realm_id":RID}),
        ),
        (
            SignerRequest::RealmRegister {
                realm_id: rid(),
                issuer: "https://example.com".into(),
            },
            json!({"op":"realm.register","realm_id":RID,"issuer":"https://example.com"}),
        ),
        (
            SignerRequest::RealmDrop { realm_id: rid() },
            json!({"op":"realm.drop","realm_id":RID}),
        ),
        (SignerRequest::Ping {}, json!({"op":"ping"})),
    ]
}

#[test]
fn request_json_roundtrip_each_op() {
    for (req, wire) in cases() {
        assert_eq!(serde_json::to_value(&req).unwrap(), wire);
        let back: SignerRequest = serde_json::from_value(wire).unwrap();
        assert_eq!(back, req);
    }
}

#[test]
fn request_refuses_unknown_op_and_fields() {
    assert!(serde_json::from_value::<SignerRequest>(json!({"op":"nope"})).is_err());
    assert!(serde_json::from_value::<SignerRequest>(json!({"op":"ping","x":1})).is_err());
    assert!(serde_json::from_value::<SignerRequest>(
        json!({"op":"key.list","realm_id":RID,"extra":true})
    )
    .is_err());
}

#[test]
fn response_roundtrip() {
    let ok = SignerResponse::Ok(json!({"jws":"a.b.c"}));
    let wire = json!({"ok":true,"result":{"jws":"a.b.c"}});
    assert_eq!(serde_json::to_value(&ok).unwrap(), wire);
    assert_eq!(serde_json::from_value::<SignerResponse>(wire).unwrap(), ok);

    let err = SignerResponse::Err {
        code: SignerCode::Throttled,
        message: "slow down".into(),
    };
    let wire = json!({"ok":false,"error":{"code":"throttled","message":"slow down"}});
    assert_eq!(serde_json::to_value(&err).unwrap(), wire);
    assert_eq!(serde_json::from_value::<SignerResponse>(wire).unwrap(), err);

    assert!(serde_json::from_value::<SignerResponse>(json!({"ok":true})).is_err());
    assert!(serde_json::from_value::<SignerResponse>(json!({"ok":false,"result":{}})).is_err());
}

fn current_uid(dir: &std::path::Path) -> u32 {
    let f = dir.join("uid-probe");
    std::fs::write(&f, b"").unwrap();
    std::fs::metadata(&f).unwrap().uid()
}

#[tokio::test]
async fn client_refuses_wrong_owner_uid() {
    let dir = tempdir().unwrap();
    let sock = dir.path().join("signer.sock");
    let _listener = UnixListener::bind(&sock).unwrap();
    let wrong = current_uid(dir.path()) + 1;
    let err = SignerClient::connect_with_timeouts(
        &sock,
        wrong,
        Duration::from_secs(1),
        Duration::from_secs(5),
    )
    .await
    .err()
    .expect("must refuse");
    let msg = err.to_string();
    assert!(msg.contains(&wrong.to_string()), "{msg}");
    assert!(msg.contains(&current_uid(dir.path()).to_string()), "{msg}");
}

#[tokio::test]
async fn client_connect_times_out_naming_socket() {
    let dir = tempdir().unwrap();
    let sock = dir.path().join("absent.sock");
    let err = SignerClient::connect_with_timeouts(
        &sock,
        0,
        Duration::from_millis(300),
        Duration::from_secs(5),
    )
    .await
    .err()
    .expect("must fail");
    assert!(err.to_string().contains("absent.sock"), "{err}");
}

/// Serves one connection: for each request line, replies with `reply(line)`.
fn serve(listener: UnixListener, reply: impl Fn(String) -> Vec<u8> + Send + 'static) {
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let (r, mut w) = s.into_split();
        let mut lines = BufReader::new(r).lines();
        while let Some(l) = lines.next_line().await.unwrap() {
            w.write_all(&reply(l)).await.unwrap();
        }
    });
}

#[tokio::test]
async fn call_roundtrip_ok_and_err() {
    let dir = tempdir().unwrap();
    let sock = dir.path().join("s.sock");
    let uid = current_uid(dir.path());
    serve(UnixListener::bind(&sock).unwrap(), |line| {
        let v: Value = serde_json::from_str(&line).unwrap();
        let resp = if v["op"] == "ping" {
            json!({"ok":true,"result":{"pong":true}})
        } else {
            json!({"ok":false,"error":{"code":"unknown_realm","message":"no such realm"}})
        };
        format!("{resp}\n").into_bytes()
    });
    let mut c = SignerClient::connect_with_timeouts(
        &sock,
        uid,
        Duration::from_secs(1),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(
        c.call(SignerRequest::Ping {}).await.unwrap(),
        json!({"pong":true})
    );
    let e = c
        .call(SignerRequest::KeyList { realm_id: rid() })
        .await
        .unwrap_err();
    assert!(
        e.to_string().contains("unknown_realm") && e.to_string().contains("no such realm"),
        "{e}"
    );
}

/// A client wired to a stub that answers every request with `reply`.
async fn stub_client(dir: &std::path::Path, reply: &'static str) -> SignerClient {
    let sock = dir.join("s.sock");
    let uid = current_uid(dir);
    serve(UnixListener::bind(&sock).unwrap(), move |_| {
        format!("{reply}\n").into_bytes()
    });
    SignerClient::connect_with_timeouts(&sock, uid, Duration::from_secs(1), Duration::from_secs(5))
        .await
        .unwrap()
}

#[tokio::test]
async fn refusal_code_survives_the_wire() {
    let dir = tempdir().unwrap();
    let mut c = stub_client(
        dir.path(),
        r#"{"ok":false,"error":{"code":"throttled","message":"x"}}"#,
    )
    .await;
    match c.call(SignerRequest::Ping {}).await.unwrap_err() {
        CallError::Refused { code, message } => {
            assert_eq!(code, SignerCode::Throttled);
            assert_eq!(message, "x");
        }
        other => panic!("expected a refusal, got {other}"),
    }
    // A refusal is an answer: the connection stays usable.
    assert!(matches!(
        c.call(SignerRequest::Ping {}).await.unwrap_err(),
        CallError::Refused { .. }
    ));
    let te: NbmError = CallError::Refused {
        code: SignerCode::Throttled,
        message: "x".into(),
    }
    .into();
    assert_eq!(te.code, nbm_types::ErrorCode::Internal);
    assert_eq!(te.message, "signer refused (throttled): x");
}

#[tokio::test]
async fn unknown_code_marks_broken() {
    let dir = tempdir().unwrap();
    let mut c = stub_client(
        dir.path(),
        r#"{"ok":false,"error":{"code":"no_such_code","message":"x"}}"#,
    )
    .await;
    let e = c.call(SignerRequest::Ping {}).await.unwrap_err();
    assert!(matches!(e, CallError::Transport(_)), "{e}");
    assert!(e.to_string().contains("malformed"), "{e}");
    let e = c.call(SignerRequest::Ping {}).await.unwrap_err();
    assert!(e.to_string().contains("broken"), "{e}");
}

#[test]
fn signer_code_strings_match_serde() {
    for c in SignerCode::ALL {
        assert_eq!(serde_json::to_value(c).unwrap(), json!(c.as_str()));
    }
    assert_eq!(SignerCode::ALL.len(), 14);
}

#[tokio::test]
async fn oversized_response_line_is_an_error() {
    let dir = tempdir().unwrap();
    let sock = dir.path().join("s.sock");
    let uid = current_uid(dir.path());
    serve(UnixListener::bind(&sock).unwrap(), |_| {
        let mut v = vec![b'x'; 70 * 1024];
        v.push(b'\n');
        v
    });
    let mut c = SignerClient::connect_with_timeouts(
        &sock,
        uid,
        Duration::from_secs(1),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let e = c.call(SignerRequest::Ping {}).await.unwrap_err();
    assert!(e.to_string().contains("64 KiB"), "{e}");
}

#[tokio::test]
async fn stalled_partial_line_times_out_then_broken() {
    let dir = tempdir().unwrap();
    let sock = dir.path().join("s.sock");
    let uid = current_uid(dir.path());
    let listener = UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let (r, mut w) = s.into_split();
        let mut lines = BufReader::new(r).lines();
        let _ = lines.next_line().await;
        w.write_all(b"{\"ok\":tr").await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await; // hold open
    });
    let mut c = SignerClient::connect_with_timeouts(
        &sock,
        uid,
        Duration::from_secs(1),
        Duration::from_millis(300),
    )
    .await
    .unwrap();
    let t = std::time::Instant::now();
    let e = c.call(SignerRequest::Ping {}).await.unwrap_err();
    assert!(t.elapsed() < Duration::from_secs(3));
    let m = e.to_string();
    assert!(m.contains("s.sock") && m.contains("`ping`"), "{m}");
    let t = std::time::Instant::now();
    let e = c.call(SignerRequest::Ping {}).await.unwrap_err();
    assert!(t.elapsed() < Duration::from_millis(100));
    assert!(
        e.to_string().contains("reconnect") || e.to_string().contains("broken"),
        "{e}"
    );
}

#[test]
fn op_name_is_the_wire_op_tag() {
    for (req, wire) in cases() {
        assert_eq!(req.op_name(), wire["op"].as_str().unwrap(), "{req:?}");
    }
}
