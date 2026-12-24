//! The authorization-code grant (R02 code half, R06, R12, R16) and token minting, on the shared
//! `Shop` fixture; every token is verified with `jsonwebtoken` against the realm's configured
//! key.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
use crate::ceremony::harness::Front;
use crate::oidc::harness::{app_client, verify_jws};
use crate::oidc::shop::{assert_invalid_grant, keys, log_text, set, shop, CB, CB2, VERIFIER};
use axum::http::StatusCode;
use nbm_store::sessions::{self, EndReason, EndScope};
use nbm_store::{write_config, RoleEntry, RoleState};
use nbm_types::{Clock, RoleName, Ulid};

#[tokio::test]
async fn code_exchange_returns_verified_tokens() {
    let mut s = shop().await;
    let code = s.code("openid profile").await;
    let (status, v, h) = s.exchange(&code).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(
        keys(&v),
        set(&[
            "access_token",
            "expires_in",
            "id_token",
            "refresh_token",
            "scope",
            "token_type"
        ])
    );
    assert_eq!(v["token_type"], "Bearer");
    assert_eq!(v["expires_in"], 300);
    assert_eq!(v["scope"], "openid profile");
    let f = &s.front;
    let now = f.clock.now();
    let id_token = v["id_token"].as_str().unwrap();
    let kid = jsonwebtoken::decode_header(id_token).unwrap().kid.unwrap();
    assert_eq!(kid, f.config().keys[0].kid);
    let id = verify_jws(f, id_token, "JWT");
    let want = [
        "iss",
        "sub",
        "aud",
        "azp",
        "exp",
        "iat",
        "auth_time",
        "nonce",
        "amr",
        "sid",
        "name",
        "roles",
    ];
    assert_eq!(keys(&id), set(&want));
    let client = s.client.to_string();
    assert_eq!(id["iss"], f.config().realm.issuer);
    assert_eq!(id["sub"], s.user.to_string());
    assert_eq!(
        (&id["aud"], &id["azp"]),
        (&client.clone().into(), &client.clone().into())
    );
    assert_eq!(id["sid"], f.sql_text("SELECT public_sid FROM sessions"));
    assert_eq!(id["amr"], serde_json::json!(["hwk", "user"]));
    assert_eq!(
        (id["iat"].as_i64(), id["exp"].as_i64()),
        (Some(now), Some(now + 300))
    );
    assert_eq!(id["auth_time"], now - 10);
    assert_eq!(id["nonce"], "n0");
    assert_eq!(id["name"], "Ann");
    assert_eq!(id["roles"], serde_json::json!([]));
    let at = verify_jws(f, v["access_token"].as_str().unwrap(), "at+jwt");
    let want = [
        "iss",
        "sub",
        "aud",
        "client_id",
        "exp",
        "iat",
        "jti",
        "scope",
        "auth_time",
        "roles",
        "gid",
        "sid",
    ];
    assert_eq!(keys(&at), set(&want));
    assert_eq!(
        (&at["aud"], &at["client_id"]),
        (&client.clone().into(), &client.into())
    );
    assert_eq!(at["gid"], f.sql_text("SELECT public_gid FROM families"));
    assert_eq!(at["sid"], id["sid"]);
    assert_eq!(
        at["exp"].as_i64().unwrap() - at["iat"].as_i64().unwrap(),
        300
    );
    assert!(Ulid::parse(at["jti"].as_str().unwrap()).is_ok());
    assert_eq!(at["scope"], "openid profile");
    assert_eq!(
        f.query_i64("SELECT credential_id FROM families"),
        f.query_i64("SELECT credential_id FROM sessions")
    );
    assert_eq!(f.query_i64("SELECT offline FROM families"), 0);
    let refresh = v["refresh_token"].as_str().unwrap();
    assert_eq!(refresh.strip_prefix("nbmrt_").unwrap().len(), 43);
    let hash = <sha2::Sha256 as sha2::Digest>::digest(refresh.as_bytes()).to_vec();
    assert_eq!(f.sql_blobs("SELECT token_hash FROM refresh_tokens"), [hash]);
    let logged = log_text(f);
    assert!(!logged.contains("nbmrt_") && !logged.contains("eyJ") && !logged.contains(&code));
}

#[tokio::test]
async fn offline_access_grant_is_offline_family_without_sid_in_at() {
    let mut s = shop().await;
    let code = s.code("openid offline_access").await;
    let (status, v, _) = s.exchange(&code).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["scope"], "openid offline_access");
    let id = verify_jws(&s.front, v["id_token"].as_str().unwrap(), "JWT");
    let at = verify_jws(&s.front, v["access_token"].as_str().unwrap(), "at+jwt");
    assert!(id.get("sid").is_some(), "the ID token names the session");
    assert!(
        at.get("sid").is_none(),
        "an offline access token is not session-bound"
    );
    assert_eq!(s.front.query_i64("SELECT offline FROM families"), 1);
}

#[tokio::test]
async fn profile_adds_name_only_when_granted() {
    let mut s = shop().await;
    let code = s.code("openid").await;
    let (_, v, _) = s.exchange(&code).await;
    let id = verify_jws(&s.front, v["id_token"].as_str().unwrap(), "JWT");
    assert!(id.get("name").is_none(), "{id}");
    let code = s.code("openid profile").await;
    let (_, v, _) = s.exchange(&code).await;
    let id = verify_jws(&s.front, v["id_token"].as_str().unwrap(), "JWT");
    assert_eq!(id["name"], "Ann");
}

#[tokio::test]
async fn r02_other_clients_code_refused_and_no_family() {
    let mut s = shop().await;
    let (b, b_secret) = app_client(&s.front, "blog", CB);
    let code = s.code("openid").await;
    let b_id = b.to_string();
    let over = [
        ("client_id", Some(b_id.as_str())),
        ("client_secret", Some(b_secret.as_str())),
    ];
    assert_invalid_grant(&s.post(s.form(&code, &over), None).await);
    assert_eq!(s.families(), 0);
    assert_invalid_grant(&s.exchange(&code).await);
    assert_eq!(s.families(), 0);
}

#[tokio::test]
async fn r12_redirect_uri_must_match_exactly() {
    let mut s = shop().await;
    for other in [CB2, "https://shop.example.com/auth/callback/"] {
        let code = s.code("openid").await;
        let got = s
            .post(s.form(&code, &[("redirect_uri", Some(other))]), None)
            .await;
        assert_invalid_grant(&got);
    }
    let code = s.code_for("openid", CB2).await;
    assert_invalid_grant(&s.exchange(&code).await);
    assert_eq!(s.families(), 0);
}

#[tokio::test]
async fn r06_wrong_or_malformed_verifier_refused() {
    let mut s = shop().await;
    let wrong = "A".repeat(43);
    let short = VERIFIER.get(..42).unwrap();
    let plus = format!("{short}+");
    for bad in [wrong.as_str(), short, plus.as_str()] {
        let code = s.code("openid").await;
        let got = s
            .post(s.form(&code, &[("code_verifier", Some(bad))]), None)
            .await;
        assert_invalid_grant(&got);
        assert_eq!(s.front.query_i64("SELECT count(*) FROM codes"), 0);
        assert_invalid_grant(&s.exchange(&code).await);
    }
    assert_eq!(s.families(), 0);
}

#[tokio::test]
async fn code_consumed_even_when_client_auth_fails() {
    let mut s = shop().await;
    let code = s.code("openid").await;
    let wrong = format!("nbmcs_{}", "A".repeat(43));
    let got = s
        .post(s.form(&code, &[("client_secret", Some(&wrong))]), None)
        .await;
    assert_eq!(got.0, StatusCode::UNAUTHORIZED, "{:?}", got.1);
    assert_eq!(got.1["error"], "invalid_client");
    assert_invalid_grant(&s.exchange(&code).await);
}

/// A code row that does not parse answers `503` and is still consumed (fail closed).
#[tokio::test]
async fn tampered_code_row_is_consumed() {
    let mut s = shop().await;
    let code = s.code("openid").await;
    s.front.sql("UPDATE codes SET client_id = 'garbage'");
    let got = s.exchange(&code).await;
    assert_eq!(got.0, StatusCode::SERVICE_UNAVAILABLE, "{:?}", got.1);
    assert_eq!(got.1["error"], "temporarily_unavailable");
    assert_eq!(s.front.query_i64("SELECT count(*) FROM codes"), 0);
    assert_eq!(s.families(), 0);
}

#[tokio::test]
async fn missing_parameter_is_invalid_request_and_consumes() {
    let mut s = shop().await;
    for name in ["redirect_uri", "code_verifier", "code"] {
        let code = s.code("openid").await;
        let got = s.post(s.form(&code, &[(name, None)]), None).await;
        assert_eq!(got.0, StatusCode::BAD_REQUEST, "{:?}", got.1);
        assert_eq!(got.1["error"], "invalid_request", "{name}");
        if name != "code" {
            assert_invalid_grant(&s.exchange(&code).await);
        }
    }
}

#[tokio::test]
async fn expired_code_refused() {
    let mut s = shop().await;
    let code = s.code("openid").await;
    s.front.clock.advance(61);
    assert_invalid_grant(&s.exchange(&code).await);
    assert_eq!(s.families(), 0);
}

#[tokio::test]
async fn session_ended_before_exchange_refused() {
    let mut s = shop().await;
    // The user is disabled: the code survives, the session re-check refuses it.
    let code = s.code("openid").await;
    s.front.sql("UPDATE users SET state = 'disabled'");
    assert_invalid_grant(&s.exchange(&code).await);
    s.front.sql("UPDATE users SET state = 'active'");
    // The session row is ended without its codes being removed.
    let code = s.code("openid").await;
    s.front.sql(&format!(
        "UPDATE sessions SET ended_at = {}",
        s.front.clock.now()
    ));
    assert_invalid_grant(&s.exchange(&code).await);
    s.front.sql("UPDATE sessions SET ended_at = NULL");
    // Sign out everywhere, as the account page does it.
    let code = s.code("openid").await;
    let (user, now) = (s.user, s.front.clock.now());
    let realm = s.front.realm().await;
    realm
        .store
        .write(move |tx| {
            sessions::end(tx, EndScope::User(&user), EndReason::SignoutEverywhere, now)
        })
        .await
        .unwrap();
    assert_invalid_grant(&s.exchange(&code).await);
    assert_eq!(s.families(), 0);
}

#[tokio::test]
async fn code_race_one_winner_one_family() {
    let mut s = shop().await;
    let code = s.code("openid").await;
    let (a, b) = tokio::join!(s.exchange(&code), s.exchange(&code));
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::BAD_REQUEST]);
    let loser = if a.0 == StatusCode::OK { &b } else { &a };
    assert_invalid_grant(loser);
    assert_eq!(s.families(), 1);
}

#[tokio::test]
async fn signer_down_at_token_fails_closed() {
    let mut s = shop().await;
    let code = s.code("openid").await;
    std::fs::remove_file(s.front.env.paths.signer_sock()).unwrap();
    let (status, v, h) = s.exchange(&code).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["error"], "temporarily_unavailable");
    assert_eq!(h["cache-control"], "no-store");
    let f = &s.front;
    assert_eq!(f.query_i64("SELECT count(*) FROM codes"), 0);
    assert_eq!(s.families(), 1);
    assert_eq!(
        f.sql_text("SELECT revoke_reason FROM families"),
        "not_delivered"
    );
    assert!(f.query_i64("SELECT revoked_at FROM families") > 0);
    let logged = log_text(f);
    assert!(!logged.contains("nbmrt_") && !logged.contains("eyJ") && !logged.contains(&code));
    assert_invalid_grant(&s.exchange(&code).await);
}

#[tokio::test]
async fn r16_dpop_header_changes_nothing() {
    let mut s = shop().await;
    let code = s.code("openid").await;
    let plain = s.exchange(&code).await;
    let code = s.code("openid").await;
    let dpop = s
        .post(
            s.form(&code, &[]),
            Some(("dpop", "eyJhbGciOiJFUzI1NiJ9.e30.sig")),
        )
        .await;
    assert_eq!((plain.0, dpop.0), (StatusCode::OK, StatusCode::OK));
    assert_eq!(keys(&plain.1), keys(&dpop.1));
    assert_eq!(dpop.1["token_type"], "Bearer");
    verify_jws(&s.front, dpop.1["access_token"].as_str().unwrap(), "at+jwt");
}

#[tokio::test]
async fn token_roles_follow_allowed_and_active() {
    let mut s = shop().await;
    let role = |n: &str| RoleName::parse(n).unwrap();
    let mut cfg = (*s.front.config()).clone();
    for (name, state) in [
        ("zeta", RoleState::Active),
        ("old", RoleState::Disabled),
        ("extra", RoleState::Active),
    ] {
        cfg.roles.push(RoleEntry {
            name: role(name),
            state,
            disabled_at: None,
            created_at: 1,
        });
    }
    let c = cfg
        .clients
        .iter_mut()
        .find(|c| c.client_id == s.client)
        .unwrap();
    c.allowed_roles = vec![role("zeta"), role("staff"), role("old")];
    write_config(&s.front.env.paths.config_dir(), &cfg).unwrap();
    for r in ["zeta", "staff", "old", "extra"] {
        s.front.sql(&format!(
            "INSERT INTO user_roles VALUES ('{}', '{r}')",
            s.user
        ));
    }
    let code = s.code("openid").await;
    let (status, v, _) = s.exchange(&code).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let want = serde_json::json!(["staff", "zeta"]);
    assert_eq!(
        verify_jws(&s.front, v["id_token"].as_str().unwrap(), "JWT")["roles"],
        want
    );
    assert_eq!(
        verify_jws(&s.front, v["access_token"].as_str().unwrap(), "at+jwt")["roles"],
        want
    );
}

/// Replaces the signer with one that answers every request with `line` (a JSON wire line).
fn signer_answering(front: &Front, line: &'static str) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let sock = front.env.paths.signer_sock();
    std::fs::remove_file(&sock).unwrap();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (read, mut write) = conn.into_split();
                let mut lines = BufReader::new(read).lines();
                while let Ok(Some(_)) = lines.next_line().await {
                    write
                        .write_all(format!("{line}\n").as_bytes())
                        .await
                        .unwrap();
                }
            });
        }
    });
}

/// The signer refusing, or answering without a token: `503`, the code spent, the family
/// revoked `not_delivered`.
#[tokio::test]
async fn signer_refusal_or_no_token_fails_closed() {
    for line in [
        r#"{"ok":false,"error":{"code":"no_active_key","message":"no active key"}}"#,
        r#"{"ok":true,"result":{}}"#,
    ] {
        let mut s = shop().await;
        let code = s.code("openid").await;
        signer_answering(&s.front, line);
        let (status, v, h) = s.exchange(&code).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{line}: {v}");
        assert_eq!(v["error"], "temporarily_unavailable");
        assert_eq!(h["cache-control"], "no-store");
        let f = &s.front;
        assert_eq!(f.query_i64("SELECT count(*) FROM codes"), 0, "{line}");
        assert_eq!(s.families(), 1);
        assert_eq!(
            f.sql_text("SELECT revoke_reason FROM families"),
            "not_delivered"
        );
        let logged = log_text(f);
        assert!(
            !logged.contains("nbmrt_") && !logged.contains(&code),
            "{line}"
        );
        assert_invalid_grant(&s.exchange(&code).await);
    }
}

/// A member holds at most `MAX_LIVE_FAMILIES_PER_CLIENT` working families for one app: a
/// code exchange past it removes their least recently used, and families of other apps and
/// ones already ended are left alone.
#[tokio::test]
async fn code_exchange_past_the_family_limit_ends_the_oldest() {
    use nbm_store::families::MAX_LIVE_FAMILIES_PER_CLIENT;
    let mut s = shop().await;
    let code = s.code("openid").await;
    assert_eq!(s.exchange(&code).await.0, StatusCode::OK);
    // 129 older working families beside the first, one ended family and one of another app.
    s.front.sql(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 131) \
         INSERT INTO families SELECT 'old' || i, printf('01jf9000000000000000%06d', i), \
         CASE WHEN i = 131 THEN 'cl_01jf0000000000000000000099' ELSE client_id END, \
         user_id, session_hash, credential_id, offline, scope, created_at - 1000 - i, \
         idle_expires_at, absolute_expires_at, \
         CASE WHEN i = 130 THEN 1 END, CASE WHEN i = 130 THEN 'revoked' END \
         FROM n, (SELECT * FROM families LIMIT 1)",
    );
    let live = |s: &crate::oidc::shop::Shop| {
        s.front.query_i64(&format!(
            "SELECT count(*) FROM families WHERE revoked_at IS NULL AND client_id = '{}'",
            s.client
        ))
    };
    assert_eq!(live(&s), 130);
    let code = s.code("openid").await;
    assert_eq!(s.exchange(&code).await.0, StatusCode::OK);
    assert_eq!(live(&s), MAX_LIVE_FAMILIES_PER_CLIENT);
    let ended = "SELECT group_concat(id) FROM (SELECT 'old' || value AS id FROM \
                 (SELECT 127 AS value UNION ALL SELECT 128 UNION ALL SELECT 129) \
                 WHERE id NOT IN (SELECT family_id FROM families) ORDER BY value)";
    assert_eq!(s.front.sql_text(ended), "old127,old128,old129");
    assert_eq!(
        s.front.query_i64(
            "SELECT count(*) FROM refresh_tokens WHERE family_id NOT IN \
             (SELECT family_id FROM families)"
        ),
        0
    );
    assert_eq!(
        s.front.query_i64(
            "SELECT count(*) FROM families WHERE family_id = 'old131' AND revoked_at IS NULL"
        ),
        1
    );
    assert!(log_text(&s.front).contains("family_limit_reached"));
}
