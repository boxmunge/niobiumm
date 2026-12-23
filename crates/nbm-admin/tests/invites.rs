#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! `invite.create` and `member.list` (contract §6.11, §6.12).
mod common;
use common::apply::*;
use common::hex;
use nbm_testkit::seed::member_sql;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Instant;

const A: &str = "01jf1000000000000000000001";
const B: &str = "01jf1000000000000000000002";
const C: &str = "01jf1000000000000000000003";

impl Live {
    async fn shop_id(&self) -> String {
        self.create_shop().await["realm_id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn invite(&self, args: Value) -> Value {
        self.admin.call("invite.create", args).await
    }

    async fn members(&self, realm: &str) -> Value {
        self.admin
            .call("member.list", json!({"realm": realm}))
            .await
    }

    fn sql(&self, realm_id: &str, sql: &str) {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        c.execute_batch(sql).unwrap();
    }

    /// The invite row as JSON (`token_hash` as hex).
    fn invite_row(&self, realm_id: &str, invite_id: &str) -> Value {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        c.query_row(
            "SELECT token_hash, roles, realm_admin, name_hint, for_user_id, created_by, \
             created_at, expires_at FROM invites WHERE invite_id = ?1",
            [invite_id],
            |r| {
                Ok(json!({
                    "token_hash": hex(&r.get::<_, Vec<u8>>(0)?),
                    "roles": r.get::<_, String>(1)?,
                    "realm_admin": r.get::<_, i64>(2)?,
                    "name_hint": r.get::<_, Option<String>>(3)?,
                    "for_user_id": r.get::<_, Option<String>>(4)?,
                    "created_by": r.get::<_, String>(5)?,
                    "created_at": r.get::<_, i64>(6)?,
                    "expires_at": r.get::<_, i64>(7)?,
                }))
            },
        )
        .unwrap()
    }
}

/// The token in an invite URL (its fragment).
fn token(url: &str) -> String {
    url.split_once('#').unwrap().1.to_owned()
}

fn sha_hex(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes()))
}

/// Every regular file under `dir`, recursively.
fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let t = e.file_type().unwrap();
        if t.is_dir() {
            files(&e.path(), out);
        } else if t.is_file() {
            out.push(e.path());
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn invite_create_defaults() {
    let l = live().await;
    let id = l.shop_id().await;
    let r = ok("invite.create", &l.invite(json!({"realm": "shop"})).await);
    let url = r["url"].as_str().unwrap();
    assert!(
        url.starts_with("https://auth.example.com/r/shop/invite#nbmiv_"),
        "{url}"
    );
    let row = l.invite_row(&id, r["invite_id"].as_str().unwrap());
    assert_eq!(
        row["expires_at"].as_i64().unwrap() - row["created_at"].as_i64().unwrap(),
        259_200
    );
    assert_eq!(row["token_hash"], sha_hex(&token(url)));
    assert_eq!(row["roles"], "[]");
    assert_eq!(row["realm_admin"], 0);
    assert_eq!(row["for_user_id"], Value::Null);
    assert_eq!(row["name_hint"], Value::Null);
    assert_eq!(row["created_by"], "operator:test");
    // Two invites never share a token.
    let r2 = ok("invite.create", &l.invite(json!({"realm": "shop"})).await);
    assert_ne!(r2["url"], r["url"]);
    assert_ne!(r2["invite_id"], r["invite_id"]);
}

#[tokio::test]
async fn invite_create_roles_must_be_active() {
    let l = live().await;
    l.create_shop().await;
    let mut spec = shop_spec();
    spec["roles"] = json!(["admin", "member", "editor"]);
    ok("realm.apply", &l.apply(args("shop", 1, spec, None)).await);
    let spec = json!({"auth_host": "auth.example.com", "display_name": "Shop",
                      "retire_roles": ["editor"]});
    ok("realm.apply", &l.apply(args("shop", 2, spec, None)).await);
    for (roles, field) in [
        (json!(["editor"]), "/args/roles/0"),
        (json!(["nope"]), "/args/roles/0"),
        (json!(["member", "member"]), "/args/roles/1"),
        (json!(["admin", "editor"]), "/args/roles/1"),
    ] {
        let v = l
            .invite(json!({"realm": "shop", "roles": roles.clone()}))
            .await;
        assert_eq!(
            refused(&v),
            ("invalid_value".into(), Some(field.into())),
            "{roles}"
        );
    }
    let r = ok(
        "invite.create",
        &l.invite(json!({"realm": "shop", "roles": ["member", "admin"]}))
            .await,
    );
    assert!(r["invite_id"].as_str().unwrap().starts_with("inv_"));
}

#[tokio::test]
async fn invite_create_ttl_and_name_hint_rules() {
    let l = live().await;
    let id = l.shop_id().await;
    for ttl in [599, 1_209_601] {
        let v = l.invite(json!({"realm": "shop", "ttl_seconds": ttl})).await;
        assert_eq!(
            refused(&v),
            ("invalid_value".into(), Some("/args/ttl_seconds".into()))
        );
    }
    for hint in [String::new(), "a".repeat(65), "a\u{7}b".into()] {
        let v = l.invite(json!({"realm": "shop", "name_hint": hint})).await;
        assert_eq!(
            refused(&v),
            ("invalid_value".into(), Some("/args/name_hint".into()))
        );
        assert!(!v.to_string().contains("aaaaaaaaaa"), "the hint is echoed");
    }
    let r = ok(
        "invite.create",
        &l.invite(json!({"realm": "shop", "name_hint": "e\u{301}", "ttl_seconds": 600}))
            .await,
    );
    let row = l.invite_row(&id, r["invite_id"].as_str().unwrap());
    assert_eq!(row["name_hint"], "\u{e9}");
    assert_eq!(
        row["expires_at"].as_i64().unwrap() - row["created_at"].as_i64().unwrap(),
        600
    );
}

#[tokio::test]
async fn invite_create_journals_nothing_audits_once() {
    let l = live().await;
    let id = l.shop_id().await;
    let (lines, audits) = (l.journal_lines(&id).len(), l.audit(&id).len());
    let r = ok(
        "invite.create",
        &l.invite(
            json!({"realm": "shop", "roles": ["member"], "realm_admin": true,
                         "name_hint": "Sam"}),
        )
        .await,
    );
    assert_eq!(l.journal_lines(&id).len(), lines);
    let audit = l.audit(&id);
    assert_eq!(audit.len(), audits + 1);
    let (event, details) = audit.last().unwrap();
    assert_eq!(event, "invite.created");
    let c = rusqlite::Connection::open(l.env.store_path(&id)).unwrap();
    let who: (String, Option<String>, Option<String>) = c
        .query_row(
            "SELECT actor_kind, actor_id, target FROM audit WHERE event = 'invite.created'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        who,
        (
            "admin_socket".to_owned(),
            Some("operator:test".to_owned()),
            Some(id.clone())
        )
    );
    assert_eq!(
        details,
        &json!({"invite_id": r["invite_id"], "roles": ["member"], "realm_admin": true,
                "expires_at": r["expires_at"], "for_user_id": null})
    );
    let url = r["url"].as_str().unwrap();
    let text = details.to_string();
    assert!(!text.contains("nbmiv_") && !text.contains(&sha_hex(&token(url))));
    assert!(!l.env.lib(&format!("witness/{id}.intent")).exists());
}

#[tokio::test]
async fn invite_token_text_reaches_no_file() {
    let l = live().await;
    let id = l.shop_id().await;
    let r = ok("invite.create", &l.invite(json!({"realm": "shop"})).await);
    let tok = token(r["url"].as_str().unwrap());
    let hash_hex = sha_hex(&tok);
    let mut all = Vec::new();
    files(&l.env.root, &mut all);
    assert!(all.iter().any(|p| p.ends_with(format!("{id}.jsonl"))));
    // The raw 32-byte hash is the store's column value: it appears in the database files
    // (main or write-ahead log) and nowhere else.
    let raw = Sha256::digest(tok.as_bytes());
    let holders: Vec<_> = all
        .iter()
        .filter(|p| contains(&std::fs::read(p).unwrap(), raw.as_slice()))
        .collect();
    assert!(!holders.is_empty(), "the store holds the hash");
    for p in holders {
        let name = p.file_name().unwrap().to_string_lossy();
        assert!(
            name.ends_with(".sqlite") || name.ends_with(".sqlite-wal"),
            "{} holds the raw hash",
            p.display()
        );
    }
    for p in all {
        let bytes = std::fs::read(&p).unwrap();
        for needle in [b"nbmiv_".as_slice(), tok.as_bytes(), hash_hex.as_bytes()] {
            assert!(
                !contains(&bytes, needle),
                "{} holds token text",
                p.display()
            );
        }
    }
}

#[tokio::test]
async fn invite_create_refused_while_intent_open() {
    let l = live().await;
    let id = l.shop_id().await;
    let intent = l.env.lib(&format!("witness/{id}.intent"));
    std::fs::write(&intent, b"{}").unwrap();
    let v = l.invite(json!({"realm": "shop"})).await;
    std::fs::remove_file(&intent).unwrap();
    assert_eq!(refused(&v), ("conflict".into(), Some("/args/realm".into())));
    let c = rusqlite::Connection::open(l.env.store_path(&id)).unwrap();
    let n: i64 = c
        .query_row("SELECT COUNT(*) FROM invites", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn realm_admin_invite_works_with_no_admins() {
    let l = live().await;
    let id = l.shop_id().await;
    let r = ok(
        "invite.create",
        &l.invite(json!({"realm": "shop", "realm_admin": true}))
            .await,
    );
    assert_eq!(
        l.invite_row(&id, r["invite_id"].as_str().unwrap())["realm_admin"],
        1
    );
}

#[tokio::test]
async fn member_list_shape_and_order() {
    let l = live().await;
    let id = l.shop_id().await;
    let empty = ok("member.list", &l.members("shop").await);
    assert_eq!(empty, json!({"members": [], "pending_invites": []}));
    let sql = [
        member_sql(A, "Ann", true, 2, 30),
        member_sql(B, "Bob", false, 0, 10),
        member_sql(C, "Cy", false, 1, 20),
        format!(
            "UPDATE users SET state = 'disabled' WHERE user_id = '{B}';\n\
             UPDATE credentials SET last_used_at = 86400 WHERE user_id = '{A}' AND id = 2;\n\
             INSERT INTO user_roles VALUES ('{A}', 'member'), ('{A}', 'admin');\n\
             INSERT INTO invites (invite_id, token_hash, roles, realm_admin, for_user_id, \
             created_by, created_at, expires_at) VALUES ('inv_01jf7700000000000000000009', \
             randomblob(32), '[]', 0, NULL, 'x', 1, 2);"
        ),
    ]
    .concat();
    l.sql(&id, &sql);
    let inv = ok(
        "invite.create",
        &l.invite(json!({"realm": "shop", "roles": ["member"]}))
            .await,
    );
    let r = ok("member.list", &l.members("shop").await);
    let m = r["members"].as_array().unwrap();
    let ids: Vec<_> = m.iter().map(|x| x["user_id"].as_str().unwrap()).collect();
    assert_eq!(ids, [B, C, A]);
    assert_eq!(
        m[2],
        json!({"user_id": A, "display_name": "Ann", "state": "active",
               "roles": ["admin", "member"], "realm_admin": true, "passkeys": 2,
               "last_sign_in_at": "1970-01-02T00:00:00Z",
               "created_at": "1970-01-01T00:00:30Z"})
    );
    assert_eq!(m[0]["state"], "disabled");
    assert_eq!(m[0]["passkeys"], 0);
    assert_eq!(m[0]["last_sign_in_at"], Value::Null);
    assert_eq!(m[1]["passkeys"], 1);
    assert_eq!(
        r["pending_invites"],
        json!([{"invite_id": inv["invite_id"], "roles": ["member"], "realm_admin": false,
                "expires_at": inv["expires_at"], "for_user_id": null}])
    );
}

#[tokio::test]
async fn member_list_refuses_forged_row() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(&id, &member_sql(A, "Ann", false, 0, 1));
    for (forge, undo) in [
        (
            format!(
                "PRAGMA ignore_check_constraints = ON; \
                 UPDATE users SET state = 'bogus' WHERE user_id = '{A}';"
            ),
            format!(
                "PRAGMA ignore_check_constraints = ON; \
                 UPDATE users SET state = 'active' WHERE user_id = '{A}';"
            ),
        ),
        (
            "PRAGMA ignore_check_constraints = ON; INSERT INTO invites (invite_id, token_hash, \
             roles, realm_admin, created_by, created_at, expires_at) VALUES \
             ('inv_01jf7700000000000000000009', randomblob(32), 'x', 0, 'x', 1, 99999999999);"
                .to_owned(),
            "DELETE FROM invites;".to_owned(),
        ),
    ] {
        l.sql(&id, &forge);
        let v = l.members("shop").await;
        let (code, _) = refused(&v);
        assert_ne!(code, "internal", "{v}");
        assert!(v.get("result").is_none() && !v.to_string().contains("\"members\""));
        l.sql(&id, &undo);
        ok("member.list", &l.members("shop").await);
    }
}

#[tokio::test]
async fn member_list_unknown_realm() {
    let l = live().await;
    let v = l.members("nope").await;
    assert_eq!(
        refused(&v),
        ("realm_not_found".into(), Some("/args/realm".into()))
    );
}

#[tokio::test]
async fn member_list_1000_members_timed() {
    let l = live().await;
    let id = l.shop_id().await;
    let sql: String = (0..1000)
        .map(|n| member_sql(&format!("01jf2{n:021}"), "Member", n % 7 == 0, 1, n))
        .collect();
    l.sql(&id, &format!("BEGIN; {sql} COMMIT;"));
    let start = Instant::now();
    let r = ok("member.list", &l.members("shop").await);
    println!("member.list over 1000 members: {:?}", start.elapsed());
    assert_eq!(r["members"].as_array().unwrap().len(), 1000);
}

#[tokio::test]
async fn member_list_refuses_an_answer_longer_than_one_line() {
    let l = live().await;
    let id = l.shop_id().await;
    let name = "N".repeat(64);
    let roles: Vec<String> = (0..64).map(|r| format!("r{r:031}")).collect();
    let add = |from: usize, to: usize| -> String {
        let mut s = String::from("BEGIN;");
        for n in from..to {
            let u = format!("01jf3{n:021}");
            s.push_str(&member_sql(&u, &name, false, 1, i64::try_from(n).unwrap()));
            for r in &roles {
                s.push_str(&format!("INSERT INTO user_roles VALUES ('{u}', '{r}');"));
            }
        }
        s + "COMMIT;"
    };
    l.sql(&id, &add(0, 100));
    let v = l.members("shop").await;
    assert!(v.to_string().len() <= 524_288);
    assert_eq!(
        ok("member.list", &v)["members"].as_array().unwrap().len(),
        100
    );
    l.sql(&id, &add(100, 300));
    let v = l.members("shop").await;
    assert_eq!(refused(&v), ("cap_exceeded".into(), None), "{v}");
    assert!(!v.to_string().contains(&name), "{v}");
}

/// Removes the realm's configuration file: the realm is no longer `ready`.
fn break_realm(l: &Live, id: &str) {
    std::fs::remove_file(l.env.lib(&format!("config/{id}.json"))).unwrap();
}

#[tokio::test]
async fn invite_create_refused_when_realm_not_ready() {
    let l = live().await;
    let id = l.shop_id().await;
    break_realm(&l, &id);
    let v = l.invite(json!({"realm": "shop"})).await;
    assert_eq!(refused(&v).0, "realm_not_ready", "{v}");
    let c = rusqlite::Connection::open(l.env.store_path(&id)).unwrap();
    let n: i64 = c
        .query_row("SELECT COUNT(*) FROM invites", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn member_list_refused_when_realm_not_ready() {
    let l = live().await;
    let id = l.shop_id().await;
    l.sql(&id, &member_sql(A, "Ann", false, 0, 1));
    break_realm(&l, &id);
    let v = l.members("shop").await;
    assert_eq!(refused(&v).0, "realm_not_ready", "{v}");
    assert!(!v.to_string().contains("Ann"), "{v}");
}
