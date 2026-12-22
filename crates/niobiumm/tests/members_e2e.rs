#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Member ops end to end: the real binary runs `invite.create`, `member.list` and the member
//! state ops, and nothing it writes outside the realm store (logs, journal, witness,
//! configuration) names a member, a name hint or an invite token; the audit rows hold no
//! token or hash either.
mod support;
use nbm_testkit::seed::member_sql;
use nbm_testkit::{Harness, Role};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use support::*;

const ADMIN_USER: &str = "01jf1000000000000000000001";
const MEMBER_USER: &str = "01jf1000000000000000000002";
const ADMIN_NAME: &str = "Zebedee Quillfeather";
const MEMBER_NAME: &str = "Ottoline Marchbanks";
const HINT: &str = "Hintmarker Prudence";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha_hex(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

fn token_of(url: &Value) -> String {
    url.as_str().unwrap().split_once('#').unwrap().1.to_owned()
}

/// A shop with one admin (one passkey) and one plain member (two passkeys).
fn seeded() -> (Harness, String) {
    let h = Harness::start(BIN, &[Role::Signer, Role::Admin]);
    let r = h.admin(
        "realm.apply",
        apply_args("shop", 0, spec("shop", "shop.example.com"), Some("shop")),
    );
    let id = r["realm_id"].as_str().unwrap().to_owned();
    let seed = [
        member_sql(ADMIN_USER, ADMIN_NAME, true, 1, 1),
        member_sql(MEMBER_USER, MEMBER_NAME, false, 2, 2),
    ]
    .concat();
    store(&h, &id).execute_batch(&seed).unwrap();
    (h, id)
}

fn store(h: &Harness, id: &str) -> rusqlite::Connection {
    rusqlite::Connection::open(h.lib(&format!("data/realms/{id}.sqlite"))).unwrap()
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            files(&e.path(), out);
        } else {
            out.push(e.path());
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Runs every member op, successes and refusals, and returns the tokens they issued.
fn exercise(h: &Harness) -> (Vec<String>, Vec<String>) {
    let mut tokens = Vec::new();
    let mut listed = Vec::new();
    let mut list = |h: &Harness| {
        let r = h.admin("member.list", json!({"realm": "shop"}));
        for m in r["members"].as_array().unwrap() {
            listed.push(m["user_id"].as_str().unwrap().to_owned());
        }
    };
    let user = |u: &str| json!({"realm": "shop", "user_id": u});
    let r = h.admin(
        "invite.create",
        json!({"realm": "shop", "name_hint": HINT, "roles": ["member"]}),
    );
    tokens.push(token_of(&r["url"]));
    list(h);
    let r = h.admin("member.reinvite", user(MEMBER_USER));
    tokens.push(token_of(&r["url"]));
    h.admin("member.disable", user(MEMBER_USER));
    h.admin("member.enable", user(MEMBER_USER));
    list(h);
    for (op, who) in [
        ("member.disable", "01jf1000000000000000000009"),
        ("member.enable", "01jf1000000000000000000009"),
        ("member.reinvite", "01jf1000000000000000000009"),
        ("member.disable", ADMIN_USER),
        ("member.reinvite", ADMIN_USER),
    ] {
        let _ = h.admin_refused(op, user(who));
    }
    let _ = h.admin_refused("member.list", json!({"realm": "nope"}));
    let r = h.admin("member.reinvite", user(MEMBER_USER));
    tokens.push(token_of(&r["url"]));
    listed.sort();
    listed.dedup();
    (tokens, listed)
}

#[test]
fn member_list_never_logged() {
    let (h, _) = seeded();
    let (_, listed) = exercise(&h);
    assert_eq!(listed, [ADMIN_USER, MEMBER_USER]);
    for role in [Role::Admin, Role::Signer] {
        let log = h.log(role);
        for secret in [
            ADMIN_NAME,
            MEMBER_NAME,
            HINT,
            ADMIN_USER,
            MEMBER_USER,
            "nbmiv_",
        ] {
            assert!(
                !log.contains(secret),
                "{} log holds {secret}:\n{log}",
                role.name()
            );
        }
    }
}

#[test]
fn invite_token_only_in_reply() {
    let (h, id) = seeded();
    let (tokens, _) = exercise(&h);
    assert_eq!(tokens.len(), 3);
    let mut all = Vec::new();
    for dir in ["journal", "witness", "config"] {
        files(&h.lib(dir), &mut all);
    }
    assert!(!all.is_empty());
    for p in &all {
        let bytes = std::fs::read(p).unwrap();
        assert!(
            !contains(&bytes, b"nbmiv_"),
            "{} holds token text",
            p.display()
        );
        for t in &tokens {
            let raw = Sha256::digest(t.as_bytes());
            for needle in [t.as_bytes(), sha_hex(t).as_bytes(), raw.as_slice()] {
                assert!(
                    !contains(&bytes, needle),
                    "{} holds a token or hash",
                    p.display()
                );
            }
        }
    }
    let c = store(&h, &id);
    let mut s = c.prepare("SELECT * FROM audit").unwrap();
    let n = s.column_count();
    let mut audit = String::new();
    let mut rows = s.query([]).unwrap();
    while let Some(r) = rows.next().unwrap() {
        for i in 0..n {
            match r.get_ref(i).unwrap() {
                rusqlite::types::ValueRef::Text(t) => audit.push_str(&String::from_utf8_lossy(t)),
                rusqlite::types::ValueRef::Blob(b) => audit.push_str(&hex(b)),
                rusqlite::types::ValueRef::Integer(v) => audit.push_str(&v.to_string()),
                _ => {}
            }
            audit.push('\n');
        }
    }
    assert!(audit.contains("invite.created") && audit.contains("user.reinvited"));
    assert!(!audit.contains("nbmiv_") && !audit.contains(HINT));
    for t in &tokens {
        assert!(
            !audit.contains(t.as_str()) && !audit.contains(&sha_hex(t)),
            "audit holds {t}"
        );
        let held: i64 = c
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM invites WHERE token_hash = x'{}'",
                    sha_hex(t)
                ),
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(held, 1, "the invites table holds each hash once");
    }
}
