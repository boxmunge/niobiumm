#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! `audit.export` (contract §6.19): the audit chain, verified, as JSON lines.
mod common;
use common::apply::*;
use common::hex;
use nbm_store::audit::{append, AuditEntry};
use nbm_types::canonical_json;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const KEYS: [&str; 10] = [
    "seq",
    "at",
    "actor",
    "event",
    "target",
    "source_ip",
    "request_id",
    "details",
    "prev_hash",
    "hash",
];

impl Live {
    async fn shop_id(&self) -> String {
        self.create_shop().await["realm_id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn export_audit(&self, args: Value) -> Value {
        self.admin.call("audit.export", args).await
    }

    fn sql(&self, realm_id: &str, sql: &str) {
        let c = rusqlite::Connection::open(self.env.store_path(realm_id)).unwrap();
        c.execute_batch(sql).unwrap();
    }

    fn names(&self) -> Vec<String> {
        std::fs::read_dir(self.env.lib("export"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    fn lines(&self, r: &Value) -> Vec<Value> {
        let text = std::fs::read_to_string(
            self.env
                .lib(&format!("export/{}", r["file"].as_str().unwrap())),
        )
        .unwrap();
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// A shop with a few audited events; returns the realm id and the audit row count.
    async fn busy_shop(&self) -> (String, usize) {
        let id = self.shop_id().await;
        for _ in 0..2 {
            ok(
                "invite.create",
                &self
                    .admin
                    .call("invite.create", json!({"realm": "shop"}))
                    .await,
            );
        }
        let n = self.audit(&id).len();
        assert!(n >= 3, "{n}");
        (id, n)
    }
}

// Test-only civil-date parser for a fixed `yyyy-mm-ddThh:mm:ssZ` shape: indices are constant and
// the arithmetic is on small bounded values, so slicing and overflow checks add only noise.
#[allow(clippy::string_slice, clippy::arithmetic_side_effects)]
fn unix(rfc: &str) -> i64 {
    // 2024-.. style: parse yyyy-mm-ddThh:mm:ssZ via days-from-civil.
    let n = |a: usize, b: usize| rfc[a..b].parse::<i64>().unwrap();
    let (y, m, d) = (n(0, 4), n(5, 7), n(8, 10));
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400 + n(11, 13) * 3600 + n(14, 16) * 60 + n(17, 19)
}

fn recomputed(line: &Value) -> String {
    let flat = json!({
        "seq": line["seq"], "at": unix(line["at"].as_str().unwrap()),
        "actor_kind": line["actor"]["kind"], "actor_id": line["actor"]["id"],
        "event": line["event"], "target": line["target"], "source_ip": line["source_ip"],
        "request_id": line["request_id"], "details": line["details"],
        "prev_hash": line["prev_hash"],
    });
    let prev: Vec<u8> = line["prev_hash"]
        .as_str()
        .unwrap()
        .as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect();
    let mut h = Sha256::new();
    h.update(prev);
    h.update(canonical_json(&flat));
    hex(&h.finalize())
}

#[tokio::test]
async fn audit_export_shape_and_records() {
    let l = live().await;
    let (id, n) = l.busy_shop().await;
    let r = ok(
        "audit.export",
        &l.export_audit(json!({"realm": "shop"})).await,
    );
    assert_eq!(
        (r["records"].clone(), r["more"].clone()),
        (json!(n), json!(false))
    );
    let file = r["file"].as_str().unwrap();
    assert!(
        file.starts_with(&format!("audit-{id}-")) && file.ends_with(".jsonl"),
        "{file}"
    );
    let lines = l.lines(&r);
    assert_eq!(lines.len(), n);
    let mut prev = "0".repeat(64);
    for (i, line) in lines.iter().enumerate() {
        let mut keys: Vec<_> = line
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let mut want = KEYS.to_vec();
        want.sort_unstable();
        assert_eq!(keys, want);
        assert_eq!(line["seq"], i + 1);
        assert_eq!(line["actor"].as_object().unwrap().len(), 2);
        assert_eq!(line["prev_hash"], prev.as_str());
        assert_eq!(recomputed(line), line["hash"].as_str().unwrap(), "{line}");
        prev = line["hash"].as_str().unwrap().to_owned();
    }
    assert_eq!(
        (r["first_seq"].clone(), r["last_seq"].clone()),
        (json!(1), json!(n))
    );
}

#[tokio::test]
async fn audit_export_after_seq_and_more() {
    let l = live().await;
    let (_, n) = l.busy_shop().await;
    let r = ok(
        "audit.export",
        &l.export_audit(json!({"realm": "shop", "after_seq": n - 1}))
            .await,
    );
    assert_eq!(r["records"], 1);
    assert_eq!(
        (r["first_seq"].clone(), r["last_seq"].clone()),
        (json!(n), json!(n))
    );
    assert_eq!(r["more"], false);
    assert_eq!(l.lines(&r).len(), 1);
}

#[tokio::test]
async fn audit_export_nothing_new() {
    let l = live().await;
    let (_, n) = l.busy_shop().await;
    let r = ok(
        "audit.export",
        &l.export_audit(json!({"realm": "shop", "after_seq": n}))
            .await,
    );
    assert_eq!(
        r,
        json!({"file": null, "first_seq": null, "last_seq": null, "records": 0, "more": false})
    );
    assert!(
        l.names().iter().all(|f| !f.starts_with("audit-")),
        "{:?}",
        l.names()
    );
}

#[tokio::test]
async fn audit_export_verifies_front_rows() {
    let l = live().await;
    let (id, n) = l.busy_shop().await;
    {
        let mut c = rusqlite::Connection::open(l.env.store_path(&id)).unwrap();
        let tx = c.transaction().unwrap();
        for k in 0..3 {
            let e = AuditEntry {
                at: 1_700_000_000 + k,
                actor_kind: "user".into(),
                actor_id: Some("01jf1000000000000000000001".into()),
                event: "session.signed_in".into(),
                target: None,
                source_ip: Some("192.0.2.7".into()),
                request_id: Some("req-1".into()),
                details: json!({"k": k}),
            };
            append(&tx, &e).unwrap();
        }
        tx.commit().unwrap();
    }
    let r = ok(
        "audit.export",
        &l.export_audit(json!({"realm": "shop"})).await,
    );
    assert_eq!(r["records"], n + 3);
    let lines = l.lines(&r);
    assert_eq!(
        lines[n]["actor"],
        json!({"kind": "user", "id": "01jf1000000000000000000001"})
    );
    assert!(lines
        .iter()
        .all(|x| recomputed(x) == x["hash"].as_str().unwrap()));
}

#[tokio::test]
async fn audit_export_refuses_broken_chain_and_names_record() {
    let l = live().await;
    let (id, _) = l.busy_shop().await;
    l.sql(
        &id,
        r#"UPDATE audit SET details='{"forged":true}' WHERE seq=2;"#,
    );
    let v = l.export_audit(json!({"realm": "shop"})).await;
    let (code, field) = refused(&v);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("conflict", Some("/args/after_seq"))
    );
    assert!(v["error"]["message"].as_str().unwrap().contains('2'), "{v}");
    assert!(l
        .names()
        .iter()
        .all(|f| !f.starts_with("audit-") && !f.contains(".partial-")));
}

#[tokio::test]
async fn audit_export_continues_past_break_with_after_seq() {
    let l = live().await;
    let (id, n) = l.busy_shop().await;
    l.sql(
        &id,
        r#"UPDATE audit SET details='{"forged":true}' WHERE seq=2;"#,
    );
    let r = ok(
        "audit.export",
        &l.export_audit(json!({"realm": "shop", "after_seq": 2}))
            .await,
    );
    assert_eq!(r["records"], n - 2);
    assert_eq!(r["first_seq"], 3);
}

#[tokio::test]
async fn audit_export_awaiting_finalise_allowed() {
    let l = live().await;
    let (id, n) = l.busy_shop().await;
    let gen = l.env.lib(&format!("witness/{id}.gen"));
    std::fs::rename(&gen, gen.with_extension("aside")).unwrap();
    assert_eq!(l.status("shop").await["state"], "awaiting_finalise");
    let r = ok(
        "audit.export",
        &l.export_audit(json!({"realm": "shop"})).await,
    );
    assert_eq!(r["records"], n);
}

#[tokio::test]
async fn audit_export_holds_no_secrets() {
    let l = live().await;
    let id = l.shop_id().await;
    let r = ok(
        "invite.create",
        &l.admin
            .call("invite.create", json!({"realm": "shop"}))
            .await,
    );
    let url = r["url"].as_str().unwrap();
    let tok = url.split_once('#').unwrap().1;
    let r = ok(
        "audit.export",
        &l.export_audit(json!({"realm": "shop"})).await,
    );
    let text = std::fs::read_to_string(
        l.env
            .lib(&format!("export/{}", r["file"].as_str().unwrap())),
    )
    .unwrap();
    // The store keeps SHA-256 of the whole `nbmiv_..` text (the URL fragment), as lowercase hex
    // in intent rows; so these are the two forms a leak could take.
    assert!(tok.starts_with("nbmiv_"), "{tok}");
    let token_hash = hex(&Sha256::digest(tok.as_bytes()));
    assert!(
        !text.contains("nbmiv_") && !text.contains(&token_hash),
        "{id}"
    );
}

#[tokio::test]
async fn audit_export_negative_after_seq() {
    let l = live().await;
    l.shop_id().await;
    let v = l
        .export_audit(json!({"realm": "shop", "after_seq": -1}))
        .await;
    let (code, field) = refused(&v);
    assert_eq!(
        (code.as_str(), field.as_deref()),
        ("invalid_value", Some("/args/after_seq"))
    );
}
