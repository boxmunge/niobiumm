#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Start-up recovery of `member.disable`, `member.enable` and `member.reinvite` (spec §10
//! "Crash recovery"): for each step a crash can stop at, the copy taken there recovers to
//! the uninterrupted result.
mod common;
use common::apply::*;
use common::crash::{arm, assert_same, disarm, restart, view, Restarted, SERIAL};
use common::Env;
use nbm_testkit::seed::{holdings_sql, member_sql};
use serde_json::{json, Value};

const U: &str = "01jf1000000000000000000001";
const V: &str = "01jf1000000000000000000002";

fn sql(env: &Env, id: &str, sql: &str) {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    c.execute_batch(sql).unwrap();
}

fn rows(env: &Env, id: &str, q: &str) -> Vec<Vec<Value>> {
    let c = rusqlite::Connection::open(env.store_path(id)).unwrap();
    let mut s = c.prepare(q).unwrap();
    let n = s.column_count();
    s.query_map([], |r| {
        (0..n)
            .map(|i| {
                Ok(match r.get_ref(i)? {
                    rusqlite::types::ValueRef::Null => Value::Null,
                    rusqlite::types::ValueRef::Integer(v) => json!(v),
                    rusqlite::types::ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                    other => json!(format!("{other:?}")),
                })
            })
            .collect()
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

/// A shop holding U (two passkeys and everything `holdings_sql` adds) and V, neither an admin.
async fn shop_with_holdings(l: &Live) -> String {
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let seed = [
        member_sql(U, "Una", false, 2, 1),
        member_sql(V, "Vic", false, 1, 2),
        holdings_sql(U, V),
    ]
    .concat();
    sql(&l.env, &id, &seed);
    id
}

fn member_args(op: &str) -> Value {
    if op == "member.reinvite" {
        json!({"realm": "shop", "user_id": U, "ttl_seconds": 3600})
    } else {
        json!({"realm": "shop", "user_id": U})
    }
}

/// Runs `op` on the live root with `point` armed and returns the reply and the crashed copy
/// (not yet restarted).
async fn crash_copy(l: &Live, point: &'static str, op: &str) -> (Value, Env) {
    let copy = Env::new();
    let fired = arm(point, &l.env, &copy);
    let reply = l.admin.call(op, member_args(op)).await;
    disarm();
    assert!(
        fired.load(std::sync::atomic::Ordering::SeqCst),
        "{point} was not reached"
    );
    (reply, copy)
}

async fn crash_during(l: &Live, point: &'static str, op: &str) -> (Value, Restarted) {
    let (reply, copy) = crash_copy(l, point, op).await;
    (reply, restart(copy).await)
}

fn recovered(r: &Restarted, id: &str, op: &str, outcome: &str) {
    assert_eq!(
        r.admin.recovery,
        vec![(id.to_owned(), op.to_owned(), outcome.to_owned())]
    );
}

/// `op` interrupted at `point` recovers to the uninterrupted result. `member.enable` runs
/// on a member disabled first.
async fn case(op: &str, point: &'static str) {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop_with_holdings(&l).await;
    if op == "member.enable" {
        ok(
            "member.disable",
            &l.admin
                .call("member.disable", member_args("member.disable"))
                .await,
        );
    }
    let (reply, r) = crash_during(&l, point, op).await;
    ok(op, &reply);
    recovered(&r, &id, op, "rolled_forward");
    assert_same(&l.env, &r.env, &id);
}

macro_rules! cases {
    ($($name:ident: $op:literal at $point:literal;)*) => {
        $(#[tokio::test]
        async fn $name() {
            case($op, $point).await;
        })*
    };
}

cases! {
    disable_recovers_from_intent_written: "member.disable" at "commit.intent_written";
    disable_recovers_from_appended: "member.disable" at "commit.appended";
    disable_recovers_from_store_committed: "member.disable" at "commit.store_committed";
    disable_recovers_from_witness_written: "member.disable" at "commit.witness_written";
    enable_recovers_from_intent_written: "member.enable" at "commit.intent_written";
    enable_recovers_from_appended: "member.enable" at "commit.appended";
    enable_recovers_from_store_committed: "member.enable" at "commit.store_committed";
    enable_recovers_from_witness_written: "member.enable" at "commit.witness_written";
    reinvite_recovers_from_intent_written: "member.reinvite" at "commit.intent_written";
    reinvite_recovers_from_appended: "member.reinvite" at "commit.appended";
    reinvite_recovers_from_store_committed: "member.reinvite" at "commit.store_committed";
    reinvite_recovers_from_witness_written: "member.reinvite" at "commit.witness_written";
}

fn intent(env: &Env, id: &str) -> (String, Value) {
    let text = std::fs::read_to_string(env.lib(&format!("witness/{id}.intent"))).unwrap();
    let v = serde_json::from_str(&text).unwrap();
    (text, v)
}

const BOUND_LIVE: &str = "SELECT invite_id, for_user_id FROM invites \
    WHERE consumed_at IS NULL AND voided_at IS NULL AND for_user_id IS NOT NULL";

#[tokio::test]
async fn reinvite_recovery_recreates_bound_invite_from_intent() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop_with_holdings(&l).await;
    let (reply, copy) = crash_copy(&l, "commit.intent_written", "member.reinvite").await;
    let invite_id = ok("member.reinvite", &reply)["invite_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, rec) = intent(&copy, &id);
    assert_eq!(rec["rows"]["invite"]["invite_id"], json!(invite_id));
    let new = format!("SELECT COUNT(*) FROM invites WHERE invite_id = '{invite_id}'");
    assert_eq!(rows(&copy, &id, &new), vec![vec![json!(0)]]);
    let r = restart(copy).await;
    recovered(&r, &id, "member.reinvite", "rolled_forward");
    assert_eq!(
        rows(&r.env, &id, BOUND_LIVE),
        vec![vec![json!(invite_id), json!(U)]]
    );
}

#[tokio::test]
async fn reinvite_intent_holds_no_token() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop_with_holdings(&l).await;
    let (reply, copy) = crash_copy(&l, "commit.appended", "member.reinvite").await;
    let invite_id = ok("member.reinvite", &reply)["invite_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (text, _) = intent(&copy, &id);
    assert!(!text.contains("nbmiv_"), "{text}");
    assert!(text.contains(&invite_id));
}

#[tokio::test]
async fn recovered_member_op_audits_once() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop_with_holdings(&l).await;
    let (reply, r) = crash_during(&l, "commit.appended", "member.disable").await;
    ok("member.disable", &reply);
    recovered(&r, &id, "member.disable", "rolled_forward");
    assert_eq!(
        view(&l.env, &id)["store"]["audit"],
        view(&r.env, &id)["store"]["audit"]
    );
    let disabled = rows(
        &r.env,
        &id,
        "SELECT actor_kind FROM audit WHERE event = 'user.disabled'",
    );
    assert_eq!(disabled, vec![vec![json!("system")]]);
}

/// A row recovery can't apply (here: `member.reinvite` with its rows gone) is not
/// tampering: the intent stays open for a retry and the witness keeps its generation.
#[tokio::test]
async fn reinvite_intent_without_rows_stays_open_for_retry() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop_with_holdings(&l).await;
    let (_, copy) = crash_copy(&l, "commit.intent_written", "member.reinvite").await;
    let w = copy.lib("witness");
    let mut rec = nbm_journal::read_intent(&w, &common::rid(&id))
        .unwrap()
        .unwrap();
    rec.rows = None;
    nbm_journal::write_intent(&w, &common::rid(&id), &rec).unwrap();
    let r = restart(copy).await;
    recovered(&r, &id, "member.reinvite", "unresolved");
    assert!(r.env.lib(&format!("witness/{id}.gen")).exists());
    assert!(r.env.lib(&format!("witness/{id}.intent")).exists());
}

/// An intent whose invite is bound to a member other than the `user.reinvited` line's is
/// refused the same way: nothing is applied and the intent stays open.
#[tokio::test]
async fn reinvite_intent_binding_another_member_stays_open_for_retry() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop_with_holdings(&l).await;
    let (_, copy) = crash_copy(&l, "commit.intent_written", "member.reinvite").await;
    let w = copy.lib("witness");
    let mut rec = nbm_journal::read_intent(&w, &common::rid(&id))
        .unwrap()
        .unwrap();
    rec.rows.as_mut().unwrap()["invite"]["for_user_id"] = json!(V);
    nbm_journal::write_intent(&w, &common::rid(&id), &rec).unwrap();
    let r = restart(copy).await;
    recovered(&r, &id, "member.reinvite", "unresolved");
    assert!(r.env.lib(&format!("witness/{id}.intent")).exists());
    let creds = format!("SELECT COUNT(*) FROM credentials WHERE user_id = '{U}'");
    assert_eq!(rows(&r.env, &id, &creds), vec![vec![json!(2)]]);
    assert_eq!(
        rows(
            &r.env,
            &id,
            "SELECT COUNT(*) FROM invites WHERE for_user_id = '01jf1000000000000000000002'"
        ),
        vec![vec![json!(0)]]
    );
}

/// Recovery replays the recorded disable without re-checking its guards: demoting the only
/// other admin between the crash and the restart (which would make a live disable refuse)
/// doesn't stop it.
#[tokio::test]
async fn appended_disable_recovers_after_other_admin_demoted() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = l.create_shop().await["realm_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let seed = [
        member_sql(U, "Una", true, 1, 1),
        member_sql(V, "Vic", true, 1, 2),
    ]
    .concat();
    sql(&l.env, &id, &seed);
    let (reply, copy) = crash_copy(&l, "commit.appended", "member.disable").await;
    ok("member.disable", &reply);
    sql(
        &copy,
        &id,
        &format!("UPDATE users SET realm_admin = 0 WHERE user_id = '{V}'"),
    );
    let r = restart(copy).await;
    recovered(&r, &id, "member.disable", "rolled_forward");
    let state = format!("SELECT state FROM users WHERE user_id = '{U}'");
    assert_eq!(rows(&r.env, &id, &state), vec![vec![json!("disabled")]]);
}

/// Reinvite recovery deletes exactly the passkeys the reinvite recorded: one enrolled after
/// the crash survives the roll-forward.
#[tokio::test]
async fn reinvite_recovery_keeps_passkey_enrolled_after_crash() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop_with_holdings(&l).await;
    let (reply, copy) = crash_copy(&l, "commit.store_committed", "member.reinvite").await;
    ok("member.reinvite", &reply);
    let (_, rec) = intent(&copy, &id);
    assert_eq!(rec["rows"]["credential_ids"].as_array().unwrap().len(), 2);
    sql(
        &copy,
        &id,
        &format!(
            "INSERT INTO credentials (user_id, credential_id, passkey, name, backup_eligible, \
             backup_state, counter, created_at, flagged_counter_regression) \
             VALUES ('{U}', x'0a0b0c', x'00', 'new', 0, 0, 0, 5, 0);"
        ),
    );
    let r = restart(copy).await;
    recovered(&r, &id, "member.reinvite", "rolled_forward");
    let creds = format!("SELECT name FROM credentials WHERE user_id = '{U}'");
    assert_eq!(rows(&r.env, &id, &creds), vec![vec![json!("new")]]);
}

const GAP_SID: &str = "01jf8800000000000000000001";
const GAP_GID: &str = "01jf8800000000000000000002";
const NEW_SID: &str = "01jf8800000000000000000003";

/// A session and a family of U made by `front` in the crash gap, on credential row `cred`
/// (an SQL expression).
fn gap_sql(sid: &str, gid: Option<&str>, hash: &str, cred: &str) -> String {
    let mut s = format!(
        "INSERT INTO sessions VALUES (x'{hash}', '{sid}', '{U}', 1, 1, 9999, 9999, 1, {cred}, '[\"hwk\"]', NULL, NULL);"
    );
    if let Some(gid) = gid {
        s.push_str(&format!(
            "INSERT INTO families VALUES ('famgap', '{gid}', 'cl_01jf0000000000000000000000', '{U}', x'{hash}', {cred}, 0, 'openid', 1, 9999, 9999, NULL, NULL);"
        ));
    }
    s
}

/// The `(event, subject, actor kind)` of every journal line naming `needle`.
fn journaled(env: &Env, id: &str, needle: &str) -> Vec<(String, String)> {
    std::fs::read_to_string(env.journal_path(id))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|l| l["subject"].to_string().contains(needle))
        .map(|l| {
            (
                l["event"].as_str().unwrap().to_owned(),
                l["actor"]["kind"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn hash(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

/// A session and family `front` gave U between the crash and the roll-forward are ended
/// in the roll-forward itself, with no journal line of their own: the op's `user.disabled`
/// stands for them.
#[tokio::test]
async fn disable_recovery_ends_holdings_made_in_the_gap() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop_with_holdings(&l).await;
    let (_, copy) = crash_copy(&l, "commit.intent_written", "member.disable").await;
    sql(
        &copy,
        &id,
        &gap_sql(GAP_SID, Some(GAP_GID), &hash(0xa1), "NULL"),
    );
    let r = restart(copy).await;
    recovered(&r, &id, "member.disable", "rolled_forward");
    let ended = format!("SELECT end_reason FROM sessions WHERE public_sid = '{GAP_SID}'");
    assert_eq!(
        rows(&r.env, &id, &ended),
        vec![vec![json!("user_disabled")]]
    );
    let revoked = format!("SELECT revoke_reason FROM families WHERE public_gid = '{GAP_GID}'");
    assert_eq!(
        rows(&r.env, &id, &revoked),
        vec![vec![json!("user_disabled")]]
    );
    assert!(journaled(&r.env, &id, GAP_SID).is_empty());
    assert!(journaled(&r.env, &id, GAP_GID).is_empty());
    let audit = rows(
        &r.env,
        &id,
        "SELECT event FROM audit ORDER BY seq DESC LIMIT 1",
    );
    assert_eq!(audit, vec![vec![json!("user.disabled")]]);
    common::crash::assert_consistent(&r.env, &id);
}

/// A reinvite stopped before its store transaction committed: the new invite was never
/// usable, so recovery removes every passkey the member holds, one enrolled in the gap
/// included, and the follow-up ends everything those passkeys still hold.
#[tokio::test]
async fn reinvite_recovery_before_its_commit_removes_every_passkey_and_what_it_holds() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop_with_holdings(&l).await;
    let (_, copy) = crash_copy(&l, "commit.intent_written", "member.reinvite").await;
    let old = format!("(SELECT MIN(id) FROM credentials WHERE user_id = '{U}')");
    sql(
        &copy,
        &id,
        &gap_sql(GAP_SID, Some(GAP_GID), &hash(0xa1), &old),
    );
    sql(
        &copy,
        &id,
        &format!(
            "INSERT INTO credentials (id, user_id, credential_id, passkey, name, backup_eligible, \
             backup_state, counter, created_at, flagged_counter_regression) \
             VALUES (900, '{U}', x'0a0b0c', x'00', 'new', 0, 0, 0, 5, 0);{}",
            gap_sql(NEW_SID, None, &hash(0xa2), "900")
        ),
    );
    let r = restart(copy).await;
    recovered(&r, &id, "member.reinvite", "rolled_forward");
    let ended = "SELECT public_sid, end_reason FROM sessions WHERE public_sid IN \
                 ('01jf8800000000000000000001', '01jf8800000000000000000003') ORDER BY public_sid";
    assert_eq!(
        rows(&r.env, &id, ended),
        vec![
            vec![json!(GAP_SID), json!("user_reinvited")],
            vec![json!(NEW_SID), json!("user_reinvited")]
        ]
    );
    let creds = format!("SELECT COUNT(*) FROM credentials WHERE user_id = '{U}'");
    assert_eq!(rows(&r.env, &id, &creds), vec![vec![json!(0)]]);
    let revoked = format!("SELECT revoke_reason FROM families WHERE public_gid = '{GAP_GID}'");
    assert_eq!(
        rows(&r.env, &id, &revoked),
        vec![vec![json!("user_reinvited")]]
    );
    for needle in [GAP_SID, GAP_GID, NEW_SID] {
        assert!(journaled(&r.env, &id, needle).is_empty(), "{needle}");
    }
    // The reinvite's own invite stays live.
    assert_eq!(rows(&r.env, &id, BOUND_LIVE).len(), 1);
    common::crash::assert_consistent(&r.env, &id);
}

/// An open sweep intent (no lines) an earlier version left is finished, not discarded: it
/// ends what the member still holds in one store transaction and journals nothing.
#[tokio::test]
async fn open_sweep_intent_is_resumed() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop_with_holdings(&l).await;
    let copy = Env::new();
    common::crash::copy_root(&l.env, &copy);
    let (w, rid) = (copy.lib("witness"), common::rid(&id));
    let rec = nbm_journal::IntentRecord {
        op: "member.disable_sweep".into(),
        args_redacted: json!({"user_id": U, "keep_invite": null}),
        target_config: None,
        head_before: nbm_journal::read_head(&w, &rid).unwrap().unwrap(),
        lines: Vec::new(),
        staging_ids: Vec::new(),
        step: "sweep_pending".into(),
        kids: Vec::new(),
        rows: None,
    };
    nbm_journal::write_intent(&w, &rid, &rec).unwrap();
    let r = restart(copy).await;
    recovered(&r, &id, "member.disable_sweep", "rolled_forward");
    let live_sessions =
        format!("SELECT COUNT(*) FROM sessions WHERE user_id = '{U}' AND ended_at IS NULL");
    assert_eq!(rows(&r.env, &id, &live_sessions), vec![vec![json!(0)]]);
    let sid = nbm_testkit::seed::HOLD_LIVE_SIDS[0];
    assert!(journaled(&r.env, &id, sid).is_empty());
    let swept = "SELECT COUNT(*) FROM audit WHERE event = 'user.holdings_ended'";
    assert_eq!(rows(&r.env, &id, swept), vec![vec![json!(1)]]);
    assert!(nbm_journal::read_intent(&r.env.lib("witness"), &rid)
        .unwrap()
        .is_none());
    common::crash::assert_consistent(&r.env, &id);
}

/// A recovered disable with nothing gained in the gap: the sweep commits nothing, so the
/// journal ends where the uninterrupted run's does and no sweep is audited.
#[tokio::test]
async fn sweep_with_nothing_left_commits_nothing() {
    let _g = SERIAL.lock().await;
    let l = live().await;
    let id = shop_with_holdings(&l).await;
    let (reply, r) = crash_during(&l, "commit.intent_written", "member.disable").await;
    ok("member.disable", &reply);
    recovered(&r, &id, "member.disable", "rolled_forward");
    let rid = common::rid(&id);
    let head = |env: &Env| {
        nbm_journal::read_head(&env.lib("witness"), &rid)
            .unwrap()
            .unwrap()
    };
    assert_eq!(head(&r.env), head(&l.env));
    assert_eq!(
        std::fs::read(r.env.journal_path(&id)).unwrap().len(),
        std::fs::read(l.env.journal_path(&id)).unwrap().len()
    );
    let swept = "SELECT COUNT(*) FROM audit WHERE event = 'user.holdings_ended'";
    assert_eq!(rows(&r.env, &id, swept), vec![vec![json!(0)]]);
}
