//! The epoch choice and the superseded-name check.
use super::*;

#[test]
fn epoch_differs_from_the_restored_stores_own() {
    const NOW: i64 = 1_766_140_800;
    assert_eq!(new_epoch(NOW, None), NOW);
    assert_eq!(new_epoch(NOW, Some(NOW - 9)), NOW);
    assert_eq!(
        new_epoch(NOW, Some(NOW)),
        NOW + 1,
        "the collision moves on a second"
    );
    assert_eq!(
        new_epoch(NOW, Some(NOW + 1)),
        NOW,
        "a later restored epoch differs already"
    );
}

#[test]
fn taken_superseded_name_refused() {
    let dir = tempfile::tempdir().unwrap();
    let p = Paths::new(dir.path().to_path_buf());
    std::fs::create_dir_all(p.journal_dir()).unwrap();
    let name = "rlm_01jf0000000000000000000000.jsonl.superseded-20261222T050000Z";
    name_free(&p, Some(name), "shop").unwrap();
    name_free(&p, None, "shop").unwrap();
    std::fs::write(p.journal_dir().join(name), b"").unwrap();
    let e = name_free(&p, Some(name), "shop").unwrap_err();
    assert_eq!(
        (e.code, e.field.as_deref()),
        (ErrorCode::Conflict, Some("/args/realm"))
    );
    let msg =
        format!("The superseded journal name {name} of shop is taken; try again in a second.");
    assert_eq!(
        (e.message, e.fix.as_str()),
        (msg, "Run restore.finalise again in a second.")
    );
}

#[test]
fn the_instance_head_is_checked_but_not_recorded() {
    let hash = "ab".repeat(32);
    let a: Args = serde_json::from_value(serde_json::json!({"realm": "shop",
        "expected_instance_head": {"seq": 3, "hash": hash}}))
    .unwrap();
    let v = to_value(&a).unwrap();
    assert!(v.get("expected_instance_head").is_none(), "{v}");
    let recorded: Args = serde_json::from_value(v).unwrap();
    assert!(recorded.same_call(&a));
}

#[test]
fn a_cut_lists_a_bounded_number_of_seqs() {
    let head = serde_json::json!({"seq": 1, "hash": "ab".repeat(32)});
    let st = FinaliseState {
        mode: Mode::Complete,
        start: Some(head),
        restore_epoch: 1,
        store_generation: String::new(),
        generation: String::new(),
        anchor: None,
        requester: Requester::system(),
        until: Some(1),
        counts: None,
        sessions_ended: None,
        keys_retired: None,
        rejected: (2..100_000).collect(),
        revision: None,
        configuration: None,
    };
    let lines = seal::rejected_lines(&st);
    let listed: usize = lines
        .iter()
        .map(|(_, s, _)| s["rejected"].as_array().unwrap().len())
        .sum();
    assert_eq!(listed, replay::REJECTED_RECORDED);
    assert!(lines
        .iter()
        .all(|(_, s, _)| s["rejected"].as_array().unwrap().len() <= seal::REJECTED_PER_LINE));
}

#[test]
#[allow(clippy::unwrap_used)]
fn a_put_back_check_while_admin_has_the_store_open_is_refused_for_a_retry() {
    let d = tempfile::tempdir().unwrap();
    let paths = Paths::new(std::fs::canonicalize(d.path()).unwrap());
    let id = RealmId::parse("rlm_01jf0000000000000000000000").unwrap();
    std::fs::create_dir_all(paths.stores_dir()).unwrap();
    let store = paths.store(&id);
    nbm_store::create_store(&store, &id, [7; 32]).unwrap();
    let st = FinaliseState {
        mode: Mode::Complete,
        start: None,
        restore_epoch: 1,
        store_generation: String::new(),
        generation: String::new(),
        anchor: None,
        requester: Requester::system(),
        until: None,
        counts: None,
        sessions_ended: None,
        keys_retired: None,
        rejected: Vec::new(),
        revision: None,
        configuration: None,
    };
    let rec = IntentRecord {
        op: "restore.finalise".into(),
        args_redacted: Value::Null,
        target_config: None,
        head_before: Head {
            seq: 0,
            hash: [0; 32],
        },
        lines: Vec::new(),
        staging_ids: Vec::new(),
        step: "checked".into(),
        kids: Vec::new(),
        rows: Some(to_value(&st).unwrap()),
    };
    // Unheld, the row is read: a store made with another generation was put back again.
    assert!(put_back_again(&paths, &id, &rec, false).unwrap());
    let open = nbm_store::open_store(&store, &id, nbm_store::OpenMode::Front).unwrap();
    let refused = put_back_again(&paths, &id, &rec, false).unwrap_err();
    assert_eq!(refused.code, ErrorCode::RealmNotReady);
    drop(open);
}
