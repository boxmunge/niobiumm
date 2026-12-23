//! The step table's epoch guard and the step names.
use super::*;
use crate::ops::commit_op::Requester;
use crate::ops::finalise::checks::Mode;
use crate::ops::finalise::replay::Counts;
use nbm_store::witness::hex32;

const EPOCH: i64 = 1_766_140_800;

fn state(counts: bool) -> FinaliseState {
    FinaliseState {
        mode: Mode::Complete,
        start: None,
        restore_epoch: EPOCH,
        store_generation: hex32(&[2; 32]),
        generation: hex32(&[1; 32]),
        anchor: None,
        requester: Requester::system(),
        until: None,
        counts: counts.then(Counts::default),
        sessions_ended: counts.then_some(0),
        keys_retired: None,
        rejected: Vec::new(),
        revision: None,
        configuration: None,
    }
}

#[test]
fn step_names_round_trip() {
    let all = [
        Step::Checked,
        Step::Migrated,
        Step::Replayed,
        Step::KeysListed,
    ];
    let all = all
        .into_iter()
        .chain([Step::KeysMade, Step::KeysSet, Step::Anchored]);
    for s in all {
        assert_eq!(Step::parse(s.as_str()), Some(s));
    }
    assert_eq!(Step::KeysListed.as_str(), "keys_listed");
    assert_eq!(Step::parse("witness_written"), None);
}

#[test]
fn replayed_without_the_epoch_runs_steps_6_and_7_again() {
    // The intent is written inside the transaction, before its commit: no epoch, no commit.
    for epoch in [None, Some(EPOCH - 5)] {
        let got = resume_point(Step::Replayed, epoch, &state(true)).unwrap();
        assert_eq!(got, Step::Checked, "step 5 runs again too");
    }
    let got = resume_point(Step::Replayed, Some(EPOCH), &state(true)).unwrap();
    assert_eq!(got, Step::Replayed);
}

#[test]
fn committed_reset_before_replayed_is_never_recounted() {
    // The window between steps 6–7 committing and `replayed` being recorded: the epoch says
    // they committed, so the recorded counts stand and nothing runs again.
    for step in [Step::Checked, Step::Migrated] {
        let got = resume_point(step, Some(EPOCH), &state(true)).unwrap();
        assert_eq!(got, Step::Replayed, "{step:?}");
        // Without recorded counts they can't be rebuilt: refused, never recounted as 0.
        let e = resume_point(step, Some(EPOCH), &state(false)).unwrap_err();
        assert_eq!(e.code, ErrorCode::Internal);
    }
    // Not committed: from the migration on, so a store put back is migrated again.
    for step in [Step::Checked, Step::Migrated, Step::Replayed] {
        let got = resume_point(step, Some(EPOCH - 1), &state(false)).unwrap();
        assert_eq!(got, Step::Checked, "{step:?}");
    }
    for step in [Step::KeysListed, Step::Anchored] {
        assert_eq!(
            resume_point(step, Some(EPOCH - 1), &state(false)).unwrap(),
            step
        );
    }
}

#[test]
fn state_round_trips_and_refuses_unknown_fields() {
    let v = to_value(&state(true)).unwrap();
    let back: FinaliseState = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(to_value(&back).unwrap(), v);
    let mut extra = v;
    extra["secret"] = json!("x");
    assert!(serde_json::from_value::<FinaliseState>(extra).is_err());
}

#[test]
fn a_cut_is_always_recorded_and_its_rejections_split_into_bounded_lines() {
    use crate::ops::finalise::seal::{rejected_lines, REJECTED_PER_LINE};
    let mut st = state(true);
    st.start = Some(serde_json::json!({"seq": 5, "hash": hex32(&[3; 32])}));
    assert!(rejected_lines(&st).is_empty(), "no cut, no line");
    st.until = Some(7);
    let one = rejected_lines(&st);
    assert_eq!(one.len(), 1);
    assert_eq!(
        one[0].1,
        serde_json::json!({"after_seq": 7, "rejected": []})
    );
    let per_line = u64::try_from(REJECTED_PER_LINE).unwrap();
    st.rejected = (8..8 + 2 * per_line + 1).collect();
    let lines = rejected_lines(&st);
    assert_eq!(lines.len(), 3);
    let listed: Vec<u64> = lines
        .iter()
        .flat_map(|l| l.1["rejected"].as_array().unwrap().clone())
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert_eq!(listed, st.rejected);
    for (event, subject, _) in &lines {
        assert_eq!(*event, nbm_journal::Event::JournalRejected);
        assert_eq!(subject["after_seq"], 7);
        assert!(subject.to_string().len() < 128 * 1024);
    }
}

#[test]
fn a_cut_without_a_walked_start_is_not_recorded() {
    use crate::ops::finalise::seal::rejected_lines;
    let mut st = state(true);
    st.until = Some(7);
    assert!(rejected_lines(&st).is_empty());
}
