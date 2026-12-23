#![allow(clippy::unwrap_used)]
use super::*;
use crate::cache::fixtures::{realm, REALM_A, REALM_B};

fn meta(seq: u64) -> Meta {
    Meta {
        realm_id: REALM_A.into(),
        data_generation: [7; 32],
        journal_head: Head { seq, hash: [0; 32] },
        attested_head: None,
        restore_epoch: Some(5),
        store_schema: STORE_SCHEMA,
        rate_salt: [3; 32],
    }
}

fn run(
    store: Option<Result<Meta, StoreError>>,
    gen: Option<[u8; 32]>,
    head: Option<u64>,
) -> Result<Opened, Check> {
    run_with(
        store,
        gen,
        head.map(|seq| Head { seq, hash: [0; 32] }),
        false,
    )
}

fn run_with(
    store: Option<Result<Meta, StoreError>>,
    gen: Option<[u8; 32]>,
    head: Option<Head>,
    intent_open: bool,
) -> Result<Opened, Check> {
    let id = realm(REALM_A);
    check(Inputs {
        realm_id: &id,
        store,
        gen: Ok(gen),
        head: Ok(head),
        intent_open,
    })
    .map_err(|f| f.check)
}

#[test]
fn each_check_in_order() {
    let ok = run(Some(Ok(meta(2))), Some([7; 32]), Some(2)).unwrap();
    assert_eq!(
        ok,
        Opened::Ready {
            restore_epoch: Some(5),
            rate_salt: [3; 32]
        }
    );
    assert!(
        !format!("{ok:?}").contains('3'),
        "the salt stays out of Debug: {ok:?}"
    );
    assert_eq!(run(None, Some([7; 32]), None), Err(Check::StoreMissing));
    let too_new = Some(Err(StoreError::TooNew(STORE_SCHEMA + 1)));
    assert_eq!(run(too_new, None, None), Err(Check::StoreTooNew));
    let tampered = Some(Err(StoreError::Tampered("x".into())));
    assert_eq!(
        run(tampered, Some([7; 32]), None),
        Err(Check::MetaUnreadable)
    );
    let mut other = meta(0);
    other.realm_id = realm(REALM_B).to_string();
    assert_eq!(
        run(Some(Ok(other)), Some([7; 32]), None),
        Err(Check::RealmIdMismatch)
    );
    let mut newer = meta(0);
    newer.store_schema = STORE_SCHEMA + 1;
    assert_eq!(run(Some(Ok(newer)), None, None), Err(Check::StoreTooNew));
    let mut older = meta(0);
    older.store_schema = STORE_SCHEMA - 1;
    assert_eq!(
        run(Some(Ok(older)), Some([7; 32]), Some(0)),
        Err(Check::StoreNotMigrated)
    );
    assert_eq!(
        Check::StoreNotMigrated.state(),
        NotReadyState::AwaitingFinalise
    );
    assert_eq!(
        run(Some(Ok(meta(0))), None, None),
        Err(Check::WitnessMissing)
    );
    assert_eq!(
        run(Some(Ok(meta(0))), Some([8; 32]), None),
        Err(Check::GenerationMismatch)
    );
    assert_eq!(
        run(Some(Ok(meta(1))), Some([7; 32]), Some(2)),
        Err(Check::HeadBehind)
    );
    assert!(run(Some(Ok(meta(0))), Some([7; 32]), None).is_ok());
}

#[test]
fn head_past_the_witness_needs_an_open_commit() {
    let ahead = || Some(Ok(meta(3)));
    let at = |seq, hash| Some(Head { seq, hash });
    let not = Err(Check::HeadNotWitnessed);
    assert_eq!(run_with(ahead(), Some([7; 32]), at(2, [0; 32]), false), not);
    assert!(run_with(ahead(), Some([7; 32]), at(2, [0; 32]), true).is_ok());
    assert_eq!(run_with(ahead(), Some([7; 32]), None, false), not);
    // The witness seq with another hash is never an open commit.
    assert_eq!(run_with(ahead(), Some([7; 32]), at(3, [1; 32]), true), not);
    assert_eq!(
        Check::HeadNotWitnessed.state(),
        NotReadyState::AwaitingFinalise
    );
}

#[test]
fn unreadable_witnesses_fail() {
    let id = realm(REALM_A);
    let bad = || WitnessError::Bad {
        path: "x".into(),
        why: "bad",
    };
    let r = check(Inputs {
        realm_id: &id,
        store: Some(Ok(meta(0))),
        gen: Err(bad()),
        head: Ok(None),
        intent_open: false,
    });
    assert_eq!(r.unwrap_err().check, Check::WitnessUnreadable);
    let r = check(Inputs {
        realm_id: &id,
        store: Some(Ok(meta(0))),
        gen: Ok(Some([7; 32])),
        head: Err(bad()),
        intent_open: false,
    });
    assert_eq!(r.unwrap_err().check, Check::HeadUnreadable);
    assert_eq!(Check::StoreTooNew.state(), NotReadyState::StoreTooNew);
    assert_eq!(Check::HeadBehind.state(), NotReadyState::AwaitingFinalise);
}
