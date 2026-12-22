#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
//! A journal cut or replaced between the checks and the seal is never sealed over: the seal
//! finds it no longer extends the witness head the anchor wrote, and the finalise ends (its
//! intent removed) with the "journal changed" refusal, as `bound` does before `anchored`.
//! Its own binary, with one sequential test: the fault observer is process-wide.
mod common;
use common::apply::*;
use common::restore::*;
use serde_json::json;

#[tokio::test]
async fn journal_cut_after_the_anchor_ends_the_finalise() {
    let l = live().await;
    let id = shop(&l).await;
    let snap = snapshot(&l, "shop").await;
    let r = restore(&l.env, &id, &snap, Signer::Plain, |_| {}).await;
    let journal = r.env.journal_path(&id);
    nbm_journal::fault::set_observer(Some(Box::new(move |name| {
        if name == "finalise.anchored" {
            // Drop the last line: the chain still verifies, but ends before the witness head.
            let text = std::fs::read_to_string(&journal).unwrap();
            let mut lines: Vec<&str> = text.lines().collect();
            lines.pop();
            std::fs::write(
                &journal,
                lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
            )
            .unwrap();
        }
    })));
    let v = finalise(&r.admin, json!({"realm": "shop"})).await;
    nbm_journal::fault::set_observer(None);
    assert_eq!(refused(&v), ("internal".into(), None), "{v}");
    let msg = v["error"]["message"].as_str().unwrap();
    let want = "The revocation journal of shop was changed while restore.finalise was open";
    assert!(msg.starts_with(want), "{msg}");
    assert!(!r.env.lib(&format!("witness/{id}.intent")).exists());
    // The next call starts from the checks, which refuse the cut journal as damage.
    let again = finalise(&r.admin, json!({"realm": "shop"})).await;
    assert_eq!(refused(&again).0, "conflict", "{again}");
    let msg = again["error"]["message"].as_str().unwrap();
    assert!(msg.contains("is damaged or was changed at entry"), "{msg}");
}
