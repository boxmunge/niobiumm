//! The revocation journal (spec §4): hash-chained lines, the staged-event parser, intent
//! records, the instance journal and the journal commit.
//!
//! `admin` is the journal's only writer. It never takes a journal position, a line's time
//! or a line's origin from a store: positions come from the journal file it holds locked.
#![forbid(unsafe_code)]

#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!("test-hooks is for debug builds only");

pub mod anchor;
mod chain;
pub mod commit;
mod error;
pub mod export;
pub mod fault;
pub mod file;
mod flush_while;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzz_api;
pub mod history;
pub mod instance;
pub mod intent;
pub mod line;
mod outbox_batch;
pub mod staged;
mod subject;
mod tail;
pub mod witness;

pub use anchor::{reanchor, Anchor};
pub use commit::{
    commit, commit_commuting, flush_coalescing, CommitCtx, IntentExtra, OpCommit, OUTBOX_BATCH,
    OUTBOX_BATCH_BYTES,
};
pub use error::JournalError;
pub use export::{export_journal, Exported};
pub use file::{JournalFile, Summary};
pub use flush_while::{commit_while, flush_while, Drained};
pub use history::History;
pub use instance::{InstanceJournal, RealmEntry};
pub use intent::{read_intent, remove_intent, write_intent, IntentRecord};
pub use line::{chain_hash, Actor, Event, JournalLine, Origin, JV, ZERO_HASH};
pub use staged::{Refusal, StagedEvent, MAX_STAGED_BYTES};
pub use witness::{
    read_gen, read_head, witness_gen_path, witness_head_path, witness_intent_path, write_gen,
    write_head, WITNESS_MODE,
};
