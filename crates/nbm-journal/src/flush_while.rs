//! A plain flush that may stop between commits.

use crate::commit::{commit_ordered, CommitCtx, Order};
use nbm_store::{Head, Store};
use nbm_types::NbmError;

/// What a plain flush that may stop between commits ([`flush_while`]) did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drained {
    pub head: Head,
    /// It stopped because `go_on` said so, with rows still staged.
    pub stopped: bool,
}

/// A plain flush ([`crate::commit()`] with no op, or [`crate::flush_coalescing`] with
/// `coalesce`) that asks `go_on` after each commit that left rows staged whether to carry
/// on. When it answers `false` the flush ends there, between commits, with every journaled
/// row committed and the rest still staged.
///
/// # Errors
/// As [`crate::commit()`].
pub fn flush_while(
    ctx: &mut CommitCtx<'_>,
    store: &mut Store,
    coalesce: bool,
    go_on: &mut dyn FnMut() -> bool,
) -> Result<Drained, NbmError> {
    commit_ordered(
        ctx,
        store,
        None,
        Order::AfterEveryStaged,
        coalesce,
        Some(go_on),
    )
}
