//! Finalise step 7: replays the journal after the snapshot's start onto the restored store
//! (spec §4.5). A wrong replay could grant back revoked access, so every
//! decision follows the replay rules in order: earlier rejections, the cut, then the subject.
use super::arrivals;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nbm_journal::{Event, History, JournalLine, Origin};
use nbm_store::restore::{self, Effect};
use nbm_store::Head;
use nbm_types::{ErrorCode, NbmError};
use rusqlite::Transaction;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Where the walk starts (`None`: an unknown start, nothing is walked) and the
/// `replay_until_seq` cut.
pub(crate) struct Plan {
    pub start: Option<Head>,
    pub until: Option<u64>,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub(crate) struct Counts {
    pub replayed: u64,
    pub skipped: u64,
    pub rejected: u64,
    pub users_disabled: u64,
    pub passkeys_removed: u64,
    pub clients_removed: u64,
    pub users_joined: u64,
    pub passkeys_added: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Replayed {
    pub counts: Counts,
    /// The last replayed `realm.applied`, else the last at or before the start; with an
    /// unknown start, the last in the history.
    pub final_config: Option<Value>,
    pub max_revision: u64,
    /// This call's rejections for the new `journal.rejected`: the first
    /// [`REJECTED_RECORDED`] of them (`counts.rejected` counts them all).
    pub rejected_now: Vec<u64>,
}

fn bad(seq: u64, what: &str) -> NbmError {
    let m = format!("journal entry {seq} can't be replayed: {what}");
    NbmError::new(ErrorCode::Internal, None, m, "Report this as a bug.")
}

/// The `key` of each entry of `config[list]` of this `kind` (any when `None`); none when
/// there is no configuration yet (spec §4.5 step 4).
fn names(
    seq: u64,
    config: Option<&Value>,
    (list, key, kind): (&str, &str, Option<&str>),
) -> Result<BTreeSet<String>, NbmError> {
    let field = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    let none = Vec::new();
    let items = config.map_or(Some(&none), |c| c.get(list).and_then(Value::as_array));
    let items = items.ok_or_else(|| bad(seq, list))?.iter();
    let items = items.filter(|i| kind.is_none_or(|k| field(i, "kind").as_deref() == Some(k)));
    items
        .map(|i| field(i, key).ok_or_else(|| bad(seq, key)))
        .collect()
}

const ROLES: (&str, &str, Option<&str>) = ("roles", "name", None);
const APPS: (&str, &str, Option<&str>) = ("clients", "client_id", Some("app"));

fn text<'a>(l: &'a JournalLine, k: &str) -> Result<&'a str, NbmError> {
    let v = l.subject.get(k).and_then(Value::as_str);
    v.ok_or_else(|| bad(l.seq, k))
}

/// The `details.configuration` marking a `requires_apply` seal's skeleton.
pub(super) const REQUIRES_APPLY: &str = "requires_apply";

/// A `realm.applied` line's configuration; none for a marked skeleton, so the next finalise
/// rebuilds it again.
fn applied(l: &JournalLine) -> Option<Value> {
    let marked = l.details.get("configuration") == Some(&Value::from(REQUIRES_APPLY));
    l.subject.get("config").filter(|_| !marked).cloned()
}

fn bump(n: &mut u64) {
    *n = n.saturating_add(1);
}

/// How many of `items` are not `present`.
fn missing<'i, T: ?Sized + 'i>(
    mut items: impl Iterator<Item = &'i T>,
    present: impl Fn(&T) -> Result<bool, nbm_store::StoreError>,
) -> Result<u64, NbmError> {
    items.try_fold(0u64, |n, i| Ok(n.saturating_add(u64::from(!present(i)?))))
}

/// The walk's state.
struct Walk<'t> {
    tx: Option<&'t Transaction<'t>>,
    counts: Counts,
    config: Option<Value>,
    roles: BTreeSet<String>,
}

impl Walk<'_> {
    /// Applies one entry; `false` when its subject (or `role.assigned`'s role) is missing.
    fn step(&mut self, l: &JournalLine) -> Result<bool, NbmError> {
        use Event::*;
        let (user, role) = (text(l, "user_id"), text(l, "role"));
        // A front-origin id that doesn't decode names no stored passkey: skipped and counted,
        // so one such line can't stop every later replay. Admin's own lines fail closed.
        let cred = || -> Result<Option<Vec<u8>>, NbmError> {
            match URL_SAFE_NO_PAD.decode(text(l, "credential_id")?) {
                Ok(id) => Ok(Some(id)),
                Err(_) if l.origin == Origin::Front => Ok(None),
                Err(e) => Err(bad(l.seq, &e.to_string())),
            }
        };
        let effect = match l.event {
            UserDisabled | UserEnabled => Effect::SetActive {
                user: user?,
                active: l.event == UserEnabled,
            },
            UserReinvited => {
                let user = user?;
                self.track(|tx| arrivals::reinvited(tx, user))?;
                Effect::DeleteCredentials { user }
            }
            CredentialRemoved => {
                let Some(id) = cred()? else {
                    return Ok(false);
                };
                self.track(|tx| arrivals::removed(tx, &id))?;
                let user = user?;
                let e = Effect::DeleteCredential {
                    user,
                    credential_id: &id,
                };
                return self.apply(l, &e);
            }
            RoleAssigned if role.as_ref().is_ok_and(|r| !self.roles.contains(*r)) => {
                return Ok(false)
            }
            RoleAssigned => Effect::Assign {
                user: user?,
                role: role?,
            },
            RoleUnassigned => Effect::Unassign {
                user: user?,
                role: role?,
            },
            RealmAdminGranted | RealmAdminRevoked => Effect::SetRealmAdmin {
                user: user?,
                on: l.event == RealmAdminGranted,
            },
            RolePurged => Effect::PurgeRole { role: role? },
            RealmApplied => {
                // Replaces the working configuration. The roles it drops lose their holders, and
                // so do the roles it creates, as the live apply's commit did (a role an apply
                // creates starts with none); a marked skeleton changes neither (contract §9.3
                // step 8).
                let config = l
                    .subject
                    .get("config")
                    .ok_or_else(|| bad(l.seq, "config"))?;
                let (roles, config) = (names(l.seq, Some(config), ROLES)?, applied(l));
                let changed = self.roles.symmetric_difference(&roles);
                for role in changed.filter(|_| config.is_some()) {
                    self.apply(l, &Effect::PurgeRole { role })?;
                }
                (self.roles, self.config) = (roles, config);
                return Ok(true);
            }
            UserCreated => {
                let user = user?;
                self.track(|tx| arrivals::joined(tx, user))?;
                return Ok(true);
            }
            CredentialAdded => {
                let Some(id) = cred()? else {
                    return Ok(false);
                };
                let user = user?;
                self.track(|tx| arrivals::added(tx, &id, user))?;
                return Ok(true);
            }
            // Detection-only and bookkeeping entries: listed, so a new event needs a decision.
            RealmCreated | SessionEnded | SignoutEverywhere | FamilyRevoked | JtiDenied
            | InviteVoided | ClientSecretRotated | KeysRotated | SnapshotTaken | JournalRefused
            | RestoreFinalised | JournalRejected | JournalStarted => return Ok(true),
            RealmTombstoned => return Err(bad(l.seq, "not an event of a realm journal")),
        };
        self.apply(l, &effect)
    }

    /// Records an arrival for the counts; a journal-only walk (no `tx`) counts nothing.
    fn track(
        &self,
        f: impl FnOnce(&Transaction) -> Result<(), nbm_store::StoreError>,
    ) -> Result<(), NbmError> {
        match self.tx {
            Some(tx) => Ok(f(tx)?),
            None => Ok(()),
        }
    }

    fn apply(&self, l: &JournalLine, e: &Effect<'_>) -> Result<bool, NbmError> {
        match self.tx {
            Some(tx) => Ok(restore::apply(tx, e, l.at)?),
            None => Ok(true),
        }
    }
}

/// Most seqs a cut records explicitly in its `journal.rejected` lines. Every later replay
/// skips the `front`-origin access-granting entries inside each line's window whether or not
/// they are listed, so the list is bounded however many entries a cut rejects.
pub(crate) const REJECTED_RECORDED: usize = 65_536;

/// Pass 1's findings: earlier rejections, the highest revision, the configuration at the
/// start and the last one. Gathered in any file order (each by its seq), so the pass can
/// be the one that opens the history.
#[derive(Default)]
pub(crate) struct Pass1 {
    skip: BTreeSet<u64>,
    /// Each earlier cut's window: its `after_seq` and the last `journal.rejected` line that
    /// recorded it. A cut rejected every `front`-origin access-granting entry between the two.
    windows: BTreeMap<u64, u64>,
    max_revision: u64,
    start_seen: bool,
    /// The seq and configuration of the last `realm.applied` at or before the start, and
    /// of the last one.
    at_start: Option<(u64, Option<Value>)>,
    last: Option<(u64, Option<Value>)>,
    /// The first malformed entry's error.
    err: Option<(u64, NbmError)>,
}

impl Pass1 {
    pub(crate) fn visit(&mut self, plan: &Plan, l: &JournalLine) {
        if let Err(e) = self.try_visit(plan, l) {
            if self.err.as_ref().is_none_or(|(s, _)| l.seq < *s) {
                self.err = Some((l.seq, e));
            }
        }
    }

    fn try_visit(&mut self, plan: &Plan, l: &JournalLine) -> Result<(), NbmError> {
        if l.event == Event::JournalRejected {
            // Fail closed: dropping a listed seq would re-apply a rejected grant.
            let seqs = l.subject.get("rejected").and_then(Value::as_array);
            for s in seqs.ok_or_else(|| bad(l.seq, "rejected"))? {
                self.skip
                    .insert(s.as_u64().ok_or_else(|| bad(l.seq, "rejected"))?);
            }
            let cut = l.subject.get("after_seq").and_then(Value::as_u64);
            let end = self
                .windows
                .entry(cut.ok_or_else(|| bad(l.seq, "after_seq"))?);
            let end = end.or_insert(l.seq);
            *end = (*end).max(l.seq);
        }
        if l.event == Event::RealmApplied {
            let rev = l.subject.get("revision").and_then(Value::as_u64);
            let rev = rev.ok_or_else(|| bad(l.seq, "revision"))?;
            self.max_revision = self.max_revision.max(rev);
            let later = |o: &Option<(u64, _)>| o.as_ref().is_none_or(|(s, _)| *s < l.seq);
            if later(&self.last) {
                self.last = Some((l.seq, applied(l)));
            }
            if plan.start.is_some_and(|s| l.seq <= s.seq) && later(&self.at_start) {
                self.at_start = Some((l.seq, applied(l)));
            }
        }
        if let Some(s) = plan.start.filter(|s| s.seq == l.seq) {
            self.start_seen = l.head() == s;
        }
        Ok(())
    }
}

/// Replays `history` after `plan.start` with the replay counts; a missing journal
/// walks nothing. Effects go to `tx`
/// when it is given. Without it the result is journal-only: `final_config`, `max_revision`,
/// `clients_removed`, `rejected` and `rejected_now` are exact, the store counts are 0, and
/// `replayed` and `skipped` are not the real counts (every effect counts as replayed).
/// The caller commits `tx` only when this returns `Ok`.
///
/// # Errors
/// A history that fails verification, a start that isn't in it, a malformed entry, or a
/// store error.
pub(crate) fn replay(
    history: Option<&History>,
    plan: &Plan,
    tx: Option<&Transaction>,
) -> Result<Replayed, NbmError> {
    let mut pass1 = Pass1::default();
    if let Some(h) = history {
        h.for_each(|_, l| {
            pass1.visit(plan, l);
            Ok(())
        })?;
    }
    walk(history, pass1, plan, tx)
}

/// Pass 2 of [`replay`], given pass 1 over the same verified `history`.
pub(crate) fn walk(
    history: Option<&History>,
    pass1: Pass1,
    plan: &Plan,
    tx: Option<&Transaction>,
) -> Result<Replayed, NbmError> {
    let Some(history) = history else {
        return Ok(Replayed::default());
    };
    if let Some((_, e)) = pass1.err {
        return Err(e);
    }
    let (skip, windows, max_revision) = (pass1.skip, pass1.windows, pass1.max_revision);
    let granting = |l: &JournalLine| l.origin == Origin::Front && l.event.access_granting();
    let rejected_before = |l: &JournalLine| {
        granting(l)
            && windows
                .iter()
                .any(|(cut, end)| *cut < l.seq && l.seq < *end)
    };
    let at_start = pass1.at_start.and_then(|(_, c)| c);
    let Some(start) = plan.start else {
        return Ok(Replayed {
            counts: Counts::default(),
            final_config: pass1.last.and_then(|(_, c)| c),
            max_revision,
            rejected_now: Vec::new(),
        });
    };
    if !pass1.start_seen {
        return Err(bad(start.seq, "the start is not in the journal"));
    }
    // Pass 2: the walk.
    let before = match tx {
        Some(tx) => {
            restore::mark_active(tx)?;
            arrivals::begin(tx)?;
            Some(restore::credential_count(tx)?)
        }
        None => None,
    };
    let mut w = Walk {
        tx,
        counts: Counts::default(),
        roles: names(start.seq, at_start.as_ref(), ROLES)?,
        config: at_start.clone(),
    };
    let mut rejected_now = Vec::new();
    history.for_each(|_, l| {
        if l.seq <= start.seq {
            return Ok(());
        }
        if skip.contains(&l.seq) || rejected_before(l) {
            bump(&mut w.counts.skipped);
        } else if plan.until.is_some_and(|u| l.seq > u) && granting(l) {
            bump(&mut w.counts.rejected);
            if rejected_now.len() < REJECTED_RECORDED {
                rejected_now.push(l.seq);
            }
        } else if w.step(l)? {
            bump(&mut w.counts.replayed);
        } else {
            bump(&mut w.counts.skipped);
        }
        Ok(())
    })?;
    let mut counts = w.counts;
    if let (Some(tx), Some(creds)) = (tx, before) {
        counts.users_disabled = restore::no_longer_active(tx)?;
        counts.passkeys_removed = creds
            .checked_sub(restore::credential_count(tx)?)
            .ok_or_else(|| bad(start.seq, "replay added a credential row"))?;
        (counts.users_joined, counts.passkeys_added) = arrivals::counts(tx)?;
    }
    let apps = names(start.seq, at_start.as_ref(), APPS)?;
    let kept = names(start.seq, w.config.as_ref(), APPS)?;
    counts.clients_removed = missing(apps.iter(), |c| Ok(kept.contains(c)))?;
    Ok(Replayed {
        counts,
        final_config: w.config,
        max_revision,
        rejected_now,
    })
}

#[cfg(test)]
#[path = "replay_tests.rs"]
mod tests;
