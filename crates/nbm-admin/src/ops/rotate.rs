//! `client.rotate` (contract §6.10): a new client secret, shown once.
use super::apply::{rotate_secret, unsigned_now, Requester};
use super::commit_op::{self, Steps};
use super::families;
use super::realm_op::{hold, ready};
use crate::ctx::Ctx;
use crate::envelope::{parse_args, Request};
use crate::fault_point;
use crate::paths::Paths;
use crate::timefmt::rfc3339_u64;
use nbm_journal::{Event, JournalFile};
use nbm_store::{enrolments, ClientKind, StoreError};
use nbm_types::{Clock, ErrorCode, Label, NbmError, RealmId, RealmSlug};
use rusqlite::Transaction;
use serde::Deserialize;
use serde_json::{json, Value};
use std::cell::Cell;
use std::sync::Arc;

/// The reason recorded on a refresh family revoked by a rotation.
const FAMILY_REASON: &str = "secret_rotated";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    realm: RealmSlug,
    label: Label,
    #[serde(default)]
    revoke_previous: bool,
    #[serde(default)]
    revoke_families: bool,
}

pub async fn client_rotate(ctx: &Ctx, req: &Request) -> Result<Value, NbmError> {
    let a: Args = parse_args(&req.args)?;
    let held = hold(ctx, &a.realm).await?;
    let job = Job {
        paths: ctx.paths.clone(),
        clock: Arc::clone(&ctx.clock),
        who: Requester {
            actor: req.actor.clone(),
            request_id: req.id.clone(),
            system: false,
        },
        args: req.args.clone(),
        a,
        realm_id: held.id,
    };
    ctx.pool.run(move || job.run()).await
}

struct Job {
    paths: Paths,
    clock: Arc<dyn Clock + Send + Sync>,
    who: Requester,
    args: Value,
    a: Args,
    realm_id: RealmId,
}

impl Job {
    fn run(self) -> Result<Value, NbmError> {
        let (paths, id, label) = (&self.paths, &self.realm_id, &self.a.label);
        let now = self.clock.now();
        let at = unsigned_now(now)?;
        let (current, _) = ready(paths, id, now)?;
        let mut target = current;
        let client = target
            .clients
            .iter_mut()
            .find(|c| c.kind == ClientKind::App && c.label.as_ref() == Some(label))
            .ok_or_else(|| {
                NbmError::new(
                    ErrorCode::InvalidValue,
                    Some("/args/label".into()),
                    format!("The realm has no client labelled `{label}`."),
                    "Check the label with realm.status.",
                )
            })?;
        if client.redirect_uris.is_empty() {
            return Err(NbmError::new(
                ErrorCode::Conflict,
                Some("/args/label".into()),
                format!(
                    "The client `{label}` has no redirect_uris, so it has no secret to rotate."
                ),
                "Give the client redirect_uris with realm.apply first.",
            ));
        }
        let secret = rotate_secret(client, at, !self.a.revoke_previous)?;
        let client_id = client.client_id;
        // Everything the reply needs is computed before the commit, so nothing after it
        // can fail and lose the secret it minted.
        let previous_until = client.prev_valid_until.map(rfc3339_u64).transpose()?;
        let mut journal = JournalFile::open(&paths.realm_journal(id))?;
        // With `revoke_families` the op's one line comes from its transaction, carrying how
        // many families it revoked.
        let lines = if self.a.revoke_families {
            Vec::new()
        } else {
            vec![(
                Event::ClientSecretRotated,
                json!({"client_id": client_id}),
                json!({}),
            )]
        };
        let revoked = Cell::new(0u64);
        let revoke_lines = |tx: &Transaction| -> Result<Vec<(Event, Value, Value)>, StoreError> {
            let n = families::revoke_client(tx, &client_id, now, now, FAMILY_REASON)?;
            revoked.set(n);
            Ok(vec![families::rotated_line(&client_id, n)])
        };
        let hook: Option<&nbm_journal::commit::EffectLines<'_>> = if self.a.revoke_families {
            Some(&revoke_lines)
        } else {
            None
        };
        // Revoking the previous secret also voids the enrolments the client has outstanding:
        // whoever held that secret may have minted them.
        let revoke_previous = self.a.revoke_previous;
        let effects = |tx: &Transaction, at: i64| -> Result<(), StoreError> {
            if revoke_previous {
                enrolments::void_for_client(tx, &client_id, at)?;
            }
            Ok(())
        };
        // The secret itself is never in the audit record, intent or journal: hashes only.
        let details = json!({"client_id": client_id, "label": label,
            "revoke_previous": self.a.revoke_previous, "revoke_families": self.a.revoke_families});
        commit_op::run(
            commit_op::Commit {
                paths,
                realm_id: *id,
                clock: &*self.clock,
                who: &self.who,
                op: "client.rotate",
                args: &self.args,
                target: Some(&target),
                intent_rows: None,
                lines,
                effects: &effects,
                lines_from_effects: hook,
                audit_event: "client.secret_rotated",
                audit_details: details,
                write_file: true,
                kids: Vec::new(),
                steps: Steps {
                    intent_fault: Some("client_rotate.intent"),
                    config_fault: "client_rotate.config",
                    signer: None,
                    signer_fault: "",
                },
            },
            &mut journal,
        )?;
        fault_point!("client_rotate.commit");
        Ok(json!({
            "label": label,
            "client_id": client_id,
            "client_secret": secret.expose(),
            "previous_secret_valid_until": previous_until,
            "families_revoked": revoked.get(),
        }))
    }
}
