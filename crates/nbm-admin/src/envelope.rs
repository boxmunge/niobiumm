//! The request and response envelope (contract §6.2) and the mapping from parse failures to
//! error codes and JSON Pointers (§6.3).
use nbm_types::{pointer_push, ErrorCode, NbmError};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use serde_path_to_error::Segment;

macro_rules! ops {
    ($($variant:ident => $name:literal,)*) => {
        /// Every op the contract names (§6.4), implemented or not.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Op { $($variant,)* }

        impl Op {
            pub fn parse(s: &str) -> Option<Op> {
                match s { $($name => Some(Op::$variant),)* _ => None }
            }
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self { $(Op::$variant => $name,)* }
            }
        }
    };
}

ops! {
    RealmApply => "realm.apply",
    RealmStatus => "realm.status",
    RealmList => "realm.list",
    RealmPrune => "realm.prune",
    RealmTombstone => "realm.tombstone",
    ClientRotate => "client.rotate",
    InviteCreate => "invite.create",
    MemberList => "member.list",
    MemberDisable => "member.disable",
    MemberEnable => "member.enable",
    MemberReinvite => "member.reinvite",
    KeysRotate => "keys.rotate",
    ExportSnapshot => "export.snapshot",
    JournalExport => "journal.export",
    AuditExport => "audit.export",
    RestoreFinalise => "restore.finalise",
    Health => "health",
    Ping => "ping",
    AssetPut => "asset.put",
    RealmRetryStartUp => "realm.retry_start_up",
}

/// A request that passed envelope validation. `args` is still raw: each op parses its own.
#[derive(Debug)]
pub struct Request {
    pub id: String,
    pub op: Op,
    pub actor: String,
    pub args: Value,
}

/// A refused request: the `id` to echo (when it could be read) and why.
#[derive(Debug)]
pub struct Refusal {
    pub id: Option<String>,
    pub error: NbmError,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[allow(dead_code)] // checked before this struct is deserialised
    v: Value,
    id: String,
    op: String,
    actor: String,
    args: Value,
}

fn text_between_backticks(message: &str) -> Option<&str> {
    let rest = message.split_once('`')?.1;
    rest.split_once('`').map(|(inside, _)| inside)
}

/// Maps a serde failure to a contract error. `base` is the pointer of the value being parsed
/// (`""` for the whole request, `"/args"` for an op's arguments).
fn map_serde(err: &serde_path_to_error::Error<serde_json::Error>, base: &str) -> NbmError {
    let at = err.path().iter().fold(base.to_owned(), |p, seg| match seg {
        Segment::Seq { index } => pointer_push(&p, &index.to_string()),
        Segment::Map { key } => pointer_push(&p, key),
        Segment::Enum { variant } => pointer_push(&p, variant),
        Segment::Unknown => p,
    });
    let message = err.inner().to_string();
    let named = text_between_backticks(&message);
    // serde_path_to_error already ends the path at an unknown field's own key.
    let names_last = matches!(err.path().iter().next_back(), Some(Segment::Map { key }) if Some(key.as_str()) == named);
    match named {
        Some(name) if message.starts_with("unknown field") => NbmError::new(
            ErrorCode::UnknownField,
            Some(if names_last {
                at
            } else {
                pointer_push(&at, name)
            }),
            format!("The field `{name}` is not part of this request."),
            format!("Remove `{name}`; see the contract for the fields this operation accepts."),
        ),
        Some(name) if message.starts_with("missing field") => NbmError::new(
            ErrorCode::MissingField,
            Some(pointer_push(&at, name)),
            format!("The required field `{name}` is missing."),
            format!("Add `{name}` to the request."),
        ),
        _ if message.starts_with("cap_exceeded:") => NbmError::new(
            ErrorCode::CapExceeded,
            Some(at),
            message
                .trim_start_matches("cap_exceeded:")
                .trim()
                .to_owned(),
            "Send fewer entries; the limit is in the contract.",
        ),
        _ => {
            let what = plain_rule(&message, &at);
            NbmError::new(
                ErrorCode::InvalidValue,
                Some(at),
                what,
                "Correct the value to match the contract.",
            )
        }
    }
}

/// serde's wording ("invalid type: integer `5`, expected u8") as a plain sentence naming where.
fn plain_rule(message: &str, at: &str) -> String {
    let place = if at.is_empty() {
        "The request".to_owned()
    } else {
        format!("The value at {at}")
    };
    let plain_type = |t: &str| match t {
        "a map" | "struct" => "an object".to_owned(),
        "a sequence" | "a tuple" => "a list".to_owned(),
        t if t.starts_with(['u', 'i']) && t.chars().skip(1).all(|c| c.is_ascii_digit()) => {
            "a whole number".to_owned()
        }
        t if t.starts_with('f') && t.chars().skip(1).all(|c| c.is_ascii_digit()) => {
            "a number".to_owned()
        }
        t => t.replace('`', ""),
    };
    if let Some((_, expected)) = message.split_once(", expected ") {
        if message.starts_with("unknown variant") {
            return format!(
                "{place} must be one of: {}.",
                expected.replace('`', "").trim_start_matches("one of ")
            );
        }
        return format!("{place} must be {}.", plain_type(expected.trim()));
    }
    let sentence = message.trim_end_matches('.');
    format!("{place} is not acceptable: {sentence}.")
}

/// Gives an `internal` refusal a short reference, in its message and in the admin log line
/// for the same failure, so an operator can match the two (contract §6.3). Other codes pass
/// through unchanged.
#[must_use]
pub fn with_reference(mut e: NbmError) -> NbmError {
    if e.code != ErrorCode::Internal {
        return e;
    }
    let mut b = [0u8; 6];
    let reference = match getrandom::fill(&mut b) {
        Ok(()) => b.iter().map(|x| format!("{x:02x}")).collect::<String>(),
        Err(_) => "unavailable".to_owned(),
    };
    eprintln!(
        "admin: internal error ref {reference}: {} (fix: {})",
        e.message, e.fix
    );
    e.message = format!(
        "{} (reference {reference})",
        e.message.trim_end_matches('.')
    );
    e
}

/// Parses an op's `args` into `T` (use `deny_unknown_fields`); failures carry pointers
/// under `/args`.
///
/// # Errors
/// `unknown_field`, `missing_field`, `cap_exceeded` or `invalid_value`.
pub fn parse_args<T: DeserializeOwned>(args: &Value) -> Result<T, NbmError> {
    serde_path_to_error::deserialize(args).map_err(|e| map_serde(&e, "/args"))
}

fn refuse(id: &Option<String>, error: NbmError) -> Refusal {
    Refusal {
        id: id.clone(),
        error,
    }
}

fn len_error(field: &str, what: &str, max: usize) -> NbmError {
    NbmError::new(
        ErrorCode::InvalidValue,
        Some(format!("/{field}")),
        format!("`{field}` must be a string of 1 to {max} characters."),
        format!("Send {what} within that length."),
    )
}

/// Parses one request line.
///
/// # Errors
/// A [`Refusal`] for `bad_json`, `unsupported_version`, `unknown_op`, `unknown_field`,
/// `missing_field` or `invalid_value`; its `id` is `None` when the request's `id` isn't a
/// valid string.
pub fn parse_request(line: &[u8]) -> Result<Request, Refusal> {
    let value: Value = serde_json::from_slice(line).map_err(|e| Refusal {
        id: None,
        error: NbmError::new(
            ErrorCode::BadJson,
            None,
            format!("The line is not valid JSON: {e}."),
            "Send one JSON object per line.",
        ),
    })?;
    let Some(obj) = value.as_object() else {
        return Err(Refusal {
            id: None,
            error: NbmError::new(
                ErrorCode::BadJson,
                None,
                "The line is JSON but not an object.",
                "Send one JSON object per line.",
            ),
        });
    };
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| (1..=64).contains(&s.chars().count()))
        .map(str::to_owned);
    if let Some(v) = obj.get("v") {
        if v != &json!(1) {
            return Err(refuse(
                &id,
                NbmError::new(
                    ErrorCode::UnsupportedVersion,
                    Some("/v".into()),
                    format!("Version {v} is not supported; this service speaks version 1."),
                    "Send `\"v\": 1`.",
                ),
            ));
        }
    }
    let raw: Raw =
        serde_path_to_error::deserialize(&value).map_err(|e| refuse(&id, map_serde(&e, "")))?;
    if !(1..=64).contains(&raw.id.chars().count()) {
        return Err(refuse(&None, len_error("id", "an id", 64)));
    }
    if !(1..=128).contains(&raw.actor.chars().count()) {
        return Err(refuse(&id, len_error("actor", "an actor", 128)));
    }
    let Some(op) = Op::parse(&raw.op) else {
        return Err(refuse(
            &id,
            NbmError::new(
                ErrorCode::UnknownOp,
                Some("/op".into()),
                format!("`{}` is not an operation this service knows.", raw.op),
                "Use one of the operations listed in the contract (section 6.4).",
            ),
        ));
    };
    if !raw.args.is_object() {
        return Err(refuse(
            &id,
            NbmError::new(
                ErrorCode::InvalidValue,
                Some("/args".into()),
                "`args` must be an object.",
                "Send `{}` for an operation with no arguments.",
            ),
        ));
    }
    Ok(Request {
        id: raw.id,
        op,
        actor: raw.actor,
        args: raw.args,
    })
}

/// A success line body (the caller appends `\n`).
#[must_use]
pub fn success(id: &str, result: Value) -> Value {
    json!({"v": 1, "id": id, "ok": true, "result": result})
}

/// A refusal line body.
#[must_use]
pub fn refusal(id: Option<&str>, error: &NbmError) -> Value {
    json!({"v": 1, "id": id, "ok": false, "error": {
        "code": error.code, "field": error.field, "message": error.message, "fix": error.fix}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    struct Spec {
        #[allow(dead_code)]
        name: String,
        #[allow(dead_code)]
        items: Vec<Item>,
    }
    #[derive(Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    struct Item {
        #[allow(dead_code)]
        n: u8,
    }
    #[derive(Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    struct Args {
        #[allow(dead_code)]
        spec: Spec,
    }

    fn err_of(args: Value) -> NbmError {
        parse_args::<Args>(&args).unwrap_err()
    }

    #[test]
    fn pointers_cover_nested_unknown_missing_and_type_errors() {
        let e = err_of(json!({"spec": {"name": "a", "items": [], "extra": 1}}));
        assert_eq!(
            (e.code, e.field.as_deref()),
            (ErrorCode::UnknownField, Some("/args/spec/extra"))
        );
        let e = err_of(json!({"spec": {"items": []}}));
        assert_eq!(
            (e.code, e.field.as_deref()),
            (ErrorCode::MissingField, Some("/args/spec/name"))
        );
        let e = err_of(json!({"spec": {"name": "a", "items": [{"n": 1}, {"n": "x"}]}}));
        assert_eq!(
            (e.code, e.field.as_deref()),
            (ErrorCode::InvalidValue, Some("/args/spec/items/1/n"))
        );
        let e = err_of(json!({}));
        assert_eq!(
            (e.code, e.field.as_deref()),
            (ErrorCode::MissingField, Some("/args/spec"))
        );
    }

    #[test]
    fn keys_with_slashes_are_escaped() {
        let e = err_of(json!({"spec": {"name": "a", "items": [], "a/b~c": 1}}));
        assert_eq!(e.field.as_deref(), Some("/args/spec/a~1b~0c"));
    }
}
