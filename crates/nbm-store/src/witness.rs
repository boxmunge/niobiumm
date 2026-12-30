//! The witness files `admin` writes and `front` reads: `<realm_id>.gen` and `<realm_id>.head`.
//!
//! One implementation of both formats serves every reader and writer, so the format rules
//! cannot drift apart.
use crate::meta::Head;
use nbm_types::fsutil::atomic_write;
use nbm_types::{canonical_json, NbmError, RealmId};
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};

/// `front` reads the witness directory through a read-only mount (group 64100).
pub const WITNESS_MODE: u32 = 0o640;

/// Why a witness file could not be read.
#[derive(Debug)]
pub enum WitnessError {
    Io {
        path: PathBuf,
        source: io::Error,
    },
    /// The file isn't exactly in its format.
    Bad {
        path: PathBuf,
        why: &'static str,
    },
}

impl std::fmt::Display for WitnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Bad { path, why } => write!(f, "{}: {why}", path.display()),
        }
    }
}

impl std::error::Error for WitnessError {}

impl From<WitnessError> for NbmError {
    fn from(e: WitnessError) -> Self {
        let msg = e.to_string();
        let fix = match e {
            WitnessError::Io { .. } => {
                "Check the data directory permissions and disk space, then retry."
            }
            WitnessError::Bad { .. } => {
                "The witness file is malformed; restore the realm and run restore.finalise."
            }
        };
        NbmError::internal(msg, fix)
    }
}

/// Whether anything (a symlink included) sits at `path`.
///
/// # Errors
/// Any I/O error other than the path being absent.
pub fn marker_exists(path: &Path) -> io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Creates (`on`) or removes (`!on`) an empty marker file; says whether it changed.
///
/// # Errors
/// Any I/O error inspecting, creating or removing the marker.
pub fn set_marker(path: &Path, on: bool) -> io::Result<bool> {
    match (marker_exists(path)?, on) {
        (false, true) => atomic_write(path, b"", WITNESS_MODE).map(|()| true),
        (true, false) => {
            std::fs::remove_file(path)?;
            if let Some(dir) = path.parent() {
                nbm_types::fsutil::sync_dir(dir)?;
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Lowercase hex of 32 bytes.
#[must_use]
pub fn hex32(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Exactly 64 lowercase hex characters, else `None`.
#[must_use]
pub fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' | b'a'..=b'f' => char::from(c).to_digit(16),
        _ => None,
    };
    let mut out = [0u8; 32];
    let (pairs, _) = b.as_chunks::<2>();
    for (o, [hi, lo]) in out.iter_mut().zip(pairs) {
        *o = u8::try_from(digit(*hi)? << 4 | digit(*lo)?).ok()?;
    }
    Some(out)
}

#[must_use]
pub fn witness_head_path(witness_dir: &Path, realm_id: &RealmId) -> PathBuf {
    witness_dir.join(format!("{realm_id}.head"))
}

#[must_use]
pub fn witness_gen_path(witness_dir: &Path, realm_id: &RealmId) -> PathBuf {
    witness_dir.join(format!("{realm_id}.gen"))
}

/// `witness/<realm_id>.intent`: present while `admin` has an operation on the realm that
/// start-up recovery would finish (spec §10). `front` reads only its `op` and whose access
/// it removes ([`intent_head`]).
#[must_use]
pub fn witness_intent_path(witness_dir: &Path, realm_id: &RealmId) -> PathBuf {
    witness_dir.join(format!("{realm_id}.intent"))
}

/// `witness/<realm_id>.journal-full`: present while the realm's journal is over its quota.
/// `admin` creates and removes it after each flush; while it exists `front` refuses changes
/// that grant access, and still stages every change that removes it.
#[must_use]
pub fn witness_journal_full_path(witness_dir: &Path, realm_id: &RealmId) -> PathBuf {
    witness_dir.join(format!("{realm_id}.journal-full"))
}

/// Whether the realm's journal-full marker exists.
///
/// # Errors
/// Any I/O failure other than the file being absent.
pub fn journal_full(witness_dir: &Path, realm_id: &RealmId) -> Result<bool, WitnessError> {
    let path = witness_journal_full_path(witness_dir, realm_id);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(WitnessError::Io { path, source }),
    }
}

/// `witness/journal-space-low`: present while the journal or witness filesystem has less free
/// space than `admin`'s floor. `admin` creates and removes it; while it exists `front` refuses
/// changes that grant access in every realm, and still stages every change that removes it.
#[must_use]
pub fn witness_space_low_path(witness_dir: &Path) -> PathBuf {
    witness_dir.join("journal-space-low")
}

/// Whether the space-low marker exists.
///
/// # Errors
/// Any I/O failure other than the file being absent.
pub fn space_low(witness_dir: &Path) -> Result<bool, WitnessError> {
    let path = witness_space_low_path(witness_dir);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(WitnessError::Io { path, source }),
    }
}

/// The `op` of a plain outbox flush's intent. Rolling one forward only moves the journal head
/// and deletes staged rows, so it never races a member change.
pub const FLUSH_INTENT_OP: &str = "flush";

/// The most bytes of an intent record [`intent_head`] reads. A journal commit's record holds at
/// most one bounded batch of lines; a record past this is refused as `Bad`.
pub const INTENT_READ_MAX: u64 = 16 << 20;

/// The fields of an intent record [`intent_head`] keeps; every other value is skipped
/// while it is read, never built.
#[derive(serde::Deserialize)]
struct OpOnly {
    op: String,
    #[serde(default)]
    args_redacted: Option<ArgsSeen>,
}

/// The arguments that name whose access an op removes; any other argument is skipped.
#[derive(serde::Deserialize)]
struct ArgsSeen {
    user_id: Option<serde_json::Value>,
    label: Option<serde_json::Value>,
    revoke_families: Option<serde_json::Value>,
}

/// What `front` reads of an open intent record: its `op`, and whose access it removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentHead {
    pub op: String,
    /// The member a `member.disable` or `member.reinvite` removes.
    pub member: Option<String>,
    /// The app client (label) whose refresh families a `client.rotate` with
    /// `revoke_families` revokes.
    pub families_of: Option<String>,
}

/// The `op` of the realm's open intent; `None` when there is none ([`intent_head`]).
///
/// # Errors
/// As [`intent_head`].
pub fn intent_op(witness_dir: &Path, realm_id: &RealmId) -> Result<Option<String>, WitnessError> {
    Ok(intent_head(witness_dir, realm_id)?.map(|h| h.op))
}

/// The `op` of the realm's open intent and whose access it removes; `None` when there is
/// none. The record is read as a stream of at most [`INTENT_READ_MAX`] bytes and only these
/// are kept, so what this costs in memory does not grow with the record.
///
/// # Errors
/// `Io` for any read failure but a missing file; `Bad` when the file isn't a JSON object
/// with a string `op`, or is longer than [`INTENT_READ_MAX`].
pub fn intent_head(
    witness_dir: &Path,
    realm_id: &RealmId,
) -> Result<Option<IntentHead>, WitnessError> {
    use std::io::Read;
    let path = witness_intent_path(witness_dir, realm_id);
    let file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(WitnessError::Io { path, source }),
    };
    let bad = |path| WitnessError::Bad {
        path,
        why: "not a JSON object with a string op, within the size an intent may have",
    };
    match file.metadata() {
        Ok(m) if m.len() > INTENT_READ_MAX => return Err(bad(path)),
        Ok(_) => {}
        Err(source) => return Err(WitnessError::Io { path, source }),
    }
    // Records are replaced whole, never grown in place; the cap holds a replacement too.
    let reader = io::BufReader::new(file.take(INTENT_READ_MAX));
    match serde_json::from_reader::<_, OpOnly>(reader) {
        Ok(o) => subject(o)
            .map(Some)
            .map_err(|why| WitnessError::Bad { path, why }),
        Err(e) if e.is_io() => Err(WitnessError::Io {
            path,
            source: e.into(),
        }),
        Err(_) => Err(bad(path)),
    }
}

/// What fixes an intent record that can't be read, by why it can't.
#[must_use]
pub fn unreadable_fix(e: &WitnessError) -> &'static str {
    match e {
        WitnessError::Io { .. } => "With the containers stopped, give the witness directory owner 64103, group 64100 and mode 2750 (chown 64103:64100; chmod 2750), and the record mode 0640.",
        WitnessError::Bad { .. } => "The record is not a valid intent record: with the containers stopped, put it back from a backup of the witness directory, or remove it (the operation it records is then not finished).",
    }
}

/// Whose access `o` removes. A removal that doesn't name its subject plainly is refused, so
/// `front` never takes it for one that removes nobody's.
fn subject(o: OpOnly) -> Result<IntentHead, &'static str> {
    use serde_json::Value::{Bool, String as Text};
    let (mut member, mut families_of) = (None, None);
    match (o.op.as_str(), o.args_redacted) {
        (
            "member.disable" | "member.reinvite",
            Some(ArgsSeen {
                user_id: Some(Text(u)),
                ..
            }),
        ) => {
            member = Some(u);
        }
        ("member.disable" | "member.reinvite", _) => {
            return Err("a member removal without a string user_id")
        }
        ("client.rotate", Some(a)) => match (a.revoke_families, a.label) {
            (None | Some(Bool(false)), _) => {}
            (Some(Bool(true)), Some(Text(l))) => families_of = Some(l),
            _ => return Err("a client.rotate whose revoke_families or label is malformed"),
        },
        ("client.rotate", None) => return Err("a client.rotate without its arguments"),
        _ => {}
    }
    Ok(IntentHead {
        op: o.op,
        member,
        families_of,
    })
}

#[must_use]
pub fn head_to_value(head: Head) -> Value {
    json!({"seq": head.seq, "hash": hex32(&head.hash)})
}

/// `{"seq": N, "hash": "<64 hex>"}` exactly.
#[must_use]
pub fn head_from_value(v: &Value) -> Option<Head> {
    let m = v.as_object().filter(|m| m.len() == 2)?;
    Some(Head {
        seq: m.get("seq")?.as_u64()?,
        hash: parse_hex32(m.get("hash")?.as_str()?)?,
    })
}

/// Writes the witness head atomically (temp file, fsync, rename, directory fsync).
///
/// # Errors
/// Any I/O error.
pub fn write_head(witness_dir: &Path, realm_id: &RealmId, head: Head) -> io::Result<()> {
    atomic_write(
        &witness_head_path(witness_dir, realm_id),
        &canonical_json(&head_to_value(head)),
        WITNESS_MODE,
    )
}

/// Writes `<realm_id>.gen`: the data generation as exactly 64 lowercase hex characters, with
/// no newline.
///
/// # Errors
/// Any I/O error.
pub fn write_gen(witness_dir: &Path, realm_id: &RealmId, generation: [u8; 32]) -> io::Result<()> {
    atomic_write(
        &witness_gen_path(witness_dir, realm_id),
        hex32(&generation).as_bytes(),
        WITNESS_MODE,
    )
}

/// `None` when the file doesn't exist.
fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, WitnessError> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(WitnessError::Io {
            path: path.to_path_buf(),
            source: e,
        }),
    }
}

/// Reads the witness head; `None` when the file doesn't exist.
///
/// # Errors
/// `Io`, or `Bad` when the file isn't exactly a canonical head.
pub fn read_head(witness_dir: &Path, realm_id: &RealmId) -> Result<Option<Head>, WitnessError> {
    let path = witness_head_path(witness_dir, realm_id);
    let Some(bytes) = read_optional(&path)? else {
        return Ok(None);
    };
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(|v| canonical_json(v) == bytes)
        .as_ref()
        .and_then(head_from_value)
        .map(Some)
        .ok_or(WitnessError::Bad {
            path,
            why: "not a canonical {seq, hash} head",
        })
}

/// Reads `<realm_id>.gen`; `None` when the file doesn't exist. Nothing is trimmed or
/// normalised: a trailing newline or an uppercase digit is a `Bad`.
///
/// # Errors
/// `Io`, or `Bad` when the file isn't exactly 64 lowercase hex characters.
pub fn read_gen(witness_dir: &Path, realm_id: &RealmId) -> Result<Option<[u8; 32]>, WitnessError> {
    let path = witness_gen_path(witness_dir, realm_id);
    let Some(bytes) = read_optional(&path)? else {
        return Ok(None);
    };
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(parse_hex32)
        .map(Some)
        .ok_or(WitnessError::Bad {
            path,
            why: "not exactly 64 lowercase hex characters",
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid() -> RealmId {
        RealmId::parse("rlm_01jf0000000000000000000000").unwrap()
    }

    fn head() -> Head {
        Head {
            seq: 3,
            hash: [9; 32],
        }
    }

    #[test]
    fn gen_round_trips_and_is_64_hex_without_newline() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(read_gen(d.path(), &rid()).unwrap(), None);
        write_gen(d.path(), &rid(), [0xab; 32]).unwrap();
        let raw = std::fs::read(witness_gen_path(d.path(), &rid())).unwrap();
        assert_eq!(raw, "ab".repeat(32).into_bytes());
        assert_eq!(read_gen(d.path(), &rid()).unwrap(), Some([0xab; 32]));
    }

    #[test]
    fn read_gen_refuses_trailing_newline() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            witness_gen_path(d.path(), &rid()),
            format!("{}\n", "ab".repeat(32)),
        )
        .unwrap();
        assert!(matches!(
            read_gen(d.path(), &rid()),
            Err(WitnessError::Bad { .. })
        ));
    }

    #[test]
    fn read_gen_refuses_uppercase_and_wrong_length() {
        let d = tempfile::tempdir().unwrap();
        for bad in ["AB".repeat(32), "ab".repeat(31), String::new()] {
            std::fs::write(witness_gen_path(d.path(), &rid()), bad).unwrap();
            assert!(matches!(
                read_gen(d.path(), &rid()),
                Err(WitnessError::Bad { .. })
            ));
        }
    }

    #[test]
    fn intent_op_reads_op_and_refuses_garbage() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(intent_op(d.path(), &rid()).unwrap(), None);
        let p = witness_intent_path(d.path(), &rid());
        std::fs::write(&p, br#"{"op":"flush","step":"appended"}"#).unwrap();
        assert_eq!(
            intent_op(d.path(), &rid()).unwrap().as_deref(),
            Some(FLUSH_INTENT_OP)
        );
        for bad in [&b"{}"[..], b"not json", br#"{"op":5}"#, b"[]", b""] {
            std::fs::write(&p, bad).unwrap();
            assert!(matches!(
                intent_op(d.path(), &rid()),
                Err(WitnessError::Bad { .. })
            ));
        }
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir(&p).unwrap();
        assert!(matches!(
            intent_op(d.path(), &rid()),
            Err(WitnessError::Io { .. })
        ));
    }

    #[test]
    fn intent_head_names_whose_access_an_op_removes() {
        let d = tempfile::tempdir().unwrap();
        let p = witness_intent_path(d.path(), &rid());
        let head = |rec: &str| {
            std::fs::write(&p, rec).unwrap();
            let h = intent_head(d.path(), &rid()).unwrap().unwrap();
            (h.member, h.families_of)
        };
        let user = "01jf0000000000000000000000";
        let disable = format!(
            r#"{{"args_redacted":{{"realm":"shop","user_id":"{user}"}},"op":"member.disable"}}"#
        );
        assert_eq!(head(&disable), (Some(user.to_owned()), None));
        let enable = disable.replace("member.disable", "member.enable");
        assert_eq!(head(&enable), (None, None));
        let rotate =
            r#"{"args_redacted":{"label":"web","revoke_families":true},"op":"client.rotate"}"#;
        assert_eq!(head(rotate), (None, Some("web".to_owned())));
        assert_eq!(head(&rotate.replace("true", "false")), (None, None));
        for other in [
            r#"{"args_redacted":null,"op":"flush"}"#,
            r#"{"op":"flush"}"#,
        ] {
            assert_eq!(head(other), (None, None));
        }
        // A removal that doesn't name its subject plainly can't be read.
        for bad in [
            r#"{"op":"member.disable"}"#.to_owned(),
            r#"{"args_redacted":null,"op":"member.reinvite"}"#.to_owned(),
            r#"{"args_redacted":{"user_id":5},"op":"member.disable"}"#.to_owned(),
            r#"{"op":"client.rotate"}"#.to_owned(),
            rotate.replace("true", "1"),
            rotate.replace(r#""label":"web","#, ""),
        ] {
            std::fs::write(&p, &bad).unwrap();
            assert!(
                matches!(intent_head(d.path(), &rid()), Err(WitnessError::Bad { .. })),
                "{bad}"
            );
        }
    }

    #[test]
    fn head_round_trips() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(read_head(d.path(), &rid()).unwrap(), None);
        write_head(d.path(), &rid(), head()).unwrap();
        assert_eq!(read_head(d.path(), &rid()).unwrap(), Some(head()));
    }

    #[test]
    fn read_head_refuses_non_canonical() {
        let d = tempfile::tempdir().unwrap();
        let hash = "ab".repeat(32);
        let p = witness_head_path(d.path(), &rid());
        for bad in [
            format!(r#"{{"seq": 3, "hash": "{hash}"}}"#),
            format!("{{\"hash\":\"{hash}\",\"seq\":3}}\n"),
            format!(r#"{{"hash":"{hash}","seq":3,"x":1}}"#),
            format!(r#"{{"hash":"{}","seq":3}}"#, hash.to_uppercase()),
        ] {
            std::fs::write(&p, &bad).unwrap();
            assert!(
                matches!(read_head(d.path(), &rid()), Err(WitnessError::Bad { .. })),
                "{bad}"
            );
        }
    }

    #[test]
    fn intent_op_reads_only_op_and_refuses_an_oversized_record() {
        let d = tempfile::tempdir().unwrap();
        let path = witness_intent_path(d.path(), &rid());
        assert_eq!(intent_op(d.path(), &rid()).unwrap(), None);
        // `op` after a large field, as canonical JSON orders it.
        let big = "x".repeat(1 << 20);
        std::fs::write(&path, format!(r#"{{"lines":["{big}"],"op":"flush"}}"#)).unwrap();
        assert_eq!(
            intent_op(d.path(), &rid()).unwrap().as_deref(),
            Some("flush")
        );
        std::fs::write(&path, br#"{"lines":[]}"#).unwrap();
        assert!(matches!(
            intent_op(d.path(), &rid()),
            Err(WitnessError::Bad { .. })
        ));
        // A well-formed record past the cap is refused unread.
        let over = "x".repeat(usize::try_from(INTENT_READ_MAX).unwrap());
        std::fs::write(&path, format!(r#"{{"lines":["{over}"],"op":"flush"}}"#)).unwrap();
        assert!(matches!(
            intent_op(d.path(), &rid()),
            Err(WitnessError::Bad { .. })
        ));
    }
}
