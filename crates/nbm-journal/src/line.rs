//! One journal line (spec §4.2): fields, events, the hash rule and the canonical form.
use nbm_store::Head;
use nbm_types::canonical::write as write_value;
use nbm_types::{canonical_json, RealmId, Sha256Hex};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::ops::Range;

/// The journal format version this binary writes and reads.
pub const JV: u32 = 1;
/// `prev` of a journal's first line.
pub const ZERO_HASH: [u8; 32] = [0; 32];

macro_rules! events {
    ($($v:ident => $s:literal,)*) => {
        /// Every event of spec §4.2, realm and instance journals alike.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Event { $($v,)* }

        impl Event {
            pub const ALL: &'static [Event] = &[$(Event::$v,)*];

            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self { $(Event::$v => $s,)* }
            }

            /// The event with this wire name, if any.
            #[must_use]
            pub fn parse(s: &str) -> Option<Event> {
                match s { $($s => Some(Event::$v),)* _ => None }
            }
        }
    };
}

events! {
    RealmCreated => "realm.created",
    RealmApplied => "realm.applied",
    UserCreated => "user.created",
    UserDisabled => "user.disabled",
    UserEnabled => "user.enabled",
    UserReinvited => "user.reinvited",
    CredentialAdded => "credential.added",
    CredentialRemoved => "credential.removed",
    RoleAssigned => "role.assigned",
    RoleUnassigned => "role.unassigned",
    RealmAdminGranted => "realm_admin.granted",
    RealmAdminRevoked => "realm_admin.revoked",
    RolePurged => "role.purged",
    SessionEnded => "session.ended",
    SignoutEverywhere => "signout.everywhere",
    FamilyRevoked => "family.revoked",
    JtiDenied => "jti.denied",
    InviteVoided => "invite.voided",
    ClientSecretRotated => "client.secret_rotated",
    KeysRotated => "keys.rotated",
    SnapshotTaken => "snapshot.taken",
    JournalRefused => "journal.refused",
    RestoreFinalised => "restore.finalised",
    JournalRejected => "journal.rejected",
    JournalStarted => "journal.started",
    RealmTombstoned => "realm.tombstoned",
}

impl Event {
    /// Spec §4.2: the events `front` may stage. Every other event is `admin`-only.
    #[must_use]
    pub fn front_may_stage(self) -> bool {
        use Event::*;
        matches!(
            self,
            UserCreated
                | UserDisabled
                | UserEnabled
                | UserReinvited
                | CredentialAdded
                | CredentialRemoved
                | RoleAssigned
                | RoleUnassigned
                | RealmAdminGranted
                | RealmAdminRevoked
                | SessionEnded
                | SignoutEverywhere
                | FamilyRevoked
                | JtiDenied
                | InviteVoided
        )
    }

    /// Spec §4.2: the access-granting events. Every other event reduces access or is neutral.
    #[must_use]
    pub fn access_granting(self) -> bool {
        use Event::*;
        matches!(
            self,
            UserCreated | UserEnabled | CredentialAdded | RoleAssigned | RealmAdminGranted
        )
    }
}

impl Serialize for Event {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Event {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Event::parse(&s).ok_or_else(|| serde::de::Error::custom(format!("unknown event {s}")))
    }
}

/// Who a line came from. `admin` sets it; `front` never chooses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    Front,
    Admin,
}

impl Origin {
    fn as_str(self) -> &'static str {
        match self {
            Origin::Front => "front",
            Origin::Admin => "admin",
        }
    }
}

/// The actor of an `admin`-origin line (spec §4.2, §12): the socket's opaque actor string,
/// or `system` (the tick, the flusher, crash recovery, finalise).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor<'a> {
    System,
    Socket(&'a str),
}

impl Actor<'_> {
    #[must_use]
    pub fn to_value(&self) -> Value {
        match self {
            Actor::System => json!({"kind": "system"}),
            Actor::Socket(id) => json!({"kind": "admin_socket", "id": id}),
        }
    }
}

/// One line of a journal file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalLine {
    pub jv: u32,
    pub seq: u64,
    pub at: i64,
    pub origin: Origin,
    pub realm_id: RealmId,
    pub event: Event,
    pub subject: Value,
    pub actor: Value,
    pub details: Value,
    pub prev: Sha256Hex,
    pub hash: Sha256Hex,
}

/// `sha256(prev || canonical_json(line_without_hash))`.
#[must_use]
pub fn chain_hash(prev: &[u8; 32], line_without_hash: &Value) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(canonical_json(line_without_hash));
    h.finalize().into()
}

pub(crate) fn hex_sha(bytes: &[u8; 32]) -> Sha256Hex {
    Sha256Hex::from_bytes(bytes)
}

/// The 32 bytes of a validated hex digest.
#[must_use]
pub(crate) fn unhex(h: &Sha256Hex) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(h.as_str().as_bytes().chunks(2)) {
        let digit = |c: u8| match c {
            b'0'..=b'9' => c.wrapping_sub(b'0'),
            _ => c.wrapping_sub(b'a').wrapping_add(10),
        };
        if let [hi, lo] = pair {
            *o = (digit(*hi) << 4) | digit(*lo);
        }
    }
    out
}

/// Parses a 64-character lowercase hex digest into bytes (the same strict rule as the witness
/// files, one parser: `nbm_store::witness::parse_hex32`).
pub(crate) fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    nbm_store::witness::parse_hex32(s)
}

impl JournalLine {
    /// Builds the line that follows `prev`: `seq` is `prev.seq + 1`, `prev` is its hash, and
    /// `hash` is computed. Returns `None` if `seq` would overflow.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn seal(
        prev: Head,
        at: i64,
        origin: Origin,
        realm_id: &RealmId,
        event: Event,
        subject: Value,
        actor: Value,
        details: Value,
    ) -> Option<JournalLine> {
        let mut line = JournalLine {
            jv: JV,
            seq: prev.seq.checked_add(1)?,
            at,
            origin,
            realm_id: *realm_id,
            event,
            subject,
            actor,
            details,
            prev: hex_sha(&prev.hash),
            hash: hex_sha(&ZERO_HASH),
        };
        line.hash = hex_sha(&line.compute_hash());
        Some(line)
    }

    /// The full line as a JSON object.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("jv".into(), json!(self.jv));
        m.insert("seq".into(), json!(self.seq));
        m.insert("at".into(), json!(self.at));
        m.insert("origin".into(), json!(self.origin.as_str()));
        m.insert("realm_id".into(), json!(self.realm_id.to_string()));
        m.insert("event".into(), json!(self.event.as_str()));
        m.insert("subject".into(), self.subject.clone());
        m.insert("actor".into(), self.actor.clone());
        m.insert("details".into(), self.details.clone());
        m.insert("prev".into(), json!(self.prev.as_str()));
        m.insert("hash".into(), json!(self.hash.as_str()));
        Value::Object(m)
    }

    /// Appends `canonical_json(self.to_value())` to `out`, written field by field in sorted
    /// key order, and returns the byte range of its `,"hash":"…"` member: without that
    /// range, the bytes are the hash rule's `canonical_json(line_without_hash)`.
    fn write_canonical(&self, out: &mut Vec<u8>) -> Range<usize> {
        out.extend_from_slice(b"{\"actor\":");
        write_value(&self.actor, out);
        out.extend_from_slice(b",\"at\":");
        scalar(out, &self.at);
        out.extend_from_slice(b",\"details\":");
        write_value(&self.details, out);
        out.extend_from_slice(b",\"event\":");
        scalar(out, self.event.as_str());
        let start = out.len();
        out.extend_from_slice(b",\"hash\":");
        scalar(out, self.hash.as_str());
        let end = out.len();
        out.extend_from_slice(b",\"jv\":");
        scalar(out, &self.jv);
        out.extend_from_slice(b",\"origin\":");
        scalar(out, self.origin.as_str());
        out.extend_from_slice(b",\"prev\":");
        scalar(out, self.prev.as_str());
        out.extend_from_slice(b",\"realm_id\":");
        scalar(out, &self.realm_id);
        out.extend_from_slice(b",\"seq\":");
        scalar(out, &self.seq);
        out.extend_from_slice(b",\"subject\":");
        write_value(&self.subject, out);
        out.push(b'}');
        start..end
    }

    /// The hash rule over canonical bytes `full` whose `hash` member is at `skip`.
    fn hash_of(&self, full: &[u8], skip: Range<usize>) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.prev_bytes());
        // `skip` is within `full` (`write_canonical` made both); were it not, the hash would
        // not match and the line would be refused.
        for part in [full.get(..skip.start), full.get(skip.end..)] {
            h.update(part.unwrap_or_default());
        }
        h.finalize().into()
    }

    /// What `hash` must be: [`chain_hash`] of `prev` and the line without `hash`.
    #[must_use]
    pub fn compute_hash(&self) -> [u8; 32] {
        let mut b = Vec::with_capacity(512);
        let skip = self.write_canonical(&mut b);
        self.hash_of(&b, skip)
    }

    /// The canonical bytes of the line plus its terminating `\n`.
    #[must_use]
    pub fn to_line_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(512);
        self.write_canonical(&mut b);
        b.push(b'\n');
        b
    }

    /// The head this line establishes.
    #[must_use]
    pub fn head(&self) -> Head {
        Head {
            seq: self.seq,
            hash: unhex(&self.hash),
        }
    }

    #[must_use]
    pub fn prev_bytes(&self) -> [u8; 32] {
        unhex(&self.prev)
    }
}

/// Appends an integer or a string (an id, a digest, a name) exactly as `canonical_json`
/// writes it.
fn scalar(out: &mut Vec<u8>, v: &(impl Serialize + ?Sized)) {
    #[allow(clippy::expect_used)] // Serialising an integer or a string to a Vec cannot fail.
    serde_json::to_writer(out, v).expect("an integer or a string always serialises");
}

/// Why one line's bytes were rejected.
#[derive(Debug, PartialEq)]
pub(crate) enum LineError {
    TooNew(u64),
    Bad(String),
}

/// Parses one line's bytes (without `\n`). It must be a JSON object with a known `jv`, the
/// exact line fields and a canonical serialisation. Returns the line and what its `hash`
/// must be (checked by `ChainState::accept_hashed`).
pub(crate) fn parse_line(bytes: &[u8]) -> Result<(JournalLine, [u8; 32]), LineError> {
    // The typed parse is the fast path; any line it refuses takes the general one, which
    // decides how it is refused.
    let Ok(line) = serde_json::from_slice::<JournalLine>(bytes) else {
        let line = parse_value(bytes)?;
        let hash = line.compute_hash();
        return Ok((line, hash));
    };
    let mut canonical = Vec::with_capacity(bytes.len());
    let skip = line.write_canonical(&mut canonical);
    if canonical != bytes {
        // As for any refusal, the general path decides how (an array-form line is not a
        // too-new one). It can't accept these bytes: they are not its canonical form either.
        return Err(parse_value(bytes).err().unwrap_or_else(not_canonical));
    }
    known_jv(Some(u64::from(line.jv)))?;
    let hash = line.hash_of(&canonical, skip);
    Ok((line, hash))
}

fn known_jv(jv: Option<u64>) -> Result<(), LineError> {
    match jv {
        Some(jv) if jv == u64::from(JV) => Ok(()),
        Some(jv) if jv > u64::from(JV) => Err(LineError::TooNew(jv)),
        _ => Err(LineError::Bad(
            "jv is missing or not a known version".into(),
        )),
    }
}

fn not_canonical() -> LineError {
    LineError::Bad("the line is not canonically serialised".into())
}

fn parse_value(bytes: &[u8]) -> Result<JournalLine, LineError> {
    let v: Value = serde_json::from_slice(bytes).map_err(|e| LineError::Bad(e.to_string()))?;
    known_jv(v.get("jv").and_then(Value::as_u64))?;
    if canonical_json(&v) != bytes {
        return Err(not_canonical());
    }
    serde_json::from_value(v).map_err(|e| LineError::Bad(e.to_string()))
}

#[cfg(any(test, fuzzing))]
#[path = "line_reference.rs"]
pub(crate) mod reference;

#[cfg(test)]
#[path = "line_diff_tests.rs"]
mod diff_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        let mut b = [0u8; 32];
        for (i, x) in b.iter_mut().enumerate() {
            *x = u8::try_from(i * 8).unwrap();
        }
        let h = hex_sha(&b);
        assert_eq!(unhex(&h), b);
        assert_eq!(parse_hex32(h.as_str()), Some(b));
        assert_eq!(parse_hex32(&"A".repeat(64)), None);
    }

    #[test]
    fn every_event_round_trips_its_name() {
        for e in Event::ALL {
            assert_eq!(Event::parse(e.as_str()), Some(*e));
        }
        assert_eq!(Event::parse("realm.dropped"), None);
    }
}
