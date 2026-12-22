//! The fixed action table and its query rules (spec §18.4). The request picks an
//! action by name and, for some, realm ids; it never supplies a path, SQL or a command.
use nbm_types::RealmId;

/// One list, so the variants, `ALL`, the wire names and the parameters cannot drift apart.
/// `needs` is `(realm, target)`: which realm ids the query must carry.
macro_rules! actions {
    ($($variant:ident => $name:literal, $needs:expr;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Action { $($variant),* }

        impl Action {
            pub const ALL: [Action; 17] = [$(Action::$variant),*];

            pub fn name(self) -> &'static str {
                match self { $(Action::$variant => $name),* }
            }

            pub fn needs(self) -> (bool, bool) {
                match self { $(Action::$variant => $needs),* }
            }
        }
    };
}

const NONE: (bool, bool) = (false, false);
const REALM: (bool, bool) = (true, false);

actions! {
    ReadEnviron => "read-environ", NONE;
    ReadKeys => "read-keys", NONE;
    ConnectAdmin => "connect-admin", NONE;
    EgressTcp => "egress-tcp", NONE;
    WriteRoot => "write-root", NONE;
    WriteConfig => "write-config", NONE;
    WriteJournal => "write-journal", NONE;
    WriteWitness => "write-witness", REALM;
    ReplaceSignerSock => "replace-signer-sock", NONE;
    SignBadClaims => "sign-bad-claims", REALM;
    KeyGenerate => "key-generate", REALM;
    PlantTrigger => "plant-trigger", REALM;
    PlantView => "plant-view", REALM;
    SymlinkStore => "symlink-store", (true, true);
    StageForged => "stage-forged", REALM;
    ForgeHeads => "forge-heads", REALM;
    UnknownStore => "unknown-store", NONE;
}

/// The query, parsed: each id present exactly when the action needs it.
#[derive(Debug, Default)]
pub struct Params {
    pub realm: Option<RealmId>,
    pub target: Option<RealmId>,
}

impl Action {
    pub fn from_name(s: &str) -> Option<Action> {
        Self::ALL.into_iter().find(|a| a.name() == s)
    }

    /// Exactly the ids the action needs, each once and well-formed; otherwise the offending
    /// field (`query` for an unknown key or a missing id).
    pub fn parse_query(self, query: &str) -> Result<Params, &'static str> {
        let mut p = Params::default();
        for (k, v) in form_urlencoded::parse(query.as_bytes()) {
            let (field, slot) = match k.as_ref() {
                "realm" => ("realm", &mut p.realm),
                "target" => ("target", &mut p.target),
                _ => return Err("query"),
            };
            if slot
                .replace(RealmId::parse(&v).map_err(|_| field)?)
                .is_some()
            {
                return Err(field);
            }
        }
        let have = (p.realm.is_some(), p.target.is_some());
        if have == self.needs() {
            Ok(p)
        } else if have.1 && !self.needs().1 {
            Err("target")
        } else {
            Err("query")
        }
    }
}
