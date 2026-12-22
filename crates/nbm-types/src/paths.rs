//! Every path admin touches, resolved beneath `--root` (contract §2.3). One place, so the
//! binary and later ops agree on the layout.
use crate::RealmId;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Paths {
    root: PathBuf,
}

impl Paths {
    /// `root` must already be canonical: SQLite refuses symbolic links in a store's path.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn lib(&self) -> PathBuf {
        self.root.join("var/lib/niobiumm")
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `/run/niobiumm/signer`, the directory holding the signer socket.
    #[must_use]
    pub fn signer_dir(&self) -> PathBuf {
        self.root.join("run/niobiumm/signer")
    }

    /// `/run/niobiumm/admin`, the directory holding the admin socket.
    #[must_use]
    pub fn admin_dir(&self) -> PathBuf {
        self.root.join("run/niobiumm/admin")
    }

    /// The signer's private key directory (mounted by the signer only).
    #[must_use]
    pub fn keys_dir(&self) -> PathBuf {
        self.lib().join("keys")
    }

    /// The control plane's proxy token, mounted read-only into `front`.
    #[must_use]
    pub fn proxy_token(&self) -> PathBuf {
        self.root.join("etc/niobiumm/proxy-token")
    }

    #[must_use]
    pub fn admin_sock(&self) -> PathBuf {
        self.admin_dir().join("admin.sock")
    }

    #[must_use]
    pub fn signer_sock(&self) -> PathBuf {
        self.signer_dir().join("signer.sock")
    }

    #[must_use]
    pub fn data_dir(&self) -> PathBuf {
        self.lib().join("data")
    }

    /// Where `front` touches an empty `<realm_id>` marker after staging an event (spec §4.3).
    #[must_use]
    pub fn outbox_pending_dir(&self) -> PathBuf {
        self.data_dir().join("outbox-pending")
    }

    /// The directory holding `<realm_id>.sqlite`.
    #[must_use]
    pub fn stores_dir(&self) -> PathBuf {
        self.data_dir().join("realms")
    }

    #[must_use]
    pub fn store(&self, id: &RealmId) -> PathBuf {
        self.stores_dir().join(format!("{id}.sqlite"))
    }

    #[must_use]
    pub fn config_dir(&self) -> PathBuf {
        self.lib().join("config")
    }

    #[must_use]
    pub fn config(&self, id: &RealmId) -> PathBuf {
        self.config_dir().join(format!("{id}.json"))
    }

    #[must_use]
    pub fn journal_dir(&self) -> PathBuf {
        self.lib().join("journal")
    }

    #[must_use]
    pub fn instance_journal(&self) -> PathBuf {
        self.journal_dir().join("instance.jsonl")
    }

    #[must_use]
    pub fn realm_journal(&self, id: &RealmId) -> PathBuf {
        self.journal_dir().join(format!("{id}.jsonl"))
    }

    #[must_use]
    pub fn witness_dir(&self) -> PathBuf {
        self.lib().join("witness")
    }

    #[must_use]
    pub fn export_dir(&self) -> PathBuf {
        self.lib().join("export")
    }
}
