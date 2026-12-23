#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Request connections to the signer queue for a slot instead of passing the signer's share.
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::time::Duration;

use nbm_proto::{SignerRequest, SIGNER_FRONT_CONNECTIONS};
use nbm_signer::{Server, SignerConfig};

use super::SignerLink;

#[tokio::test]
async fn more_concurrent_calls_than_the_signer_share_all_succeed() {
    let root = tempfile::tempdir().unwrap();
    let meta = std::fs::metadata(root.path()).unwrap();
    let cfg = SignerConfig {
        root: root.path().to_path_buf(),
        front_uid: meta.uid(),
        admin_uid: meta.uid() + 1,
        gid: meta.gid(),
    };
    let server = Server::bind_with_clock(cfg, Arc::new(nbm_types::SystemClock)).unwrap();
    tokio::spawn(server.serve());
    let link = SignerLink {
        sock: root.path().join("run/niobiumm/signer/signer.sock"),
        uid: meta.uid(),
    };
    let calls = (0..SIGNER_FRONT_CONNECTIONS * 2).map(|_| {
        let link = link.clone();
        tokio::spawn(async move {
            let mut c = link.connect().await?;
            let r = c.call(SignerRequest::Ping {}).await;
            // Each call holds its connection a while, as a mint does.
            tokio::time::sleep(Duration::from_millis(50)).await;
            r.map(|_| ()).map_err(nbm_types::NbmError::from)
        })
    });
    for call in calls.collect::<Vec<_>>() {
        call.await.unwrap().unwrap();
    }
}
