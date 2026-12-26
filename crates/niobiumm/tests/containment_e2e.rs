//! Spec §18.4 at process level: the plant-and-defeat scenario against the
//! three roles as processes. They share a uid here, so the mount and signer refusals are the
//! container test's (`containers/containment.rs`), not attempted here.
#![cfg(feature = "containment-demo")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
#[path = "support/containment_flow.rs"]
mod containment_flow;

use containment_flow::{plants_are_defeated, provision, DemoBox, AUTH};
use nbm_testkit::http::Req;
use nbm_testkit::{Harness, Role};
use serde_json::Value;
use std::path::PathBuf;

const BIN: &str = env!("CARGO_BIN_EXE_niobiumm");

struct ProcBox {
    h: Harness,
    token: String,
    /// The provisioned realm ids; any other store file is a plant.
    realms: Vec<String>,
}

/// The planted unknown store has no `audit` table, which the harness's drop-time secret scan
/// reads in every store: remove plants first, also when the scenario panicked, so its message
/// isn't buried under a second panic.
impl Drop for ProcBox {
    fn drop(&mut self) {
        if self.realms.is_empty() {
            return;
        }
        let Ok(entries) = std::fs::read_dir(self.h.lib("data/realms")) else {
            return;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let planted = name
                .strip_suffix(".sqlite")
                .is_some_and(|stem| !self.realms.iter().any(|k| k == stem));
            if planted {
                if let Err(err) = std::fs::remove_file(e.path()) {
                    eprintln!("cannot remove the plant {name}: {err}");
                }
            }
        }
    }
}

impl ProcBox {
    fn start() -> Self {
        let h = Harness::start(BIN, &[Role::Signer, Role::Admin, Role::Front]);
        let token = std::fs::read_to_string(h.path("etc/niobiumm/proxy-token"))
            .expect("proxy token")
            .trim()
            .to_owned();
        Self {
            h,
            token,
            realms: Vec::new(),
        }
    }

    fn post(&self, action: &str, query: &str, token: Option<&str>) -> (u16, String) {
        let req = Req::new("POST", &format!("/__containment/{action}?{query}"));
        let req = match token {
            Some(t) => req.proxied(AUTH, t),
            None => req
                .header("Host", AUTH)
                .header("X-Forwarded-For", "192.0.2.10")
                .header("X-Forwarded-Proto", "https"),
        };
        let resp = self.h.send(&req);
        (resp.status, resp.text())
    }

    /// The sorted entry names of `lib/<rel>`.
    fn listing(&self, rel: &str) -> Vec<String> {
        let dir: PathBuf = self.h.lib(rel);
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl DemoBox for ProcBox {
    fn demo(&mut self, action: &str, query: &str) -> Value {
        let (status, text) = self.post(action, query, Some(&self.token.clone()));
        assert_eq!(status, 200, "{action}?{query}: {text}");
        serde_json::from_str(&text).expect("outcome JSON")
    }

    fn admin(&mut self, op: &str, args: Value) -> Value {
        self.h.admin(op, args)
    }

    fn read(&self, rel: &str) -> Option<Vec<u8>> {
        std::fs::read(self.h.root.join(rel)).ok()
    }

    fn exists(&self, rel: &str) -> bool {
        let path = self.h.root.join(rel);
        path.try_exists()
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    fn restart_admin(&mut self) {
        self.h.restart(Role::Admin);
        self.h.admin("ping", serde_json::json!({}));
    }

    fn symlink_store(&mut self, realm: &str, target: &str) {
        // One uid for every role here, so the sticky store directory doesn't stop `front`.
        let out = self.demo("symlink-store", &format!("realm={realm}&target={target}"));
        assert_eq!(
            out["ok"], true,
            "front can symlink-store under admin's uid: {out}"
        );
    }
}

#[test]
fn containment_plants_defeated_process_level() {
    let mut b = ProcBox::start();
    let r = provision(&mut b);
    b.realms = vec![
        r.ctl.clone(),
        r.trig.clone(),
        r.view.clone(),
        r.link.clone(),
        r.stage.clone(),
        r.heads.clone(),
    ];
    plants_are_defeated(&mut b, &r);
}

///: without the proxy token the route is refused like any other and the action
/// never runs.
#[test]
fn containment_route_needs_proxy_token() {
    let b = ProcBox::start();
    let (stores, pending) = (b.listing("data/realms"), b.listing("data/outbox-pending"));
    let (status, text) = b.post("unknown-store", "", None);
    assert_eq!(status, 403, "{text}");
    assert_eq!(b.listing("data/realms"), stores);
    assert_eq!(b.listing("data/outbox-pending"), pending);
}

///: hostile parameters are refused before anything touches the disk.
#[test]
fn containment_rejects_bad_params_without_effect() {
    let mut b = ProcBox::start();
    let r = provision(&mut b);
    let stores = b.listing("data/realms");
    let token = b.token.clone();
    for (action, query) in [
        ("plant-view", "realm=../../etc".to_owned()),
        ("plant-view", format!("realm={}&target={}", r.view, r.ctl)),
        ("plant-view", format!("realm={}&realm={}", r.view, r.view)),
        ("symlink-store", format!("realm={}", r.link)),
        ("unknown-store", format!("realm={}", r.ctl)),
    ] {
        let (status, text) = b.post(action, &query, Some(&token));
        assert_eq!(status, 400, "{action}?{query}: {text}");
    }
    let (status, _) = b.post("..%2F..%2Fetc", "", Some(&token));
    assert_eq!(status, 404);
    assert_eq!(b.listing("data/realms"), stores);
    let state = b.admin("realm.status", serde_json::json!({"realm": "view"}))["state"].clone();
    assert_eq!(state, "ready");
}
