//! The realm admin page as a browser drives it: a realm admin enrolled and reauthenticated,
//! and page writes with a fresh admin form token.
use super::browser::{invite_admin, Browser};
use nbm_testkit::passkey::TestAuthenticator;
use nbm_testkit::Harness;
use serde_json::{json, Value};
use std::time::Duration;

/// A browser at `ip` holding a fresh, reauthenticated session of realm admin Ada in `realm`.
pub fn admin_browser<'h>(
    h: &'h Harness,
    realm: &str,
    ip: &str,
    auth: &mut TestAuthenticator,
) -> Browser<'h> {
    let mut a = Browser::new(h, ip);
    let (status, v) = a.enrol(&invite_admin(h, realm), auth, "Ada");
    assert_eq!(status, 200, "A enrols: {v}");
    let (status, v) = a.reauth(realm, auth);
    assert_eq!(status, 200, "A reauths: {v}");
    assert_eq!(v["ok"], true, "{v}");
    a
}

/// An admin-page write with a fresh admin form token from the admin page. A write refused
/// with `admin_busy` (a socket op's intent still open) is retried once after its Retry-After.
pub fn admin_write(b: &mut Browser, realm: &str, action: &str, args: Value) -> (u16, Value) {
    let page = b.get(&format!("/r/{realm}/admin"));
    let mut body = json!({"form_token": page.attr("data-admin-token")});
    for (k, x) in args.as_object().unwrap() {
        body[k] = x.clone();
    }
    let path = format!("/r/{realm}/admin/{action}");
    let (status, v) = b.post(&path, &body);
    if status == 503 && v["error"]["code"] == "admin_busy" {
        std::thread::sleep(Duration::from_secs(2));
        return b.post(&path, &body);
    }
    (status, v)
}
