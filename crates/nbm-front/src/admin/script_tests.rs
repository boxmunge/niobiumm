//! Checks over the admin pages' script (`client.js` and `admin.js` in one function): no copy
//! and nothing that closes the script element, only the copy its pages carry, and a press that
//! reaches the authenticator before it waits for anything.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
use super::page::ADMIN_MSGS;
use crate::ceremony::script_tests::{
    before_any, function, js_literals, press_handlers, ASKS, JS_ALLOWED,
};
use crate::ceremony::{ADMIN_JS, CLIENT_JS};

const ADMIN_PART: &str = include_str!("../ceremony/admin.js");

/// The literals `admin.js` adds to `client.js`'s: selectors, attribute values, JSON keys and
/// message ids.
const ADMIN_ALLOWED: &[&str] = &[
    "admin",
    "admin-member",
    "admin_busy",
    "disabled",
    "true",
    "state",
    "disable",
    "text",
    "button",
    "p",
    "[data-link]",
    "[data-form=invite]",
    "input[name=name_hint]",
    "input[name=realm_admin]",
    "input[name=${name}]:checked",
    "button[data-action]",
    "button[data-action=invite]",
    "role",
    "",
    "admin.confirm.disable",
    "admin.confirm.disable_self",
    "admin.confirm.reinvite",
    "admin.confirm.reinvite_self",
    "admin.confirm.signout",
    "admin.confirm.signout_self",
    "admin.confirm.cancel",
    "admin.link.once",
    "admin.link.copy",
    "admin.link.copied",
    "admin.link.done",
    "admin.link.withheld",
    "pagehide",
    "invite",
    "reinvite",
];

#[test]
fn admin_script_has_no_copy_and_no_closers() {
    assert!(ADMIN_JS.contains(include_str!("../ceremony/client.js")));
    assert!(ADMIN_JS.contains(include_str!("../ceremony/ceremonies.js")));
    assert!(ADMIN_JS.contains(ADMIN_PART));
    for js in [ADMIN_JS, CLIENT_JS] {
        for bad in [
            "</",
            "<!--",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
        ] {
            assert!(!js.contains(bad), "{bad}");
        }
        // One function, set up once, after every part.
        assert!(js.starts_with("(() => {\n"));
        assert!(js.ends_with("document.querySelectorAll(\"[data-mode]\").forEach(setup);\n})();\n"));
        assert_eq!(js.matches("forEach(setup)").count(), 1);
    }
    let lits = js_literals(ADMIN_JS);
    for l in &lits {
        assert!(
            JS_ALLOWED.contains(&l.as_str()) || ADMIN_ALLOWED.contains(&l.as_str()),
            "admin script literal not allowed: {l:?}"
        );
    }
    // The one-time link goes to a field, never to the address bar, storage or the console.
    let code: String = ADMIN_PART
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    for bad in [
        "console",
        "Storage",
        "location.href",
        "history",
        "location =",
    ] {
        assert!(!code.contains(bad), "{bad}");
    }
    // Only the server's `next` is ever navigated to: on a reply, or from the link's Done.
    assert_eq!(code.matches("location.").count(), 2);
    assert!(code.contains("location.assign(answer.data.next)"));
    assert!(code.contains("location.assign(next)"));
    assert!(code.contains("showLink(answer.data.url, ended ? null : answer.data.next)"));
    assert!(ADMIN_PART.contains("navigator.clipboard.writeText(field.value)"));
    assert!(ADMIN_PART.contains("field.readOnly = true;"));
    // No copy: every message is read by id from the page's data-msgs.
    assert!(!ADMIN_PART.contains("textContent = \""));
}

#[test]
fn admin_script_reads_only_listed_msgs() {
    let carried: Vec<&str> = ADMIN_MSGS.iter().map(|m| m.id()).collect();
    let said: Vec<String> = js_literals(ADMIN_JS)
        .into_iter()
        .filter(|l| l.starts_with("admin.") || l.starts_with("msg."))
        .collect();
    assert!(said.iter().any(|l| l == "admin.confirm.signout_self"));
    for id in &said {
        assert!(carried.contains(&id.as_str()), "{id} is not in ADMIN_MSGS");
    }
    // And the page carries nothing the script never reads.
    for id in &carried {
        assert!(
            said.iter().any(|s| s == id),
            "{id} is carried but never read"
        );
    }
}

/// The admin presses keep the ceremony pages' rule: nothing waits before the authenticator, and
/// the first press of a two-press action sends nothing at all.
#[test]
fn admin_press_reaches_the_authenticator_before_it_waits() {
    let asks: Vec<&str> = ASKS.iter().copied().chain(["perform("]).collect();
    let handlers = press_handlers(ADMIN_PART);
    assert_eq!(handlers.len(), 2, "the action button and the confirm");
    let bodies = handlers
        .into_iter()
        .chain([function(ADMIN_PART, "perform")]);
    for body in bodies {
        let before = before_any(&body, &asks).unwrap_or_else(|| panic!("never asks: {body}"));
        for bad in ["await", "fetch(", "postJson(", "setTimeout("] {
            assert!(!before.contains(bad), "{bad} before asking: {before}");
        }
    }
    // The automatic retry after admin_busy clears the refusal that asked for a repeat, and
    // waits only as long as the server asked, within the page's cap.
    let post = ADMIN_PART.split("const post = (b) => {").nth(1).unwrap();
    let post = post.split("\n  };\n").next().unwrap();
    assert!(post.contains("first.retryAfter > BUSY_WAIT_MAX_S) return first;"));
    assert!(post.contains("ui.clear();\n      return send();"));
    // A page error unlocks nothing silently: it is said, rethrown, and the locks released.
    let perform = function(ADMIN_PART, "perform");
    assert!(perform.contains("ui.show(ui.say(\"msg.unexpected\"));\n      throw e;"));
    assert!(perform.contains("} finally {"));
    assert!(perform.contains("await ui.withRecent(post(b))"));
    // Arming a confirm is synchronous and sends nothing.
    let arm = ADMIN_PART.split("const arm = (b, id) => {").nth(1).unwrap();
    let arm = arm.split("\n  };\n").next().unwrap();
    let outside_confirm = arm.split("yes.onclick").next().unwrap();
    assert!(!outside_confirm.contains("perform("));
    assert!(!outside_confirm.contains("await"));
}
