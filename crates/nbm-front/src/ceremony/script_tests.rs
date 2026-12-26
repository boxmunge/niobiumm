//! Checks over the shipped ceremony script, `client.js`: its string literals are an allowlist
//! with no copy, it reads its copy only from `data-msgs`, and the behaviours a browser depends
//! on: a press reaches the authenticator before it waits, and ceremonies stay fresh.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::string_slice,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
use super::{CLIENT_JS, CORE_MSGS, INVITE_MSGS};

/// The string literals of a script: its quoted strings and template literals. Comments (`//`
/// at the start of a line or after a space) are skipped; regular expressions here hold no
/// quote characters.
pub(crate) fn js_literals(js: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in js.lines() {
        let mut chars = line.chars().peekable();
        let mut prev = ' ';
        while let Some(c) = chars.next() {
            if c == '/' && chars.peek() == Some(&'/') && prev.is_whitespace() {
                break;
            }
            if matches!(c, '"' | '\'' | '`') {
                let mut lit = String::new();
                while let Some(d) = chars.next() {
                    if d == '\\' {
                        lit.push(d);
                        if let Some(e) = chars.next() {
                            lit.push(e);
                        }
                    } else if d == c {
                        break;
                    } else {
                        lit.push(d);
                    }
                }
                out.push(lit);
                prev = c;
                continue;
            }
            prev = c;
        }
    }
    out
}

/// Every literal the script may contain: selectors, attribute and element names, codes, the
/// header and method names, message ids, base64url characters and its one template.
pub(crate) const JS_ALLOWED: &[&str] = &[
    "use strict",
    "[data-mode]",
    "[data-status], [role=alert]",
    "retry-after",
    "p",
    "role",
    "alert",
    "-",
    "+",
    "_",
    "/",
    "=",
    "",
    "POST",
    "same-origin",
    "content-type",
    "application/json",
    "network",
    "unexpected",
    "msg.network",
    "msg.unexpected",
    "msg.unsupported",
    "msg.cancelled",
    "msg.reauth_confirmed",
    "msg.press_again",
    "msg.already_on_device",
    "invite.invalid",
    "name_invalid",
    "passkey_not_resident",
    "sign-in",
    "signin_replaced",
    "signin_stale",
    "reauth_required",
    "not_signed_in",
    "cancelled",
    "AbortError",
    "NotAllowedError",
    "InvalidStateError",
    "again",
    "add",
    "account",
    "confirm",
    "visibilitychange",
    "visible",
    "pointerdown",
    "keydown",
    "Enter",
    " ",
    "[data-step]",
    "[data-passkey]",
    "[data-claim-start]",
    "[data-continue-url]",
    "sign-out",
    "rename",
    "remove",
    "sign-out-everywhere",
    "input",
    "button",
    "${e.message} ${e.fix}",
];

#[test]
fn client_js_literals_are_allowlisted() {
    let lits = js_literals(CLIENT_JS);
    assert!(lits.len() > 10, "{lits:?}");
    for l in &lits {
        assert!(
            JS_ALLOWED.contains(&l.as_str()),
            "client.js literal not allowed: {l:?}"
        );
    }
    assert!(CLIENT_JS.contains("JSON.parse(form.dataset.msgs)"));
}

/// Creation options are decoded into a fresh copy on every call, so a retry that reuses the
/// server's options never decodes already-decoded buffers.
#[test]
fn client_js_never_decodes_options_in_place() {
    assert!(CLIENT_JS.contains("const decodeOptions"));
    assert!(!CLIENT_JS.contains("pk.challenge ="));
    assert!(!CLIENT_JS.contains("options.publicKey.challenge ="));
}

#[test]
fn every_message_id_the_script_uses_is_carried_by_its_pages() {
    let said: Vec<String> = js_literals(CLIENT_JS)
        .into_iter()
        .filter(|l| l.starts_with("msg.") || l.starts_with("invite."))
        .collect();
    assert!(said.iter().any(|l| l == "msg.unexpected"));
    let core: Vec<&str> = CORE_MSGS.iter().map(|m| m.id()).collect();
    let invite: Vec<&str> = INVITE_MSGS.iter().map(|m| m.id()).collect();
    for id in &said {
        let carried = if id.starts_with("msg.") {
            &core
        } else {
            &invite
        };
        assert!(carried.contains(&id.as_str()), "{id} is not always sent");
    }
    assert_eq!(core.len(), 7);
}

/// The text of the block that opens at `open` (the index of its `{`), braces included.
fn block(js: &str, open: usize) -> &str {
    let mut depth = 0usize;
    for (i, c) in js[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &js[open..=open + i];
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced block at {open}")
}

/// The body of `const <name> = async (...) => {`.
pub(crate) fn function(js: &str, name: &str) -> String {
    let head = format!("const {name} = async (");
    let at = js
        .find(&head)
        .unwrap_or_else(|| panic!("no function {name}"));
    let open = at + js[at..].find("=> {").unwrap() + 3;
    block(js, open).to_owned()
}

/// Every press handler: the bodies of `onclick = async () => {`.
pub(crate) fn press_handlers(js: &str) -> Vec<String> {
    js.match_indices("onclick = async () => {")
        .map(|(at, h)| block(js, at + h.len() - 1).to_owned())
        .collect()
}

/// The calls that reach the authenticator, directly or through a helper whose first wait is it.
pub(crate) const ASKS: &[&str] = &[
    "navigator.credentials.get(",
    "navigator.credentials.create(",
    "getAssertion(",
    "createPasskey(",
    "reauthenticate(",
    "withRecent(",
    "press(",
    "create(",
    "confirm(",
    "prove(",
    "signIn(",
    "actions[",
];

/// What `body` runs before it first asks the authenticator, if it does: the text up to that
/// call, less the `await` (and `ui.`) written in front of it, since the call runs first.
pub(crate) fn before_ask(body: &str) -> Option<&str> {
    before_any(body, ASKS)
}

/// [`before_ask`] with the calls that reach the authenticator given as `asks`.
pub(crate) fn before_any<'a>(body: &'a str, asks: &[&str]) -> Option<&'a str> {
    let at = asks.iter().filter_map(|a| body.find(a)).min()?;
    let before = body[..at].trim_end();
    let before = before.strip_suffix("ui.").unwrap_or(before).trim_end();
    Some(before.strip_suffix("await").unwrap_or(before))
}

/// A browser honours a passkey prompt only while the press is fresh, so nothing a press runs
/// waits for anything (a fetch above all) before it reaches the authenticator. A path that must
/// fetch first returns that promise instead, and asks for another press.
#[test]
fn a_press_reaches_the_authenticator_before_it_waits() {
    let mut handlers = press_handlers(CLIENT_JS);
    assert_eq!(
        handlers.len(),
        7,
        "invite, enrolment claim and continue, sign-in, add, account, confirm"
    );
    // "Continue as" is the one press that never asks: it posts, and nothing follows it.
    let at = handlers.iter().position(|h| before_ask(h).is_none());
    let onward = handlers.remove(at.expect("the continue press"));
    assert!(onward.contains("ui.postJson(b.continueUrl"), "{onward}");
    assert!(handlers.iter().all(|h| before_ask(h).is_some()));
    let helpers = [
        "createPasskey",
        "getAssertion",
        "reauthenticate",
        "withRecent",
        "press",
        "create",
        "confirm",
        "prove",
        "signIn",
    ];
    let bodies = handlers
        .into_iter()
        .chain(helpers.iter().map(|h| function(CLIENT_JS, h)));
    for body in bodies {
        let before = before_ask(&body).unwrap_or_else(|| panic!("never asks: {body}"));
        assert!(!before.contains("await"), "waits before asking: {before}");
        assert!(
            !before.contains("fetch("),
            "fetches before asking: {before}"
        );
        assert!(
            !before.contains("postJson("),
            "posts before asking: {before}"
        );
    }
    // The only fetch is postJson's.
    assert_eq!(CLIENT_JS.matches("fetch(").count(), 1);
    // A press that waited for a start goes on to the authenticator only while the browser
    // still counts it as fresh; one that cannot tell asks for another press.
    let ready = function(CLIENT_JS, "ready");
    let fresh = "navigator.userActivation ? navigator.userActivation.isActive : false";
    let (at_fresh, at_go) = (ready.find(fresh), ready.find("return go(live);"));
    assert!(
        at_fresh.is_some() && at_go.is_some() && at_fresh < at_go,
        "{ready}"
    );
    assert!(
        ready.contains("if (live && go && fresh) return go(live);"),
        "{ready}"
    );
    assert_eq!(ready.matches("go(").count(), 1, "{ready}");
}

/// A start that has settled is never pending, so a press or a pointerdown after its ceremony
/// grew too old starts a new one instead of waiting on the old answer.
#[test]
fn a_settled_start_is_never_pending() {
    let keeper = &CLIENT_JS[CLIENT_JS.find("const keeper = (start) => {").unwrap()..];
    let keeper = &keeper[..keeper.find("\n};").unwrap()];
    assert!(keeper.contains("pending: () => inflight,"), "{keeper}");
    let settle = keeper
        .rfind("inflight = null;")
        .expect("a start clears itself");
    assert!(keeper.find("const started = await start();").unwrap() < settle);
    let register = function(CLIENT_JS, "register");
    assert!(
        register.contains("ceremony.pending() || ceremony.live()"),
        "{register}"
    );
    assert!(!register.contains("starting"), "{register}");
    assert!(
        register.contains("ui.ready(pending || ceremony.begin(), ceremony, press)"),
        "{register}"
    );
}

/// The sign-in press stops the conditional request, without waiting for it, before it asks
/// again; both requests decode a fresh copy of the one set of options.
#[test]
fn client_js_sign_in_press_aborts_the_conditional_request_first() {
    let press = press_handlers(CLIENT_JS)
        .into_iter()
        .find(|h| h.contains("getAssertion(live.options, null)"))
        .expect("the sign-in press");
    let abort = press.find("disarm()").unwrap();
    let ask = press.find("getAssertion(live.options, null)").unwrap();
    assert!(abort < ask);
    assert!(CLIENT_JS.contains("if (controller) controller.abort();"));
    assert!(CLIENT_JS.contains("const decoded = decodeOptions(options);"));
}

/// Every ceremony is started on load and again while the page is idle, every 240 s, and a
/// sign-in page waits behind its field again with the new one.
#[test]
fn client_js_keeps_ceremonies_fresh_while_idle() {
    assert!(CLIENT_JS.contains("const REFRESH_MS = 240000;"));
    assert!(CLIENT_JS.contains("setInterval(run, REFRESH_MS);"));
    // One idle timer per ceremony the page may need: invite, sign-in, add, confirm and the
    // recent authentication.
    assert_eq!(CLIENT_JS.matches("whileIdle(").count(), 5);
    let renew = function(CLIENT_JS, "renew");
    let (stop, start) = (
        renew.find("disarm();").unwrap(),
        renew.find("ceremony.begin()").unwrap(),
    );
    assert!(stop < start && renew.contains("if (started.ok) arm();"));
}

/// Recent authentication is known before the press, from the page.
#[test]
fn client_js_reads_recent_until_from_the_page() {
    assert!(CLIENT_JS.contains("Number(d.recentUntil)"));
    assert!(CLIENT_JS.contains("page.recentUntil = proved.data.recent_until;"));
}

/// Enter presses the button in every mode instead of submitting the page.
#[test]
fn client_js_prevents_submission() {
    assert_eq!(CLIENT_JS.matches("e.preventDefault();").count(), 2);
    assert_eq!(
        CLIENT_JS.matches("pressOnEnter(ui.form, button);").count(),
        4
    );
}

/// A press refused for want of a recent authentication readies the next ceremony at once,
/// while it still holds the page busy, so a stale client clock costs no extra press.
#[test]
fn client_js_readies_reauth_after_a_refusal_while_busy() {
    assert!(CLIENT_JS.contains("k.keepReady = () => (soon() && !k.live() ? k.begin() : null);"));
    let with = function(CLIENT_JS, "withRecent");
    assert!(with.contains("page.recentUntil = 0;"));
    assert!(with.contains("await reauth.keepReady();"));
}

/// Confirm mode: the recent-authentication ceremony on the sign-in page, kept ready by
/// the shared idle timer, its copy only from `data-msgs`, and on success the pending
/// authorization continues where the page says.
#[test]
fn confirm_script_lint() {
    let head = "modes.confirm = async (ui) => {";
    let at = CLIENT_JS.find(head).expect("a confirm mode");
    let body = block(CLIENT_JS, at + head.len() - 1);
    for l in js_literals(body) {
        assert!(JS_ALLOWED.contains(&l.as_str()), "confirm literal: {l:?}");
    }
    assert!(body.contains("ui.say(\"msg.unsupported\")"));
    assert!(body.contains("d.startUrl") && body.contains("d.finishUrl"));
    assert!(body.contains("location.assign(d.nextUrl);"));
    assert!(body.contains("whileIdle(() => {"));
    assert!(body.contains("getAssertion(live.options, null)"));
    // The press waits for the first ceremony, and a session that is gone sends the page back
    // to sign-in.
    let (off, first) = (
        body.find("button.disabled = true;").unwrap(),
        body.rfind("await begin();").unwrap(),
    );
    assert!(off < first && body[first..].contains("button.disabled = false;"));
    assert!(body.contains("\"not_signed_in\""));
    assert!(body.contains("location.reload();"));
    let lower = CLIENT_JS.to_ascii_lowercase();
    for banned in ["</", "<!--", "innerhtml"] {
        assert!(!lower.contains(banned), "{banned}");
    }
    // One function, no globals.
    assert!(CLIENT_JS.starts_with("(() => {\n") && CLIENT_JS.ends_with("})();\n"));
}

/// App enrolment: the enrolment page shares the invite page's registration, keyed
/// by the page's transaction and never by a token; one authenticator call per press, the
/// shared idle timer, copy only from `data-msgs`, one function and no globals.
#[test]
fn enrolment_script_lint() {
    let head = "modes.enrolment = ";
    let at = CLIENT_JS.find(head).expect("an enrolment mode");
    let mode = &CLIENT_JS[at..at + CLIENT_JS[at..].find("\n};").unwrap()];
    assert!(
        mode.contains("return register(ui, named, named, true);"),
        "{mode}"
    );
    assert!(
        mode.contains("const named = { txn: ui.form.dataset.txn };"),
        "{mode}"
    );
    assert!(
        !mode.contains("token"),
        "no enrolment token in the body: {mode}"
    );
    let register = function(CLIENT_JS, "register");
    for l in js_literals(&register) {
        assert!(JS_ALLOWED.contains(&l.as_str()), "register literal: {l:?}");
    }
    assert!(register.contains("ui.say(\"msg.unsupported\")"));
    assert_eq!(register.matches("whileIdle(").count(), 1);
    // On the enrolment page the ceremony starts only from a press of the button itself
    // (pointerdown, or Enter or Space keydown), never from the field around it: the start on
    // load and the idle refresh are on the invite page's branch only.
    let (press_branch, load_branch) = (
        register
            .find("if (onPress) {")
            .expect("a press-started branch"),
        register.find("} else {").expect("a load-started branch"),
    );
    let branch = &register[press_branch..load_branch];
    assert!(
        branch.contains("button.addEventListener(\"pointerdown\", prepare);"),
        "{branch}"
    );
    assert!(
        branch.contains("button.addEventListener(\"keydown\", (e) => {"),
        "{branch}"
    );
    assert!(
        branch.contains("if (e.key === \"Enter\" || e.key === \" \") prepare();"),
        "{branch}"
    );
    assert!(!branch.contains("step.addEventListener"), "{branch}");
    assert_eq!(branch.matches("addEventListener(").count(), 2, "{branch}");
    assert!(!branch.contains("await ceremony.begin()"), "{branch}");
    assert!(!branch.contains("whileIdle("), "{branch}");
    assert!(register.find("await ceremony.begin()").unwrap() > load_branch);
    let press = function(CLIENT_JS, "press");
    assert_eq!(
        press.matches("createPasskey(").count(),
        1,
        "one call per press"
    );
    assert!(!press.contains("getAssertion("));
    let invite = &CLIENT_JS[CLIENT_JS.find("modes.invite = ").unwrap()..];
    assert!(invite.contains("return register(ui, { token }, {});"));
    let lower = CLIENT_JS.to_ascii_lowercase();
    for banned in ["</", "<!--", "innerhtml"] {
        assert!(!lower.contains(banned), "{banned}");
    }
    assert!(CLIENT_JS.starts_with("(() => {\n") && CLIENT_JS.ends_with("})();\n"));
}

/// The existing-member branches of the enrolment page: the claim's sign-in makes one
/// authenticator call per press and is not refreshed while idle (no new timer, by the
/// keeper's age check), "Continue as" never reaches the authenticator, and both carry the
/// page's transaction only, never a token.
#[test]
fn enrolment_claim_script_lint() {
    for name in ["claim", "continueAs"] {
        let head = format!("const {name} = (ui, button, named) => {{");
        let at = CLIENT_JS.find(&head).unwrap_or_else(|| panic!("no {name}"));
        let body = block(CLIENT_JS, at + head.len() - 1);
        for l in js_literals(body) {
            assert!(JS_ALLOWED.contains(&l.as_str()), "{name} literal: {l:?}");
        }
        assert!(!body.contains("whileIdle("), "{name} adds no idle timer");
        assert!(!body.contains("createPasskey("), "{name}");
        assert!(!body.contains("token:") || body.contains("form_token:"));
        assert!(body.contains("...named"), "{name} sends the transaction");
    }
    let sign_in = function(CLIENT_JS, "signIn");
    assert_eq!(sign_in.matches("getAssertion(").count(), 1, "{sign_in}");
    // A start refused at load, or after a refused finish, is shown, never swallowed.
    assert!(
        sign_in.contains("return again.ok ? finished : again;"),
        "{sign_in}"
    );
    // The claim's ceremony starts when the person starts pressing, never with the page: the
    // only starts are in `prepare` (sent by pointerdown and by Enter or Space keydown, so a
    // keyboard press starts it as early as a pointer one), the press and a refused finish's
    // retry.
    let head = "const claim = (ui, button, named) => {";
    let claim = block(CLIENT_JS, CLIENT_JS.find(head).unwrap() + head.len() - 1);
    assert_eq!(claim.matches("ceremony.begin()").count(), 3, "{claim}");
    let head_prep = "const prepare = () => {";
    let at = claim.find(head_prep).expect("a prepare step");
    let prep = block(claim, at + head_prep.len() - 1);
    assert!(
        prep.contains("ceremony.pending() || ceremony.live()"),
        "{prep}"
    );
    assert!(prep.contains("ceremony.begin();"), "{prep}");
    assert!(claim.contains("button.addEventListener(\"pointerdown\", prepare);"));
    assert!(claim.contains("button.addEventListener(\"keydown\", (e) => {"));
    assert!(claim.contains("if (e.key === \"Enter\" || e.key === \" \") prepare();"));
    let press = press_handlers(claim).pop().expect("the claim press");
    assert!(
        press.contains("ui.ready(pending || ceremony.begin(), ceremony, signIn)"),
        "{press}"
    );
    assert!(
        !claim.contains(".then("),
        "nothing starts with the page: {claim}"
    );
    let onward = &CLIENT_JS[CLIENT_JS.find("const continueAs = ").unwrap()..];
    let onward = &onward[..onward.find("\n};").unwrap()];
    assert!(!onward.contains("getAssertion("), "{onward}");
    assert!(onward.contains("\"not_signed_in\""));
    let mode = &CLIENT_JS[CLIENT_JS.find("modes.enrolment = ").unwrap()..];
    let mode = &mode[..mode.find("\n};").unwrap()];
    assert!(mode.contains("claim(ui, signInButton, named);"), "{mode}");
    assert!(
        mode.contains("continueAs(ui, continueButton, named);"),
        "{mode}"
    );
}
