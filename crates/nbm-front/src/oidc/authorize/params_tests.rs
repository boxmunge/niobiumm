//! Authorize parameter parsing, without HTTP: what parses, what is granted, what is ignored.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use super::params::{parse, Prompt, Refusal, Request, Scope};
use crate::cache::fixtures::{sample_config, REALM_A};
use nbm_store::RealmConfig;

/// The fixture realm's app client and its one registered redirect URI.
pub(super) const WEB: &str = "cl_01jf0000000000000000000002";
pub(super) const WEB_CB: &str = "https://app.example.com/cb";
/// The RFC 7636 example challenge: 43 base64url characters.
pub(super) const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// A valid authorize query for `client` and `cb`, as decoded name/value pairs.
pub(super) fn base(client: &str, cb: &str) -> Vec<(String, String)> {
    [
        ("response_type", "code"),
        ("client_id", client),
        ("redirect_uri", cb),
        ("scope", "openid profile"),
        ("state", "st"),
        ("nonce", "n0"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect()
}

/// `pairs` with `name` replaced by `value` (`None` removes it; a new name is appended).
pub(super) fn with(
    mut pairs: Vec<(String, String)>,
    name: &str,
    value: Option<&str>,
) -> Vec<(String, String)> {
    let at = pairs.iter().position(|(k, _)| k == name);
    match (at, value) {
        (Some(i), Some(v)) => pairs[i].1 = v.to_owned(),
        (Some(i), None) => {
            pairs.remove(i);
        }
        (None, Some(v)) => pairs.push((name.to_owned(), v.to_owned())),
        (None, None) => {}
    }
    pairs
}

/// `pairs` with one more `name=value` appended (to repeat a parameter).
pub(super) fn plus(
    mut pairs: Vec<(String, String)>,
    name: &str,
    value: &str,
) -> Vec<(String, String)> {
    pairs.push((name.to_owned(), value.to_owned()));
    pairs
}

/// The pairs form-urlencoded, as a browser would send them.
pub(super) fn query(pairs: &[(String, String)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter())
        .finish()
}

fn cfg() -> RealmConfig {
    sample_config(REALM_A, "shop", "auth.example.com", &["app.example.com"])
}

fn ok(pairs: &[(String, String)]) -> Request {
    match parse(&query(pairs), &cfg()) {
        Ok(r) => r,
        Err(e) => panic!("expected a valid request, got {e:?}"),
    }
}

fn refused(pairs: &[(String, String)]) -> Refusal {
    parse(&query(pairs), &cfg()).expect_err("expected a refusal")
}

#[test]
fn base_query_parses() {
    let r = ok(&base(WEB, WEB_CB));
    assert_eq!(r.client.to_string(), WEB);
    assert_eq!(r.redirect_uri.as_str(), WEB_CB);
    assert_eq!(
        r.scope,
        Scope {
            profile: true,
            offline: false
        }
    );
    assert_eq!(r.state.as_deref(), Some("st"));
    assert_eq!(r.nonce.as_deref(), Some("n0"));
    assert_eq!(r.challenge, CHALLENGE);
    assert_eq!(r.prompt, Prompt::Default);
    assert_eq!(r.max_age, None);
    assert_eq!(r.enrolment, None);
}

#[test]
fn optional_values_parse() {
    let p = with(base(WEB, WEB_CB), "prompt", Some("none"));
    assert_eq!(ok(&p).prompt, Prompt::None);
    let p = with(base(WEB, WEB_CB), "prompt", Some("login"));
    assert_eq!(ok(&p).prompt, Prompt::Login);
    let p = with(base(WEB, WEB_CB), "max_age", Some("0"));
    assert_eq!(ok(&p).max_age, Some(0));
    let p = with(base(WEB, WEB_CB), "max_age", Some("300"));
    assert_eq!(ok(&p).max_age, Some(300));
    let p = with(base(WEB, WEB_CB), "response_mode", Some("query"));
    ok(&p);
    let p = with(with(base(WEB, WEB_CB), "state", None), "nonce", None);
    let r = ok(&p);
    assert_eq!((r.state, r.nonce), (None, None));
}

#[test]
fn unknown_params_ignored() {
    let mut p = base(WEB, WEB_CB);
    for (k, v) in [
        ("login_hint", "someone@example.com"),
        ("ui_locales", "fr"),
        ("acr_values", "urn:x"),
        ("display", "popup"),
    ] {
        p = with(p, k, Some(v));
    }
    let r = ok(&p);
    assert_eq!(r.enrolment, None);
}

/// `enrolment` is read as given; authorize resolves it. Repeated, it is malformed by name.
#[test]
fn enrolment_parsed_unchecked() {
    let r = ok(&with(base(WEB, WEB_CB), "enrolment", Some("nbmen_x")));
    assert_eq!(r.enrolment.as_deref(), Some("nbmen_x"));
    // A bearer secret: no `{:?}` of the request ever shows it.
    assert!(!format!("{r:?}").contains("nbmen_x"), "{r:?}");
    let twice = plus(
        with(base(WEB, WEB_CB), "enrolment", Some("a")),
        "enrolment",
        "b",
    );
    match refused(&twice) {
        Refusal::Redirect {
            error, description, ..
        } => {
            assert_eq!(error, "invalid_request");
            assert!(description.contains("enrolment"), "{description}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn unknown_scope_values_dropped() {
    let p = with(base(WEB, WEB_CB), "scope", Some("openid profile email"));
    let r = ok(&p);
    assert_eq!(
        r.scope,
        Scope {
            profile: true,
            offline: false
        }
    );
    assert_eq!(r.scope.as_str(), "openid profile");
    let p = with(
        base(WEB, WEB_CB),
        "scope",
        Some("offline_access phone openid"),
    );
    assert_eq!(ok(&p).scope.as_str(), "openid offline_access");
    let p = with(
        base(WEB, WEB_CB),
        "scope",
        Some("offline_access openid profile"),
    );
    assert_eq!(ok(&p).scope.as_str(), "openid profile offline_access");
    let p = with(base(WEB, WEB_CB), "scope", Some("openid"));
    assert_eq!(ok(&p).scope.as_str(), "openid");
}

#[test]
fn max_state_and_nonce_lengths_pass() {
    let p = with(base(WEB, WEB_CB), "state", Some(&"s".repeat(512)));
    let p = with(p, "nonce", Some(&"n".repeat(512)));
    let r = ok(&p);
    assert_eq!(r.state.unwrap().len(), 512);
}

#[test]
fn empty_value_is_omitted() {
    // RFC 6749 §3.1: a parameter sent without a value is treated as omitted.
    let p = with(base(WEB, WEB_CB), "state", Some(""));
    assert_eq!(ok(&p).state, None);
}

#[test]
fn unsupported_params_refused_even_empty() {
    for name in ["request", "request_uri", "claims", "registration"] {
        for raw in [format!("{name}="), name.to_owned()] {
            let q = format!("{}&{raw}", query(&base(WEB, WEB_CB)));
            match parse(&q, &cfg()) {
                Err(Refusal::Redirect {
                    error, description, ..
                }) => {
                    assert_eq!(error, "invalid_request", "{raw}");
                    assert!(description.contains(&format!(" {name} is ")), "{raw}");
                }
                other => panic!("{raw}: {other:?}"),
            }
        }
    }
}

#[test]
fn any_repeated_or_long_param_refused() {
    const ANY: &str = "The sign-in request is malformed: a parameter is repeated or too long.";
    let repeated = plus(
        with(base(WEB, WEB_CB), "login_hint", Some("a")),
        "login_hint",
        "b",
    );
    let repeated_empty = plus(with(base(WEB, WEB_CB), "display", Some("")), "display", "");
    let long = with(base(WEB, WEB_CB), "ui_locales", Some(&"x".repeat(2_049)));
    let unread = plus(
        with(base(WEB, WEB_CB), "login_hint", Some("a")),
        "login_hint",
        "b",
    );
    for (what, pairs) in [
        ("repeated", repeated),
        ("repeated empty", repeated_empty),
        ("long", long),
        ("unread", unread),
    ] {
        match refused(&pairs) {
            Refusal::Redirect {
                error,
                description,
                state,
                ..
            } => {
                assert_eq!((error, description), ("invalid_request", ANY), "{what}");
                assert_eq!(state.as_deref(), Some("st"), "{what}");
            }
            other => panic!("{what}: {other:?}"),
        }
    }
    // Exactly 2,048 decoded bytes passes, however long its encoded form.
    let max = with(base(WEB, WEB_CB), "ui_locales", Some(&"é".repeat(1_024)));
    ok(&max);
    // A repeated name that is not UTF-8 is still a repeat.
    let q = format!("{}&%FF=a&%FF=b", query(&base(WEB, WEB_CB)));
    assert!(matches!(parse(&q, &cfg()), Err(Refusal::Redirect { .. })));
    // A known parameter keeps its own named description.
    match refused(&plus(
        with(base(WEB, WEB_CB), "prompt", Some("none")),
        "prompt",
        "login",
    )) {
        Refusal::Redirect { description, .. } => assert!(description.contains(" prompt is ")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn generic_check_never_preempts_the_page() {
    // A repeated unknown parameter with an unknown client is still the page.
    let p = plus(
        with(
            base("cl_01jf00000000000000000000zz", WEB_CB),
            "x",
            Some("1"),
        ),
        "x",
        "2",
    );
    assert!(matches!(refused(&p), Refusal::Page(_)));
}

#[test]
fn non_utf8_is_refused_by_kind() {
    let q = query(&with(base(WEB, WEB_CB), "client_id", None));
    match parse(&format!("{q}&client_id=%FF"), &cfg()) {
        Err(Refusal::Page(_)) => {}
        other => panic!("{other:?}"),
    }
    let q = query(&with(base(WEB, WEB_CB), "redirect_uri", None));
    match parse(&format!("{q}&redirect_uri=%C3"), &cfg()) {
        Err(Refusal::Page(_)) => {}
        other => panic!("{other:?}"),
    }
    let q = query(&with(base(WEB, WEB_CB), "nonce", None));
    match parse(&format!("{q}&nonce=%FF"), &cfg()) {
        Err(Refusal::Redirect { error, .. }) => assert_eq!(error, "invalid_request"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn refusal_names_the_parameter() {
    match refused(&plus(base(WEB, WEB_CB), "scope", "openid")) {
        Refusal::Redirect { description, .. } => assert_eq!(
            description,
            "The sign-in request is malformed: scope is missing, repeated or invalid."
        ),
        other => panic!("{other:?}"),
    }
}
