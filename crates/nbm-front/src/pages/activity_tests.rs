#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::{lines, sentence, KNOWN};
use crate::pages::msg::Msg;
use nbm_store::audit::AuditRow;
use std::collections::BTreeMap;

const REALM: &str = "realm-1";

fn row(kind: &str, actor: Option<&str>, event: &str, target: Option<&str>) -> AuditRow {
    AuditRow {
        seq: 1,
        at: 1_800_000_000,
        actor_kind: kind.into(),
        actor_id: actor.map(str::to_owned),
        event: event.into(),
        target: target.map(str::to_owned),
        member_id: None,
    }
}

fn names() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("u1".to_owned(), "Ann".to_owned()),
        ("u2".to_owned(), "Bob".to_owned()),
    ])
}

#[test]
fn every_catalogue_event_is_known_and_every_known_event_has_a_sentence() {
    let ids: Vec<&str> = Msg::ALL
        .iter()
        .map(|m| m.id())
        .filter(|id| id.starts_with("activity."))
        .collect();
    for e in KNOWN {
        let id = format!("activity.{}", e.replace('.', "_"));
        assert!(ids.contains(&id.as_str()), "{id}");
    }
    // The catalogue's other activity messages are the helpers, nothing orphaned.
    assert_eq!(ids.len(), KNOWN.len() + 6);
}

#[test]
fn every_audit_event_has_plain_words() {
    for e in KNOWN {
        for (kind, actor) in [
            ("user", Some("u1")),
            ("admin_socket", None),
            ("system", None),
            ("client", Some("cl_01jf0000000000000000000002")),
        ] {
            let s = sentence(&row(kind, actor, e, Some("u2")), REALM, &names()).unwrap();
            assert!(!s.contains('{') && !s.contains('}'), "{e}: {s}");
            assert!(
                !s.contains("Something happened that this page has no words"),
                "{e}"
            );
            assert!(!s.is_empty());
        }
    }
}

#[test]
fn names_and_actors_are_filled() {
    let s = sentence(
        &row("user", Some("u1"), "user.disabled", Some("u2")),
        REALM,
        &names(),
    )
    .unwrap();
    assert_eq!(s, "Ann disabled Bob");
    let s = sentence(
        &row("system", None, "user.enabled", Some("gone")),
        REALM,
        &names(),
    )
    .unwrap();
    assert_eq!(s, "The system enabled Someone");
    let s = sentence(
        &row("user", None, "signin.failed", Some("u1")),
        REALM,
        &names(),
    )
    .unwrap();
    assert_eq!(s, "A sign-in as Ann failed");
}

#[test]
fn member_comes_from_the_target_or_from_details_for_realm_rows() {
    // The page targets the member.
    let page = row("user", Some("u1"), "user.disabled", Some("u2"));
    assert_eq!(
        sentence(&page, REALM, &names()).unwrap(),
        "Ann disabled Bob"
    );
    // The admin socket and recovery target the realm and carry the member in details.
    let mut socket = row("admin_socket", Some("op"), "user.enabled", Some(REALM));
    socket.member_id = Some("u2".into());
    assert_eq!(
        sentence(&socket, REALM, &names()).unwrap(),
        "The control plane enabled Bob"
    );
    let mut sweep = row("system", None, "user.holdings_ended", Some(REALM));
    sweep.member_id = Some("u2".into());
    assert_eq!(
        sentence(&sweep, REALM, &names()).unwrap(),
        "Recovery ended what Bob held after a crash"
    );
    // A realm row with no member says "Someone"; a member_id on a member-targeted row is ignored.
    let none = row("admin_socket", Some("op"), "user.enabled", Some(REALM));
    assert_eq!(
        sentence(&none, REALM, &names()).unwrap(),
        "The control plane enabled Someone"
    );
    let mut other = row("user", Some("u1"), "user.disabled", Some("u2"));
    other.member_id = Some("u1".into());
    assert_eq!(
        sentence(&other, REALM, &names()).unwrap(),
        "Ann disabled Bob"
    );
}

#[test]
fn a_page_re_disable_that_ends_holdings_is_not_called_recovery() {
    let r = row("user", Some("u1"), "user.holdings_ended", Some("u2"));
    assert_eq!(
        sentence(&r, REALM, &names()).unwrap(),
        "Ann ended what Bob still held"
    );
}

#[test]
fn activity_unrecognised_is_visible() {
    let s = sentence(&row("user", Some("u1"), "made.up", None), REALM, &names()).unwrap();
    assert_eq!(
        s,
        "Something happened that this page has no words for (made.up)"
    );
    // An unknown actor kind is unrecognised too, with the raw event named.
    let s = sentence(&row("robot", None, "user.disabled", None), REALM, &names()).unwrap();
    assert!(s.contains("(user.disabled)"), "{s}");
    // Placeholder-looking event text is not interpolated.
    let s = sentence(&row("user", None, "{actor}", None), REALM, &names()).unwrap();
    assert!(s.ends_with("({actor})"), "{s}");
}

#[test]
fn lines_keep_order_and_time() {
    let rows = [
        row("system", None, "keys.rotated", None),
        row("system", None, "restore.finalised", None),
    ];
    let out = lines(&rows, REALM, &names()).unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].text, "The system replaced the signing keys");
    assert_eq!(out[1].at, 1_800_000_000);
}

/// App enrolment rows (contract 2): the app's own and the member's, in plain words.
#[test]
fn enrolment_rows_read_as_sentences() {
    let app = "cl_01jf0000000000000000000002";
    let created = row("client", Some(app), "enrolment.created", Some("inv_x"));
    assert_eq!(
        sentence(&created, REALM, &names()).unwrap(),
        "An app created a sign-up link"
    );
    let consumed = row("user", Some("u1"), "enrolment.consumed", Some("inv_x"));
    assert_eq!(
        sentence(&consumed, REALM, &names()).unwrap(),
        "Ann used an app's sign-up link"
    );
}
