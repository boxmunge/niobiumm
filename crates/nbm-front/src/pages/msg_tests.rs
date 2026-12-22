#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::Msg;
use nbm_types::ErrorCode;

#[path = "../../catalogue.rs"]
mod catalogue;

#[test]
fn parse_accepts_subset() {
    let src = "# a comment\n\na.b = \"one\"\nc.d = \"two {x}\"\n";
    assert_eq!(catalogue::parse(src).unwrap().len(), 2);
    let e = catalogue::parse("a.b = \"x {name} y\"\n").unwrap();
    assert_eq!(e[0].placeholders, ["name"]);
    assert_eq!(e[0].variant, "AB");
    assert_eq!(e[0].text, "x {name} y");
    let q = catalogue::parse("a.b = \"say \\\"hi\\\" \\\\\"\n").unwrap();
    assert_eq!(q[0].text, "say \"hi\" \\");
}

#[test]
fn parse_rejects_bad_input() {
    let bad: [(&str, &str); 22] = [
        ("a.b = \"x\"\na.b = \"y\"\n", "2: duplicate"),
        ("Error.x = \"x\"\n", "1: `Error.x`"),
        ("nodot = \"x\"\n", "1: `nodot`"),
        ("a.b = \"{Name}\"\n", "1: a `{`"),
        ("a.b = \"oops }\"\n", "1: a `}`"),
        ("a.b = \"line\\nbreak\"\n", "1: only the escapes"),
        ("a.b = \"\\x\"\n", "1: only the escapes"),
        ("a.b = \"\"\n", "1: the text is empty"),
        ("a.b = \"open\n", "1: unterminated"),
        ("a.b = \"x\" tail\n", "1: unexpected text"),
        ("a.b = \"t\tx\"\n", "1: control character"),
        ("a.b = \"{}\"\n", "1: empty placeholder"),
        ("a.b = \"{open\"\n", "1: a `{`"),
        ("a.b. = \"x\"\n", "1: `a.b.`"),
        ("1a.b = \"x\"\n", "1: `1a.b`"),
        ("a.b_c = \"x\"\na_b.c = \"y\"\n", "2: `a.b_c` and `a_b.c`"),
        (" a.b = \"x\"\n", "1: leading or trailing"),
        ("a.b = \"x\" \n", "1: leading or trailing"),
        ("a.b  = \"x\"\n", "1: `a.b `"),
        ("a.b =  \"x\"\n", "1: the text must be"),
        ("a.b= \"x\"\n", "1: expected exactly one space before"),
        ("a.b =\"x\"\n", "1: expected exactly one space after"),
    ];
    for (src, want) in bad {
        let err = catalogue::parse(src).unwrap_err();
        assert!(err.contains(want), "{src:?}: got {err:?}, want {want:?}");
    }
}

#[test]
fn shipped_catalogue_parses_and_is_complete() {
    let entries = catalogue::parse(include_str!("../../messages/en.toml")).unwrap();
    assert_eq!(Msg::ALL.len(), entries.len());
    assert_eq!(Msg::SignInHeading.en(), "Sign in to {realm}");
    assert_eq!(Msg::SignInHeading.id(), "sign_in.heading");
    assert_eq!(Msg::SignInHeading.placeholders(), ["realm"]);
}

#[test]
fn fill_requires_exact_placeholders() {
    assert_eq!(
        Msg::SignInHeading.fill(&[("realm", "Shop")]).unwrap(),
        "Sign in to Shop"
    );
    for args in [&[][..], &[("realm", "a"), ("x", "b")][..]] {
        let e = Msg::SignInHeading.fill(args).unwrap_err();
        assert_eq!(e.code, ErrorCode::Internal);
        assert!(e.message.contains("sign_in.heading"));
    }
    assert!(Msg::SignInHeading.text().is_err());
    assert_eq!(Msg::SignInButton.text().unwrap(), "Sign in with a passkey");
}

#[test]
fn fill_never_rescans_values() {
    assert_eq!(
        Msg::SignInHeading.fill(&[("realm", "{realm}")]).unwrap(),
        "Sign in to {realm}"
    );
}
