#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::{join, lint, render_template, Fragment, Slot, Template};
use crate::pages::msg::Msg;
use nbm_types::ErrorCode;

const LAYOUT: Template = template!("layout");

fn text(s: &str) -> Slot {
    Slot::Text(s.to_string())
}

#[test]
fn text_slot_escaped_in_content_and_attr() {
    let out = render_template(
        &Template::inline("t", "<p title=\"{{t}}\">{{t}}</p>"),
        &[("t", text("<a href=\"x\">'&"))],
    )
    .unwrap();
    let want = "&lt;a href=&quot;x&quot;&gt;&#39;&amp;";
    assert!(!out.as_str().contains("<a"));
    assert_eq!(out.as_str().matches(want).count(), 2);
}

#[test]
fn msg_text_escaped_exactly_once() {
    let realm = "<b>&\"";
    let plain = Msg::SignInHeading.fill(&[("realm", realm)]).unwrap();
    assert!(plain.contains(realm), "catalogue output is plain text");
    let out = render_template(
        &Template::inline("t", "<h1>{{h}}</h1>"),
        &[("h", Slot::Text(plain))],
    )
    .unwrap();
    assert_eq!(out.as_str().matches("&lt;b&gt;&amp;&quot;").count(), 1);
    assert!(!out.as_str().contains("&amp;lt;"));
    assert!(!out.as_str().contains("&amp;amp;"));
}

#[test]
fn html_slot_inserted_verbatim() {
    let frag = Fragment::trusted("<b>&amp;</b>".to_string());
    let out = render_template(
        &Template::inline("t", "<p>{{h}}</p>"),
        &[("h", Slot::Html(frag))],
    )
    .unwrap();
    assert_eq!(out.as_str(), "<p><b>&amp;</b></p>");
    assert_eq!(out.into_string(), "<p><b>&amp;</b></p>");
}

#[test]
fn missing_unused_or_duplicate_slot_is_error() {
    let cases: [(&str, Vec<(&'static str, Slot)>); 6] = [
        ("<p>{{a}}</p>", vec![]),
        ("<p>{{a}}</p>", vec![("a", text("x")), ("b", text("y"))]),
        ("<p>{{a}}</p>", vec![("a", text("x")), ("a", text("y"))]),
        ("<p>{{a</p>", vec![("a", text("x"))]),
        ("<p>{{A}}</p>", vec![("A", text("x"))]),
        ("<p>{{}}</p>", vec![]),
    ];
    for (src, slots) in cases {
        let e = render_template(&Template::inline("page", src), &slots).unwrap_err();
        assert_eq!(e.code, ErrorCode::Internal, "{src}");
        assert_eq!(e.field.as_deref(), Some("page"), "{src}");
    }
}

#[test]
fn values_never_rescanned() {
    let out = render_template(
        &Template::inline("t", "<p>{{a}}</p><i>{{b}}</i>"),
        &[("a", text("{{b}}")), ("b", text("B"))],
    )
    .unwrap();
    assert_eq!(out.as_str(), "<p>{{b}}</p><i>B</i>");
}

#[test]
fn lint_catches_literal_text() {
    assert!(!lint("<p>Hello</p>").is_empty());
    assert!(!lint("<p>{{a}} and more</p>").is_empty());
    assert!(lint("<p> {{a}} </p>").is_empty());
}

#[test]
fn lint_catches_copy_attribute() {
    for attr in [
        "alt",
        "title",
        "placeholder",
        "aria-label",
        "label",
        "value",
    ] {
        assert!(
            !lint(&format!("<img {attr}=\"Logo\">")).is_empty(),
            "{attr}"
        );
        assert!(
            !lint(&format!("<img {attr}=\"a {{{{x}}}}\">")).is_empty(),
            "{attr}"
        );
        assert!(
            lint(&format!("<img {attr}=\"{{{{x}}}}\">")).is_empty(),
            "{attr}"
        );
    }
    assert!(lint("<meta name=\"viewport\" content=\"width=device-width\">").is_empty());
}

#[test]
fn lint_catches_unquoted_slot() {
    assert!(!lint("<img alt={{a}}>").is_empty());
    assert!(!lint("<img class='{{a}}'>").is_empty());
    assert!(!lint("<img {{a}}>").is_empty());
    assert!(lint("<img class=\"{{a}}\">").is_empty());
}

#[test]
fn lint_catches_style_and_script_bodies() {
    assert!(!lint("<style>p{color:red}</style>").is_empty());
    assert!(!lint("<script>alert(1)</script>").is_empty());
    assert!(!lint("<script>{{a}}{{b}}</script>").is_empty());
    assert!(lint("<style nonce=\"{{n}}\">{{css}}</style><script></script>").is_empty());
}

#[test]
fn lint_terminates_on_unterminated_slot() {
    for src in ["<p>{{a", "<img {{a", "<img alt=\"{{a", "<p>{{a</p>"] {
        assert!(!lint(src).is_empty(), "{src}");
    }
}

#[test]
fn lint_treats_stray_angle_bracket_as_text() {
    assert!(!lint("<p>a < b Hello</p>").is_empty());
    assert!(!lint("<option>Text</option>").is_empty());
    assert!(!lint("<p>&amp;</p>").is_empty());
}

#[test]
fn lint_catches_slot_in_tag_or_attribute_name() {
    for src in ["<{{a}}>", "<a{{b}}>", "<img x{{a}}>", "<img a{{b}}=\"v\">"] {
        assert!(!lint(src).is_empty(), "{src}");
    }
}

#[test]
fn lint_catches_more_copy_attributes() {
    for attr in [
        "aria-description",
        "aria-roledescription",
        "aria-valuetext",
        "summary",
        "abbr",
        "srcdoc",
    ] {
        assert!(
            !lint(&format!("<p {attr}=\"Hi\"></p>")).is_empty(),
            "{attr}"
        );
    }
    assert!(!lint("<meta name=\"description\" content=\"Hi\">").is_empty());
    assert!(!lint("<meta content=\"Hi\">").is_empty());
    assert!(lint("<meta name=\"viewport\" content=\"width=device-width\">").is_empty());
    assert!(lint("<meta charset=\"utf-8\">").is_empty());
    assert!(lint("<meta name=\"description\" content=\"{{d}}\">").is_empty());
}

#[test]
fn comments_with_slots_rejected() {
    assert!(!lint("<!-- {{a}} -->").is_empty());
    let e = render_template(
        &Template::inline("t", "<!-- {{a}} --><p>{{a}}</p>"),
        &[("a", text("x"))],
    )
    .unwrap_err();
    assert_eq!(e.code, ErrorCode::Internal);
    assert_eq!(e.field.as_deref(), Some("t"));
}

#[test]
fn lint_catches_cdata_and_braille_copy() {
    assert!(!lint("<svg><![CDATA[Hello]]></svg>").is_empty());
    assert!(!lint("<![CDATA[unterminated").is_empty());
    for attr in [
        "aria-placeholder",
        "aria-braillelabel",
        "aria-brailleroledescription",
    ] {
        assert!(
            !lint(&format!("<p {attr}=\"Hi\">{{{{a}}}}</p>")).is_empty(),
            "{attr}"
        );
        assert!(
            lint(&format!("<p {attr}=\"{{{{a}}}}\"></p>")).is_empty(),
            "{attr}"
        );
    }
}

#[test]
fn lint_passes_layout() {
    assert_eq!(lint(LAYOUT.src), Vec::<String>::new());
}

#[test]
fn layout_renders_with_all_slots() {
    let frag = |s: &str| Slot::Html(Fragment::trusted(s.to_string()));
    let out = render_template(
        &LAYOUT,
        &[
            ("title", text("T")),
            ("favicon", frag("")),
            ("nonce", text("n0nce")),
            ("css", frag("")),
            ("mark", frag("")),
            ("marker", text("sign-in")),
            ("body", frag("<p></p>")),
            ("script", frag("")),
        ],
    )
    .unwrap();
    assert!(out
        .as_str()
        .contains("<main data-page=\"sign-in\"><p></p></main>"));
}

#[test]
fn no_literal_copy_in_templates() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/templates");
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("html") {
            continue;
        }
        seen += 1;
        let src = std::fs::read_to_string(&path).unwrap();
        assert_eq!(lint(&src), Vec::<String>::new(), "{}", path.display());
    }
    assert!(seen >= 1, "no templates found in {dir}");
}

#[test]
fn join_concatenates_in_order_without_escaping_again() {
    let item = Template::inline("item", "<li>{{t}}</li>");
    let parts = ["a&b", "<c>"].map(|t| render_template(&item, &[("t", text(t))]).unwrap());
    assert_eq!(join(parts).as_str(), "<li>a&amp;b</li><li>&lt;c&gt;</li>");
    assert_eq!(join([]).as_str(), "");
}
