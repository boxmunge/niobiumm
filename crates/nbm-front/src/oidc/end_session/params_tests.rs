//! End-session parameter parsing: the caps and the repeat rule.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::{parse, Params};

const CLIENT: &str = "cl_01jf0000000000000000000000";

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn reads_each_parameter_once() {
    let got = parse(&pairs(&[
        ("id_token_hint", "h"),
        ("post_logout_redirect_uri", "https://shop.example.com/out"),
        ("state", "s"),
        ("client_id", CLIENT),
        ("unrelated", "x"),
    ]))
    .unwrap();
    assert_eq!(got.hint.as_deref(), Some("h"));
    assert_eq!(
        got.post_logout.as_deref(),
        Some("https://shop.example.com/out")
    );
    assert_eq!(got.state.as_deref(), Some("s"));
    assert_eq!(got.client_id.unwrap().to_string(), CLIENT);
    assert_eq!(parse(&[]).unwrap(), Params::default());
}

#[test]
fn empty_values_are_absent() {
    let got = parse(&pairs(&[("state", ""), ("id_token_hint", "")])).unwrap();
    assert_eq!(got, Params::default());
}

#[test]
fn params_caps_and_repeats() {
    let big = |n: usize| "a".repeat(n);
    let bad: Vec<Vec<(String, String)>> = vec![
        pairs(&[("state", "a"), ("state", "b")]),
        pairs(&[("state", &big(513))]),
        pairs(&[("post_logout_redirect_uri", &big(2_049))]),
        pairs(&[("id_token_hint", &big(8_193))]),
        pairs(&[("id_token_hint", "a"), ("id_token_hint", "a")]),
        pairs(&[("client_id", CLIENT), ("client_id", CLIENT)]),
        pairs(&[("client_id", "not a client id")]),
    ];
    for p in bad {
        assert!(parse(&p).is_err(), "{p:?}");
    }
    let edge = parse(&pairs(&[
        ("state", &big(512)),
        ("post_logout_redirect_uri", &big(2_048)),
        ("id_token_hint", &big(8_192)),
    ]));
    assert!(edge.is_ok());
}
