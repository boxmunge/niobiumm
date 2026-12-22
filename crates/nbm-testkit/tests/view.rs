#![allow(clippy::unwrap_used)]
use nbm_testkit::view::normalise;
use serde_json::json;

#[test]
fn normalise_numbers_random_tokens_by_first_appearance_and_drops_times() {
    let id = "rlm_01jf0000000000000000000007";
    let kid = "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZg";
    let a = json!({"id": id, "created_at": 5, "k": [kid, id], "url": format!("https://x.example/r/{id}/y"), "n": 3});
    let b = json!({"id": "rlm_01jf9999999999999999999991", "created_at": 9,
        "k": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1", "rlm_01jf9999999999999999999991"],
        "url": "https://x.example/r/rlm_01jf9999999999999999999991/y", "n": 3});
    assert_eq!(normalise(&a), normalise(&b));
    assert_eq!(normalise(&a)["url"], "https://x.example/r/<id0>/y");
    assert!(normalise(&a).get("created_at").is_none());
    assert_ne!(
        normalise(&a),
        normalise(&json!({"id": id, "k": [id, kid], "url": "", "n": 3}))
    );
}

#[test]
fn normalise_numbers_a_digit_free_key_id() {
    let a = json!({"kid": "ZmFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6YWJjZGU", "x": "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY"});
    let b = json!({"kid": "qrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefg", "x": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq"});
    assert_eq!(a["kid"].as_str().unwrap().len(), 43);
    assert_eq!(normalise(&a), normalise(&b));
    assert_eq!(normalise(&a)["kid"], "<id0>");
}
