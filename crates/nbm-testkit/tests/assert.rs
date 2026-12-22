#![allow(clippy::unwrap_used, clippy::expect_used)]
use nbm_testkit::{assert_error_envelope, assert_schema, assert_success_envelope, SchemaKind};
use serde_json::json;

#[test]
fn accepts_a_conforming_result() {
    assert_schema("ping", SchemaKind::Result, &json!({"pong": true}));
    assert_schema("health", SchemaKind::Args, &json!({}));
    assert_success_envelope(
        "ping",
        &json!({"v": 1, "id": "a", "ok": true, "result": {"pong": true}}),
    );
}

#[test]
#[should_panic(expected = "ping.result.json rejects")]
fn rejects_a_nonconforming_result() {
    assert_schema("ping", SchemaKind::Result, &json!({"pong": false}));
}

#[test]
fn accepts_a_refusal_with_ref_resolved_through_common() {
    assert_error_envelope(&json!({"v": 1, "id": null, "ok": false, "error":
        {"code": "bad_json", "field": null, "message": "m", "fix": "f"}}));
}

#[test]
#[should_panic(expected = "envelope.response.json rejects")]
fn rejects_a_refusal_with_an_unknown_code() {
    assert_error_envelope(&json!({"v": 1, "id": null, "ok": false, "error":
        {"code": "nope", "field": null, "message": "m", "fix": "f"}}));
}
