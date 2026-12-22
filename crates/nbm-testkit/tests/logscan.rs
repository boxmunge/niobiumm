#![allow(clippy::unwrap_used)]
use nbm_testkit::logscan::scan;

fn one(text: &str, secrets: &[&str]) -> Vec<nbm_testkit::logscan::Finding> {
    let secrets: Vec<String> = secrets.iter().map(|s| (*s).to_owned()).collect();
    scan(&[("log".to_owned(), text.to_owned())], &secrets)
}

#[test]
fn scan_flags_each_prefix_and_jws() {
    for p in ["nbmcs_", "nbmrt_", "nbmac_", "nbmiv_", "nbmen_"] {
        let f = one(&format!("line one\nissued {p}AbCd1234 ok"), &[]);
        assert_eq!(f.len(), 1, "{p}");
        assert_eq!(f[0].source, "log");
        assert!(f[0].what.contains(p), "{}", f[0].what);
        assert!(
            !format!("{:?}", f[0]).contains("AbCd1234"),
            "a finding must not repeat the secret"
        );
    }
    let jws = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln";
    assert_eq!(one(&format!("token={jws}"), &[]).len(), 1);
    // Two dotted segments that are not both JWS headers/payloads are not a JWS.
    assert!(one("eyJhbGciOiJFUzI1NiJ9.notapayload.sig", &[]).is_empty());
    assert!(one("eyJabc.eyJdef", &[]).is_empty());
}

#[test]
fn scan_flags_noted_secret() {
    let f = one("cookie was s3cr3t-value-123 here", &["s3cr3t-value-123"]);
    assert_eq!(f.len(), 1);
    assert!(!format!("{:?}", f[0]).contains("s3cr3t-value-123"));
    // Too short to be a meaningful needle: ignored.
    assert!(one("abc abc", &["abc"]).is_empty());
}

#[test]
fn scan_clean_text_passes() {
    assert!(one(
        "front listening on 127.0.0.1:4000\nrealm ready",
        &["unrelated-secret"]
    )
    .is_empty());
}
