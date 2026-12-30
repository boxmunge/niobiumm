//! Refresh grants while admin's removal of the member or of the app's refresh families is
//! recorded and not finished (contract 2.12).
#![allow(clippy::unwrap_used)]
use super::*;

/// While admin's removal of the member, or of the app's refresh families, is recorded and not
/// finished, the refresh is refused with `invalid_grant` and writes nothing; another app's
/// rotation leaves it alone; a record that can't be read answers `503`.
#[tokio::test]
async fn refresh_refused_while_a_removal_is_pending() {
    use crate::admin_busy::put_record;
    let mut s = shop().await;
    let token = rt(&issued(&mut s, "openid").await);
    let realm = s.front.realm().await;
    let families = |label: &str| json!({"label": label, "revoke_families": true});
    let user = s.user.to_string();
    for (op, args) in [
        ("member.disable", json!({"user_id": user})),
        ("member.reinvite", json!({"user_id": user})),
        ("client.rotate", families("shop-app")),
    ] {
        put_record(&realm, Some((op, args)));
        let before = written(&s);
        let got = s.refresh(&token, None).await;
        assert_invalid_grant(&got);
        assert!(
            got.1["error_description"]
                .as_str()
                .unwrap()
                .contains("being removed"),
            "{op}"
        );
        assert!(!used(&s, &token) && written(&s) == before, "{op}");
    }
    put_record(&realm, None);
    assert_eq!(
        s.refresh(&token, None).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    put_record(&realm, Some(("client.rotate", families("other-app"))));
    ok(&s.refresh(&token, None).await);
}
