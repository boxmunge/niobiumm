//! Refresh-token generations (contract §4.4): a reuse is seen however late it comes, a
//! retry of the previous token within the window is served, and a family's stored tokens
//! stay two at most.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
use super::*;
use nbm_store::refresh::RETRY_WINDOW_SECS;

/// One token presented twice at once (two tabs): the later one is a retry, so both are
/// served and the family lives on. The token the earlier one got was replaced: refused with
/// `invalid_grant`, writing nothing, while the family is still at that generation.
#[tokio::test]
async fn refresh_race_both_served_and_the_family_lives() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let (a, b) = tokio::join!(s.refresh(&token, None), s.refresh(&token, None));
    let (a, b) = (rt(ok(&a)), rt(ok(&b)));
    assert_eq!(revoke_reason(&s, &gid), "");
    let (current, replaced) = if !current_is(&s, &a) { (b, a) } else { (a, b) };
    let before = written(&s);
    assert_invalid_grant(&s.refresh(&replaced, None).await);
    assert_eq!(written(&s), before);
    assert_eq!(revoke_reason(&s, &gid), "");
    ok(&s.refresh(&current, None).await);
    assert!(session_live(&s).await);
}

/// Whether `token` is its family's current token.
fn current_is(s: &Shop, token: &str) -> bool {
    s.front.query_i64(&format!(
        "SELECT count(*) FROM refresh_tokens WHERE used_at IS NULL AND token_hash = {}",
        blob(token)
    )) == 1
}

/// A copied token used first, then the app's own token days later (an app left idle over a
/// weekend): the late one is an older generation, so the family ends as a reuse, and the
/// copy's newer token stops working too.
#[tokio::test]
async fn a_copied_token_used_first_ends_the_family_when_the_app_comes_back_days_later() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let (app, gid) = (rt(&v), gid_of(&s, &v));
    let copy = rt(ok(&s.refresh(&app, None).await));
    let copy = rt(ok(&s.refresh(&copy, None).await));
    s.front.clock.advance(3 * 86_400);
    assert_invalid_grant(&s.refresh(&app, None).await);
    assert_eq!(revoke_reason(&s, &gid), "reuse");
    assert_invalid_grant(&s.refresh(&copy, None).await);
}

/// A reply lost on the way back: the app sends the same token again within the window and
/// is served; the token it never received is replaced, and the family carries on.
#[tokio::test]
async fn a_token_sent_again_after_a_lost_reply_is_served() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let lost = rt(ok(&s.refresh(&token, None).await));
    s.front.clock.advance(RETRY_WINDOW_SECS - 1);
    let got = rt(ok(&s.refresh(&token, None).await));
    assert_ne!(got, lost);
    assert_eq!(revoke_reason(&s, &gid), "");
    let before = written(&s);
    assert_invalid_grant(&s.refresh(&lost, None).await);
    assert_eq!(written(&s), before);
    let next = rt(ok(&s.refresh(&got, None).await));
    ok(&s.refresh(&next, None).await);
    assert_eq!(revoke_reason(&s, &gid), "");
}

/// However often a family rotates, it keeps two token rows at most.
#[tokio::test]
async fn a_family_keeps_two_token_rows_however_often_it_refreshes() {
    let mut s = shop().await;
    let mut token = rt(&issued(&mut s, "openid offline_access").await);
    for _ in 0..40 {
        s.front.clock.advance(1);
        token = rt(ok(&s.refresh(&token, None).await));
        assert!(s.front.query_i64("SELECT count(*) FROM refresh_tokens") <= 2);
    }
    assert_eq!(s.front.query_i64("SELECT count(*) FROM refresh_tokens"), 2);
}
