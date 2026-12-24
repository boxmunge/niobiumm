//! Refresh-token generations (contract §4.4): a reuse is seen however late it comes, one
//! retry of the previous token within the window is served next to the current token, and a
//! family's stored tokens stay three at most.
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
use super::*;
use nbm_store::refresh::RETRY_WINDOW_SECS;

fn token_rows(s: &Shop) -> i64 {
    s.front.query_i64("SELECT count(*) FROM refresh_tokens")
}

/// One token presented twice at once (two tabs): the later one is a retry, so both are
/// served and both new tokens stay valid. Once one of them rotates, the other, back within
/// the window, is refused with `invalid_grant`, writing nothing, and the family lives on.
#[tokio::test]
async fn refresh_race_both_served_and_the_family_lives() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let (a, b) = tokio::join!(s.refresh(&token, None), s.refresh(&token, None));
    let (a, b) = (rt(ok(&a)), rt(ok(&b)));
    assert_eq!(revoke_reason(&s, &gid), "");
    assert!(current_is(&s, &a) && current_is(&s, &b));
    assert_eq!(token_rows(&s), 3);
    let next = rt(ok(&s.refresh(&a, None).await));
    let before = written(&s);
    assert_invalid_grant(&s.refresh(&b, None).await);
    assert_eq!(written(&s), before);
    assert_eq!(revoke_reason(&s, &gid), "");
    ok(&s.refresh(&next, None).await);
    assert!(session_live(&s).await);
}

/// Whether `token` is one of its family's current tokens.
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
/// is served. The token it never received stays beside the new one until the new one
/// rotates; back within the window after that, it is refused, and the family carries on.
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
    let next = rt(ok(&s.refresh(&got, None).await));
    let before = written(&s);
    assert_invalid_grant(&s.refresh(&lost, None).await);
    assert_eq!(written(&s), before);
    ok(&s.refresh(&next, None).await);
    assert_eq!(revoke_reason(&s, &gid), "");
}

/// Three tabs wake with the same token: the first rotates it, the second is its one retry,
/// and the third gets nothing, with the family still live. Each served token works.
#[tokio::test]
async fn a_third_use_of_one_token_within_the_window_is_refused_and_the_family_lives() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let first = rt(ok(&s.refresh(&token, None).await));
    s.front.clock.advance(1);
    let second = rt(ok(&s.refresh(&token, None).await));
    s.front.clock.advance(1);
    let before = written(&s);
    assert_invalid_grant(&s.refresh(&token, None).await);
    assert_eq!(written(&s), before);
    assert_eq!(revoke_reason(&s, &gid), "");
    assert_eq!(token_rows(&s), 3);
    assert!(current_is(&s, &first) && current_is(&s, &second));
    ok(&s.refresh(&second, None).await);
    assert_eq!(revoke_reason(&s, &gid), "");
}

/// The other token of a generation, presented after its sibling rotated: within the window
/// it is refused and the family lives; after the window it is a reuse and ends the family.
#[tokio::test]
async fn the_other_token_of_a_generation_is_refused_in_the_window_and_ends_the_family_after() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let a = rt(ok(&s.refresh(&token, None).await));
    let b = rt(ok(&s.refresh(&token, None).await));
    s.front.clock.advance(5);
    let next = rt(ok(&s.refresh(&a, None).await));
    s.front.clock.advance(RETRY_WINDOW_SECS - 1);
    assert_invalid_grant(&s.refresh(&b, None).await);
    assert_eq!(revoke_reason(&s, &gid), "");
    s.front.clock.advance(1);
    assert_invalid_grant(&s.refresh(&b, None).await);
    assert_eq!(revoke_reason(&s, &gid), "reuse");
    assert_invalid_grant(&s.refresh(&next, None).await);
}

/// A copy of the app's token used within the window of the app's own refresh gets a token
/// beside the app's, not in its place: the app keeps refreshing, and the copy's token, kept
/// unused and presented after the window, ends the family.
#[tokio::test]
async fn a_copy_used_in_the_window_does_not_take_the_family_over() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let app = rt(ok(&s.refresh(&token, None).await));
    s.front.clock.advance(10);
    let copy = rt(ok(&s.refresh(&token, None).await));
    s.front.clock.advance(3_600);
    let app = rt(ok(&s.refresh(&app, None).await));
    s.front.clock.advance(3_600);
    assert_invalid_grant(&s.refresh(&copy, None).await);
    assert_eq!(revoke_reason(&s, &gid), "reuse");
    assert_invalid_grant(&s.refresh(&app, None).await);
}

/// The copy is used first and again after the app's retry: the third use is refused. Whoever
/// rotates first, the other's token after the window ends the family.
#[tokio::test]
async fn a_copy_used_first_and_again_cannot_win_the_family() {
    let mut s = shop().await;
    let v = issued(&mut s, "openid offline_access").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let copy = rt(ok(&s.refresh(&token, None).await));
    s.front.clock.advance(5);
    let app = rt(ok(&s.refresh(&token, None).await));
    s.front.clock.advance(RETRY_WINDOW_SECS - 7);
    assert_invalid_grant(&s.refresh(&token, None).await);
    assert_eq!(revoke_reason(&s, &gid), "");
    let copy = rt(ok(&s.refresh(&copy, None).await));
    s.front.clock.advance(3_600);
    assert_invalid_grant(&s.refresh(&app, None).await);
    assert_eq!(revoke_reason(&s, &gid), "reuse");
    assert_invalid_grant(&s.refresh(&copy, None).await);
}

/// However often a family rotates, it keeps two token rows at most without retries.
#[tokio::test]
async fn a_family_keeps_two_token_rows_however_often_it_refreshes() {
    let mut s = shop().await;
    let mut token = rt(&issued(&mut s, "openid offline_access").await);
    for _ in 0..40 {
        s.front.clock.advance(1);
        token = rt(ok(&s.refresh(&token, None).await));
        assert!(token_rows(&s) <= 2);
    }
    assert_eq!(token_rows(&s), 2);
}

/// A rotation whose reply was never delivered is undone after a retry of the same token was
/// already served: only the undelivered token goes, and the retry's token keeps working.
#[tokio::test]
async fn an_undelivered_rotation_undone_after_a_served_retry_keeps_the_family() {
    use std::time::Duration;
    let mut s = shop().await;
    let v = issued(&mut s, "openid").await;
    let (token, gid) = (rt(&v), gid_of(&s, &v));
    let sock = s.front.env.paths.signer_sock();
    let real = sock.with_extension("real");
    std::fs::rename(&sock, &real).unwrap();
    slow_signer(&sock, real.clone(), Duration::from_millis(400));
    let form = s.refresh_form(&token, None, &[]);
    let stopped = tokio::time::timeout(Duration::from_millis(150), s.post(form, None)).await;
    assert!(stopped.is_err(), "the request was still signing");
    let retried = rt(ok(&s.refresh(&token, None).await));
    for _ in 0..200 {
        if log_text(&s.front).contains("grant_not_delivered") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(log_text(&s.front).contains("grant_not_delivered"));
    assert_eq!(revoke_reason(&s, &gid), "");
    assert_eq!(token_rows(&s), 2);
    std::fs::remove_file(&sock).unwrap();
    std::fs::rename(&real, &sock).unwrap();
    ok(&s.refresh(&retried, None).await);
    assert_eq!(revoke_reason(&s, &gid), "");
}
