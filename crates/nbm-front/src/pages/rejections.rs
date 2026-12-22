//! Turns the plain-text bodies axum writes for extractor rejections into the error page.
//! JSON and empty responses are the endpoints' own and pass through untouched.
use super::{respond, Page, PageCtx};
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::request_id::RequestId;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE};
use axum::middleware::Next;
use axum::response::Response;

fn is_plain_text(resp: &Response) -> bool {
    resp.headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/plain"))
}

/// The middleware on the realm tree's routes (`from_fn_with_state`), inside the realm layer
/// so the page wears the realm's look.
pub async fn layer(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    let ctx = match PageCtx::from_request_parts(&mut parts, &state).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let request_id = parts.extensions.get::<RequestId>().map(|id| id.0);
    let resp = next.run(Request::from_parts(parts, body)).await;
    let status = resp.status();
    let (retry_after, www_authenticate) = (
        resp.headers().get(RETRY_AFTER).cloned(),
        resp.headers().get(WWW_AUTHENTICATE).cloned(),
    );
    if !(status.as_u16() >= 400 && is_plain_text(&resp)) {
        return resp;
    }
    // The line names the status only: the body quotes what the client sent. A 5xx text body
    // comes from an extractor the route is wired wrong for, not from the client's request.
    let mut line = if status.is_server_error() {
        Line::new(
            Level::Error,
            "request_rejected",
            format!(
                "an extractor failed with status {}: the route is wired wrong",
                status.as_u16()
            ),
        )
    } else {
        Line::new(
            Level::Warn,
            "request_rejected",
            format!("a request was refused with status {}", status.as_u16()),
        )
    }
    .status(status.as_u16());
    if let Some(id) = request_id {
        line = line.request_id(id);
    }
    state
        .logger()
        .emit_coalesced(&format!("request_rejected {}", status.as_u16()), line);
    let mut page = respond(&Page::Error(status), &ctx, state.logger());
    // Headers that tell the client what to do next outlive the body swap.
    for (name, value) in [
        (RETRY_AFTER, retry_after),
        (WWW_AUTHENTICATE, www_authenticate),
    ] {
        if let Some(v) = value {
            page.headers_mut().insert(name, v);
        }
    }
    page
}

#[cfg(test)]
#[path = "rejections_tests.rs"]
mod tests;
