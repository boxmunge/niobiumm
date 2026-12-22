//! `GET /r/{realm}/brand/{sha256}`: the stored images the realm's current brand names. The
//! route is public, so its input is untrusted: the hash is checked as sent, before any
//! decoding or lookup, and the file path is built only from the realm id and that hash.
//! Nothing is cached in memory; each request reads the file.
use crate::http::state::AppState;
use crate::log::{Level, Line};
use crate::mw::headers::Cacheable;
use crate::pages::{respond, Page, PageCtx};
use crate::realm_ctx::RealmCtx;
use axum::extract::{OriginalUri, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use nbm_store::assets::{self, MAX_IMAGE_BYTES};
use nbm_types::{ErrorCode, NbmError, Sha256Hex};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[allow(clippy::as_conversions)] // a usize constant widened to u64, checked by the assert below
const MAX_IMAGE_BYTES_U64: u64 = MAX_IMAGE_BYTES as u64;
#[allow(clippy::as_conversions)]
const _: () = assert!(MAX_IMAGE_BYTES_U64 as usize == MAX_IMAGE_BYTES);
const CACHE: &str = "public, max-age=31536000, immutable";
const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

fn fail(state: &AppState, page: &PageCtx, status: StatusCode) -> Response {
    respond(&Page::Error(status), page, state.logger())
}

fn internal(message: String) -> NbmError {
    NbmError::new(
        ErrorCode::Internal,
        None,
        message,
        "Put the image again with asset.put.",
    )
}

/// The image's bytes, or `None` when the file is absent. A symbolic link, a non-file or an
/// oversized file is an error.
fn read_image(path: &Path) -> Result<Option<Vec<u8>>, NbmError> {
    let bad = |what: &str| internal(format!("a brand image {what}"));
    let io_err = |e: &io::Error| internal(format!("a brand image could not be read: {e}"));
    let linked = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(&e)),
    };
    if !linked.is_file() {
        return Err(bad("is a symbolic link or not a regular file"));
    }
    // Never follow a link, and never block opening a FIFO.
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    let file = match opened {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENXIO)) => {
            return Err(bad("is a symbolic link or not a regular file"))
        }
        Err(e) => return Err(io_err(&e)),
    };
    let meta = file.metadata().map_err(|e| io_err(&e))?;
    // The file opened is the file inspected, not one swapped in between.
    if !meta.is_file() || (meta.dev(), meta.ino()) != (linked.dev(), linked.ino()) {
        return Err(bad("changed while it was being read"));
    }
    let max = MAX_IMAGE_BYTES_U64;
    if meta.len() > max {
        return Err(bad("is larger than 65,536 bytes"));
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(&e))?;
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(bad("is larger than 65,536 bytes"));
    }
    Ok(Some(bytes))
}

fn ok(content_type: &'static str, bytes: Vec<u8>) -> Response {
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(CACHE_CONTROL, HeaderValue::from_static(CACHE));
    h.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP));
    resp.extensions_mut().insert(Cacheable);
    resp
}

pub async fn image(
    State(state): State<AppState>,
    ctx: RealmCtx,
    page: PageCtx,
    OriginalUri(uri): OriginalUri,
) -> Response {
    // The segment as sent, not percent-decoded.
    let raw = uri.path().rsplit('/').next().unwrap_or_default();
    let Ok(hash) = Sha256Hex::parse(raw) else {
        return fail(&state, &page, StatusCode::NOT_FOUND);
    };
    if !ctx.config.realm.brand.image_hashes().contains(&hash) {
        return fail(&state, &page, StatusCode::NOT_FOUND);
    }
    let path = assets::path(&state.paths().config_dir(), &ctx.realm_id, &hash);
    #[cfg(any(test, feature = "test-hooks"))]
    state.note_brand_read();
    let key = |event: &str| format!("{event} {} {hash}", ctx.realm_id);
    let line = |level, event, msg: String| {
        Line::new(level, event, msg)
            .realm(&ctx.slug)
            .status(if level == Level::Warn { 404 } else { 500 })
    };
    let read = match tokio::task::spawn_blocking(move || read_image(&path)).await {
        Ok(r) => r,
        Err(e) => {
            state.logger().emit_coalesced(
                &key("brand_read_failed"),
                line(
                    Level::Error,
                    "brand_read_failed",
                    format!("reading the brand image {hash} failed: {e}"),
                ),
            );
            return fail(&state, &page, StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let invalid = |msg: String| {
        state.logger().emit_coalesced(
            &key("brand_asset_invalid"),
            line(Level::Error, "brand_asset_invalid", msg),
        );
        fail(&state, &page, StatusCode::INTERNAL_SERVER_ERROR)
    };
    match read {
        Ok(None) => {
            state.logger().emit_coalesced(
                &key("brand_asset_missing"),
                line(
                    Level::Warn,
                    "brand_asset_missing",
                    format!(
                        "the brand of realm {} names image {hash} but its file is missing; \
                         put the image again with asset.put",
                        ctx.realm_id
                    ),
                ),
            );
            fail(&state, &page, StatusCode::NOT_FOUND)
        }
        Ok(Some(bytes)) => match assets::detect(&bytes) {
            Some(t) => ok(t.as_str(), bytes),
            None => invalid(format!(
                "the brand image {hash} of realm {} is not a PNG, JPEG, WebP or SVG file; \
                 put the image again with asset.put",
                ctx.realm_id
            )),
        },
        Err(e) => invalid(format!(
            "{} (image {hash}, realm {}); put the image again with asset.put",
            e.message, ctx.realm_id
        )),
    }
}

#[cfg(test)]
#[path = "brand_tests.rs"]
mod tests;
