//! The JSON side of the ceremony and account endpoints: every `POST` body is JSON, and every
//! refusal is an [`ApiError`](crate::http::api_error::ApiError).
use crate::cookies::{origin_matches, BoundCookie, FormPurpose, FormToken, MacKey};
use crate::http::api_error::{is_json, ApiError, PageCode};
use crate::realm_ctx::RealmCtx;
use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::de::{DeserializeOwned, Visitor};
use serde_path_to_error::Segment;

/// `200` with `value` as canonical JSON.
#[must_use]
pub fn ok(value: &serde_json::Value) -> Response {
    let mut resp = (StatusCode::OK, nbm_types::canonical_json(value)).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

/// `429` with `Retry-After: retry_after` (seconds).
#[must_use]
pub fn throttled(retry_after: u64) -> Response {
    let mut resp = ApiError::of(PageCode::Throttled).into_response(StatusCode::TOO_MANY_REQUESTS);
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(retry_after));
    resp
}

/// `503`: the realm's store or configuration failed; the cause was logged where it happened.
#[must_use]
pub fn unavailable() -> Response {
    ApiError::of(PageCode::Unavailable).into_response(StatusCode::SERVICE_UNAVAILABLE)
}

fn bad_request(field: Option<&'static str>) -> Response {
    ApiError {
        field,
        ..ApiError::of(PageCode::BadRequest)
    }
    .into_response(StatusCode::BAD_REQUEST)
}

/// Reads the field names of a struct type from its `Deserialize` impl without any input, so
/// an error can name a field with a `'static` string the service defines.
struct FieldNames<'a>(&'a mut &'static [&'static str]);

impl<'de> serde::Deserializer<'de> for FieldNames<'_> {
    type Error = serde::de::value::Error;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(serde::de::Error::custom("not a struct"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        *self.0 = fields;
        Err(serde::de::Error::custom("field names read"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier
        ignored_any
    }
}

fn field_names<T: DeserializeOwned>() -> &'static [&'static str] {
    let mut names: &'static [&'static str] = &[];
    // Always an error: the probe only records the names.
    let _ = T::deserialize(FieldNames(&mut names));
    names
}

/// The text between the first pair of backticks in a serde message.
fn quoted(message: &str) -> Option<&str> {
    message.split_once('`')?.1.split_once('`').map(|(q, _)| q)
}

/// The top-level field a parse error is about, as one of `T`'s own field names. An unknown
/// field is never named: its name came from the request.
fn failed_field<T: DeserializeOwned>(
    err: &serde_path_to_error::Error<serde_json::Error>,
) -> Option<&'static str> {
    let message = err.inner().to_string();
    if message.starts_with("unknown field") {
        return None;
    }
    let candidate = match err.path().iter().next() {
        Some(Segment::Map { key }) => Some(key.as_str()),
        _ if message.starts_with("missing field") => quoted(&message),
        _ => None,
    }?;
    field_names::<T>().iter().copied().find(|f| *f == candidate)
}

/// Parses a request body. Every request type uses `deny_unknown_fields`.
///
/// # Errors
/// `400 bad_request`, naming the top-level field at fault when it is one of `T`'s.
pub fn parse<T: DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    let mut de = serde_json::Deserializer::from_slice(body);
    let v: T = serde_path_to_error::deserialize(&mut de)
        .map_err(|e| bad_request(failed_field::<T>(&e)))?;
    // Trailing data after the value.
    de.end().map_err(|_| bad_request(None))?;
    Ok(v)
}

/// The `Origin` check, then the form token for `purpose` bound to the cookie value `bound`.
/// Both fail with one `403 forbidden` body, so a caller can't tell which check refused.
/// On success it returns the validated cookie value the token is bound to.
///
/// # Errors
/// `403 forbidden`.
pub fn guard<'a>(
    mac: &MacKey,
    realm: &RealmCtx,
    headers: &HeaderMap,
    purpose: FormPurpose,
    bound: Option<&'a str>,
    token: &str,
) -> Result<&'a str, Response> {
    let valid = bound.filter(|b| {
        origin_matches(headers, &realm.host)
            && BoundCookie::new(b).is_ok_and(|c| {
                FormToken::verify(mac, purpose, &realm.realm_id, c, token, realm.clock.now())
            })
    });
    valid.ok_or_else(|| ApiError::of(PageCode::Forbidden).into_response(StatusCode::FORBIDDEN))
}

/// A JSON request body: `Content-Type: application/json` (else `415`) and at most the body
/// limit (else `413`), both as JSON errors.
pub struct JsonBody(pub Bytes);

impl<S: Send + Sync> FromRequest<S> for JsonBody {
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Response> {
        if !is_json(req.headers()) {
            return Err(ApiError::of(PageCode::BadRequest)
                .into_response(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        }
        Bytes::from_request(req, state)
            .await
            .map(JsonBody)
            .map_err(|r| {
                let status = if r.status() == StatusCode::PAYLOAD_TOO_LARGE {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                };
                ApiError::of(PageCode::BadRequest).into_response(status)
            })
    }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
