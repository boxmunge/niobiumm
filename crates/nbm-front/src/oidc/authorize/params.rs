//! Authorize parameters (contract §4.3): pure parsing of the raw query.
//!
//! Order is load-bearing. Until the client and the exact redirect URI are known, every problem
//! is a page and nothing redirects. After that, every problem redirects to that URI with an
//! `error`, a fixed `error_description` and `state` when `state` itself is valid. No request
//! value ever reaches a description: they name parameters from the static list below only.
use nbm_store::{ClientKind, RealmConfig};
use nbm_types::{ClientId, RedirectUri};
use percent_encoding::percent_decode;

/// The longest value of any authorize parameter (contract §4.3). The cap is on the decoded
/// value (a parameter's value is its decoded form): percent-encoding makes the raw form up to
/// three times longer, so the cap on the raw query is the more lenient bound, not this.
/// The whole query is bounded before it gets here: hyper parses the request target with
/// `http::Uri`, which refuses targets over 65,534 bytes (`MAX_LEN` in `http/src/uri/mod.rs`),
/// inside hyper's 408 KiB read buffer (`DEFAULT_MAX_BUFFER_SIZE`, `hyper/src/proto/h1/io.rs`).
const MAX_PARAM: usize = 2_048;
/// The longest `state` or `nonce`, in decoded bytes.
const MAX_ECHO: usize = 512;
/// A PKCE S256 challenge: 43 base64url characters (RFC 7636).
const CHALLENGE_LEN: usize = 43;

/// Why the request draws the broken-link page instead of a redirect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Broken {
    /// No usable `client_id`: missing, repeated, too long, unknown, or the gate client with a URI it does not derive.
    UnknownClient,
    /// A known client, but no usable `redirect_uri`; `app` is the client's label.
    BadRedirect { app: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prompt {
    Default,
    None,
    Login,
}

/// The granted scope: `openid` always, plus whichever of these were requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub profile: bool,
    pub offline: bool,
}

impl Scope {
    /// The granted scope as a space-separated string, in the fixed order
    /// `openid profile offline_access`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match (self.profile, self.offline) {
            (false, false) => "openid",
            (true, false) => "openid profile",
            (false, true) => "openid offline_access",
            (true, true) => "openid profile offline_access",
        }
    }
}

/// A validated authorize request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub client: ClientId,
    pub redirect_uri: RedirectUri,
    pub scope: Scope,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub challenge: String,
    pub prompt: Prompt,
    pub max_age: Option<u64>,
    /// The `enrolment` token text, unchecked: authorize resolves it against the store.
    pub enrolment: Option<EnrolmentToken>,
}

/// An `enrolment` parameter's text. A bearer secret (spec §14), so `Debug` never shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct EnrolmentToken(String);

impl std::fmt::Debug for EnrolmentToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EnrolmentToken(..)")
    }
}

impl std::ops::Deref for EnrolmentToken {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

/// How a request is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Page(Broken),
    Redirect {
        to: RedirectUri,
        error: &'static str,
        description: &'static str,
        state: Option<String>,
    },
}

/// A parameter this endpoint reads, with its fixed `invalid_request` description.
struct Param {
    name: &'static str,
    malformed: &'static str,
}

macro_rules! params {
    ($($c:ident = $n:literal;)*) => {$(
        const $c: Param = Param {
            name: $n,
            malformed: concat!(
                "The sign-in request is malformed: ", $n, " is missing, repeated or invalid."
            ),
        };
    )*};
}

params! {
    RESPONSE_TYPE = "response_type";
    CLIENT_ID = "client_id";
    REDIRECT_URI = "redirect_uri";
    SCOPE = "scope";
    STATE = "state";
    NONCE = "nonce";
    CODE_CHALLENGE = "code_challenge";
    CODE_CHALLENGE_METHOD = "code_challenge_method";
    PROMPT = "prompt";
    MAX_AGE = "max_age";
    RESPONSE_MODE = "response_mode";
    REQUEST = "request";
    REQUEST_URI = "request_uri";
    CLAIMS = "claims";
    REGISTRATION = "registration";
    ENROLMENT = "enrolment";
}

/// Parameters this IdP never supports: present at all, they are `invalid_request`.
const UNSUPPORTED: [Param; 4] = [REQUEST, REQUEST_URI, CLAIMS, REGISTRATION];

const UNSUPPORTED_RESPONSE_TYPE: &str = "Only response_type=code is supported.";
const NO_OPENID: &str = "The scope must include openid.";
const ENROLMENT_SILENT: &str = "prompt=none cannot be combined with enrolment.";
/// Any parameter, read or not, that is repeated or too long (contract §4.3).
const ANY_MALFORMED: &str =
    "The sign-in request is malformed: a parameter is repeated or too long.";

/// One parameter as the query carries it.
enum Field {
    /// Not sent, or sent once with an empty value (RFC 6749 §3.1).
    Absent,
    One(String),
    /// Repeated, longer than allowed, or not UTF-8 once decoded.
    Bad,
}

/// `application/x-www-form-urlencoded` decoding to bytes: `+` is a space, then
/// percent-decoding.
fn decode_bytes(raw: &str) -> Vec<u8> {
    percent_decode(raw.replace('+', " ").as_bytes()).collect()
}

/// [`decode_bytes`], as text; `None` when the bytes are not UTF-8.
fn decode(raw: &str) -> Option<String> {
    String::from_utf8(decode_bytes(raw)).ok()
}

/// The query's pairs: names decoded once to bytes, values kept raw until asked for.
struct Query<'a>(Vec<(Vec<u8>, &'a str)>);

impl<'a> Query<'a> {
    fn new(query: &'a str) -> Self {
        Self(
            query
                .split('&')
                .filter(|p| !p.is_empty())
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    (decode_bytes(k), v)
                })
                .collect(),
        )
    }

    fn field(&self, p: &Param, max: usize) -> Field {
        let mut hits = self.0.iter().filter(|(k, _)| k == p.name.as_bytes());
        match (hits.next(), hits.next()) {
            (None, _) => Field::Absent,
            (Some(_), Some(_)) => Field::Bad,
            (Some((_, raw)), None) => match decode(raw) {
                Some(v) if v.is_empty() => Field::Absent,
                Some(v) if v.len() <= max => Field::One(v),
                _ => Field::Bad,
            },
        }
    }

    /// Whether `p`'s name appears at all, whatever its value.
    fn present(&self, p: &Param) -> bool {
        self.0.iter().any(|(k, _)| k == p.name.as_bytes())
    }

    /// Whether no parameter, read or not, is repeated or over [`MAX_PARAM`] decoded bytes.
    fn sound(&self) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        self.0.iter().all(|(k, raw)| {
            seen.insert(k.as_slice()) && percent_decode(raw.as_bytes()).count() <= MAX_PARAM
        })
    }

    fn one(&self, p: &Param) -> Option<String> {
        match self.field(p, MAX_PARAM) {
            Field::One(v) => Some(v),
            Field::Absent | Field::Bad => None,
        }
    }
}

/// Client `id` and its redirect URI that equals `uri` byte for byte, in `cfg`. An app client
/// matches its own list; the gate client matches only its derived callback list,
/// and any other URI for it is the unknown-client page, which names no client. Authorize
/// checks the request with it, and continue checks the pending request again against the
/// configuration of the moment.
///
/// # Errors
/// The broken-link page's reason.
pub fn registered(
    cfg: &RealmConfig,
    id: Option<ClientId>,
    uri: Option<&str>,
) -> Result<(ClientId, RedirectUri), Broken> {
    let entry = cfg
        .clients
        .iter()
        .find(|c| Some(c.client_id) == id)
        .ok_or(Broken::UnknownClient)?;
    let listed = uri.and_then(|v| entry.redirect_uris.iter().find(|u| u.as_str() == v));
    match entry.kind {
        ClientKind::Gate => listed
            .map(|u| (entry.client_id, u.clone()))
            .ok_or(Broken::UnknownClient),
        ClientKind::App => {
            // Configuration validation gives every app client a label.
            let app = entry
                .label
                .as_ref()
                .ok_or(Broken::UnknownClient)?
                .to_string();
            listed
                .map(|u| (entry.client_id, u.clone()))
                .ok_or(Broken::BadRedirect { app })
        }
    }
}

/// Builds the error redirects once the client and redirect URI are known.
struct Refuser {
    to: RedirectUri,
    state: Option<String>,
}

impl Refuser {
    fn with(&self, error: &'static str, description: &'static str) -> Refusal {
        Refusal::Redirect {
            to: self.to.clone(),
            error,
            description,
            state: self.state.clone(),
        }
    }

    fn invalid(&self, p: &Param) -> Refusal {
        self.with("invalid_request", p.malformed)
    }

    /// The value of a required parameter.
    fn required(&self, q: &Query<'_>, p: &Param) -> Result<String, Refusal> {
        q.one(p).ok_or_else(|| self.invalid(p))
    }

    /// The value of an optional parameter of at most `max` bytes.
    fn optional(&self, q: &Query<'_>, p: &Param, max: usize) -> Result<Option<String>, Refusal> {
        match q.field(p, max) {
            Field::Absent => Ok(None),
            Field::One(v) => Ok(Some(v)),
            Field::Bad => Err(self.invalid(p)),
        }
    }
}

fn challenge_ok(c: &str) -> bool {
    c.len() == CHALLENGE_LEN
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `requested ∩ {openid, profile, offline_access}`; unknown values are dropped. `None` when
/// `openid` is missing.
fn scope(v: &str) -> Option<Scope> {
    let has = |s: &str| v.split(' ').any(|t| t == s);
    has("openid").then(|| Scope {
        profile: has("profile"),
        offline: has("offline_access"),
    })
}

fn prompt(v: Option<&str>) -> Option<Prompt> {
    match v {
        None => Some(Prompt::Default),
        Some("none") => Some(Prompt::None),
        Some("login") => Some(Prompt::Login),
        Some(_) => None,
    }
}

/// A `max_age`: decimal digits only (no sign), fitting a `u64`.
fn max_age(v: &str) -> Option<u64> {
    if v.bytes().all(|b| b.is_ascii_digit()) {
        v.parse().ok()
    } else {
        None
    }
}

/// Parses and validates an authorize query against the realm's configuration.
///
/// # Errors
/// [`Refusal::Page`] until the client and exact redirect URI are known; after that
/// [`Refusal::Redirect`] to that URI.
pub fn parse(query: &str, cfg: &RealmConfig) -> Result<Request, Refusal> {
    let q = Query::new(query);
    let id = q.one(&CLIENT_ID).and_then(|v| ClientId::parse(&v).ok());
    let (client, redirect_uri) =
        registered(cfg, id, q.one(&REDIRECT_URI).as_deref()).map_err(Refusal::Page)?;
    let state = match q.field(&STATE, MAX_ECHO) {
        Field::Absent => None,
        Field::One(s) => Some(s),
        Field::Bad => {
            let r = Refuser {
                to: redirect_uri,
                state: None,
            };
            return Err(r.invalid(&STATE));
        }
    };
    let r = Refuser {
        to: redirect_uri,
        state,
    };
    if r.required(&q, &RESPONSE_TYPE)? != "code" {
        return Err(r.with("unsupported_response_type", UNSUPPORTED_RESPONSE_TYPE));
    }
    // Refused when the name appears at all, even with an empty value.
    if let Some(p) = UNSUPPORTED.iter().find(|p| q.present(p)) {
        return Err(r.invalid(p));
    }
    if r.optional(&q, &RESPONSE_MODE, MAX_PARAM)?
        .is_some_and(|m| m != "query")
    {
        return Err(r.invalid(&RESPONSE_MODE));
    }
    let scope =
        scope(&r.required(&q, &SCOPE)?).ok_or_else(|| r.with("invalid_scope", NO_OPENID))?;
    if r.required(&q, &CODE_CHALLENGE_METHOD)? != "S256" {
        return Err(r.invalid(&CODE_CHALLENGE_METHOD));
    }
    let challenge = r.required(&q, &CODE_CHALLENGE)?;
    if !challenge_ok(&challenge) {
        return Err(r.invalid(&CODE_CHALLENGE));
    }
    let nonce = r.optional(&q, &NONCE, MAX_ECHO)?;
    let prompt =
        prompt(r.optional(&q, &PROMPT, MAX_PARAM)?.as_deref()).ok_or_else(|| r.invalid(&PROMPT))?;
    let max_age = match r.optional(&q, &MAX_AGE, MAX_PARAM)? {
        None => None,
        Some(v) => Some(max_age(&v).ok_or_else(|| r.invalid(&MAX_AGE))?),
    };
    let enrolment = r.optional(&q, &ENROLMENT, MAX_PARAM)?.map(EnrolmentToken);
    if enrolment.is_some() && prompt == Prompt::None {
        return Err(r.with("invalid_request", ENROLMENT_SILENT));
    }
    // Last, so a parameter this endpoint reads is named by its own check above.
    if !q.sound() {
        return Err(r.with("invalid_request", ANY_MALFORMED));
    }
    Ok(Request {
        client,
        redirect_uri: r.to,
        scope,
        state: r.state,
        nonce,
        challenge,
        prompt,
        max_age,
        enrolment,
    })
}
