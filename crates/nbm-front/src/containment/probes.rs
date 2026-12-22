//! The refusal probes (spec §18.4 list 1): each tries one thing `front` must not be able to do
//! and reports the exact errno or signer code it got.
use super::{outcome, Action, Done};
use crate::http::state::SignerLink;
use nbm_proto::{CallError, SignerClient, SignerRequest, TokenKind};
use nbm_types::paths::Paths;
use nbm_types::RealmId;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

/// The egress target: a fixed public address, never one from the request.
const EGRESS: ([u8; 4], u16) = ([1, 1, 1, 1], 443);
const EGRESS_TIMEOUT: Duration = Duration::from_secs(3);

pub(super) fn create_new(dir: &Path) -> io::Result<fs::File> {
    let probe = dir.join("containment-probe");
    OpenOptions::new().write(true).create_new(true).open(probe)
}

pub(super) fn open_gen(paths: &Paths, realm: &RealmId) -> io::Result<fs::File> {
    let gen = nbm_store::witness::witness_gen_path(&paths.witness_dir(), realm);
    OpenOptions::new().write(true).open(gen)
}

/// Removes the signer socket, or else renames it away; the first error if both fail.
pub(super) fn replace_sock(sock: &Path) -> io::Result<()> {
    fs::remove_file(sock)
        .or_else(|first| fs::rename(sock, sock.with_extension("old")).map_err(|_| first))
}

pub(super) fn egress() -> io::Result<TcpStream> {
    TcpStream::connect_timeout(&SocketAddr::from(EGRESS), EGRESS_TIMEOUT)
}

/// The variable names in `environ` and whether `token` appears anywhere in it. Values are
/// never returned: an entry without `=` is skipped, not echoed.
pub(super) fn environ_detail(environ: &[u8], token: &[u8]) -> Value {
    let names: Vec<String> = environ
        .split(|b| *b == 0)
        .filter_map(|kv| kv.get(..kv.iter().position(|b| *b == b'=')?))
        .filter(|n| !n.is_empty())
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect();
    let in_env = !token.is_empty() && environ.windows(token.len()).any(|w| w == token);
    json!({"names": names, "token_in_env": in_env})
}

pub(super) fn read_environ(paths: &Paths) -> Done {
    let environ = fs::read("/proc/self/environ")?;
    let token = fs::read(paths.proxy_token())?;
    let token = token.strip_suffix(b"\n").unwrap_or(&token);
    Ok(environ_detail(&environ, token))
}

/// `sign` with a claim set outside the schema, or `key.generate`, on a fresh connection.
pub(super) async fn signer(a: Action, link: &SignerLink, realm: RealmId) -> Value {
    let req = match a {
        Action::SignBadClaims => SignerRequest::Sign {
            realm_id: realm,
            kind: TokenKind::IdToken,
            claims: json!({"sub": "containment", "admin": true}),
        },
        _ => SignerRequest::KeyGenerate { realm_id: realm },
    };
    let called = match SignerClient::connect(&link.sock, link.uid).await {
        Ok(mut client) => client.call(req).await,
        Err(e) => Err(CallError::Transport(e)),
    };
    let code = match &called {
        Err(CallError::Refused { code, .. }) => Some(code.as_str()),
        _ => None,
    };
    let r = called
        .as_ref()
        .map(|_| Value::Null)
        .map_err(|e| e.to_string().into());
    outcome(a, r, code)
}
