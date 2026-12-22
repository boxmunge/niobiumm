//! `niobiumm healthcheck <role>`, the Docker HEALTHCHECK command (contract §2.4).
use crate::cli::{Cli, Role};
use nbm_admin::paths::Paths;
use nbm_proto::{SignerClient, SignerRequest};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(5);

/// # Errors
/// A one-line reason the role is not healthy.
pub async fn run(cli: &Cli) -> Result<(), String> {
    let paths = Paths::new(cli.root.clone());
    match timeout(LIMIT, async {
        match cli.role {
            Role::Front => front(cli.o.port.unwrap_or(nbm_front::PORT)).await,
            Role::Signer => signer(&paths, cli.o.signer_uid).await,
            Role::Admin => admin(&paths).await,
        }
    })
    .await
    {
        Ok(r) => r,
        Err(_) => Err(format!(
            "{} gave no answer within {}s",
            cli.role.name(),
            LIMIT.as_secs()
        )),
    }
}

async fn signer(paths: &Paths, uid: u32) -> Result<(), String> {
    let mut c = SignerClient::connect_with_timeouts(
        &paths.signer_sock(),
        uid,
        Duration::from_secs(1),
        LIMIT,
    )
    .await
    .map_err(|e| e.message)?;
    c.call(SignerRequest::Ping {})
        .await
        .map(|_| ())
        .map_err(|e| nbm_types::NbmError::from(e).message)
}

async fn admin(paths: &Paths) -> Result<(), String> {
    let sock = paths.admin_sock();
    let fail = |what: &str, e: &dyn std::fmt::Display| format!("{what} {}: {e}", sock.display());
    let stream = UnixStream::connect(&sock)
        .await
        .map_err(|e| fail("cannot connect to", &e))?;
    let (r, mut w) = stream.into_split();
    let req =
        json!({"v": 1, "id": "healthcheck", "op": "ping", "actor": "healthcheck", "args": {}});
    w.write_all(format!("{req}\n").as_bytes())
        .await
        .map_err(|e| fail("cannot write to", &e))?;
    let mut line = String::new();
    BufReader::new(r)
        .read_line(&mut line)
        .await
        .map_err(|e| fail("cannot read from", &e))?;
    let reply: Value =
        serde_json::from_str(&line).map_err(|e| fail("unreadable reply from", &e))?;
    if reply.get("ok") == Some(&Value::Bool(true))
        && reply.pointer("/result/pong") == Some(&Value::Bool(true))
    {
        Ok(())
    } else {
        Err(format!("admin answered ping with {reply}"))
    }
}

async fn front(port: u16) -> Result<(), String> {
    let mut s = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| format!("cannot connect to front on port {port}: {e}"))?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .map_err(|e| format!("cannot write to front: {e}"))?;
    let mut reply = Vec::new();
    s.read_to_end(&mut reply)
        .await
        .map_err(|e| format!("cannot read from front: {e}"))?;
    let text = String::from_utf8_lossy(&reply);
    let status = text.lines().next().unwrap_or("");
    if status.split(' ').nth(1) == Some("200") {
        Ok(())
    } else {
        Err(format!(
            "front /healthz answered `{status}`: {}",
            text.rsplit("\r\n\r\n").next().unwrap_or("")
        ))
    }
}
