//! Async signer client: connects, verifies the socket owner, then speaks JSON lines.
use std::path::{Path, PathBuf};
use std::time::Duration;

use nbm_types::{ErrorCode, NbmError};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::{sleep, timeout, Instant};

use crate::signer::{SignerCode, SignerRequest, SignerResponse};

/// The signer closes a connection that has sent no request for this long. Clients that hold a
/// connection open reconnect before reaching it.
pub const IDLE_CLOSE: Duration = Duration::from_secs(30);

/// How long front and the signer let requests in flight finish after SIGTERM. `docker stop`
/// and compose send SIGKILL 10 s after SIGTERM (the reference compose sets no
/// `stop_grace_period`). Front's worst case is this grace plus a blocking store task still
/// running when its runtime drops, which SQLite's 5 s `busy_timeout` bounds: 3 + 5 = 8 s,
/// inside the 10 s. A 5 s grace would reach 10 s and race the SIGKILL.
pub const STOP_GRACE: Duration = Duration::from_secs(3);

/// Most connections the signer keeps open at once for front; a further one is answered
/// `throttled`. Front keeps its own use below this.
pub const SIGNER_FRONT_CONNECTIONS: usize = 64;

/// A response line longer than this is an error, never truncated.
const MAX_LINE: u64 = 64 * 1024;
const CONNECT_WINDOW: Duration = Duration::from_secs(30);
/// Bound on one request/response exchange.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_PAUSE: Duration = Duration::from_millis(100);

/// Why a signer call failed: the signer refused it, or the exchange itself broke.
#[derive(Debug)]
pub enum CallError {
    /// The signer answered `{ok:false}`; the connection is still usable.
    Refused { code: SignerCode, message: String },
    /// I/O, timeout, framing or parse failure; the connection is broken.
    Transport(NbmError),
    /// The connection refused the request before taking any byte of it (a peer that already
    /// closed, say): the signer never saw it, so sending it again on a new connection is
    /// safe. The connection is broken.
    Undelivered(NbmError),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { code, message } => write!(f, "signer refused ({code}): {message}"),
            Self::Transport(e) | Self::Undelivered(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for CallError {}

impl From<CallError> for NbmError {
    fn from(e: CallError) -> Self {
        match e {
            CallError::Refused { .. } => proto_err(e.to_string(), "see the signer's message above"),
            CallError::Transport(t) | CallError::Undelivered(t) => t,
        }
    }
}

pub struct SignerClient {
    stream: BufReader<UnixStream>,
    sock: PathBuf,
    call_timeout: Duration,
    broken: bool,
    /// When the last request was sent (or the connection made): the signer's idle clock
    /// starts after this, so `idle_for` never understates its view.
    last_sent: Instant,
}

fn io(e: std::io::Error) -> NbmError {
    proto_err(
        format!("signer socket I/O failed: {e}"),
        "check that the signer is running; the connection is no longer usable",
    )
}

fn proto_err(message: impl Into<String>, fix: impl Into<String>) -> NbmError {
    NbmError::new(ErrorCode::Internal, None, message, fix)
}

/// Writes one request line. Only a first write that fails is `Undelivered`: it took no byte
/// of the request, so the signer never saw it. Once any byte was taken the signer may act on
/// the request, so every later failure is `Transport` (never `Undelivered`), and a mutating
/// call is never sent again.
async fn send_line(w: &mut (impl AsyncWrite + Unpin), line: &[u8]) -> Result<(), CallError> {
    let taken = w
        .write(line)
        .await
        .map_err(|e| CallError::Undelivered(io(e)))?;
    let rest = line.get(taken..).unwrap_or_default();
    w.write_all(rest)
        .await
        .map_err(|e| CallError::Transport(io(e)))?;
    w.flush().await.map_err(|e| CallError::Transport(io(e)))
}

impl SignerClient {
    /// Connects to `sock`, retrying for up to 30 seconds, and refuses a socket
    /// whose peer is not `expect_uid`.
    pub async fn connect(sock: &Path, expect_uid: u32) -> Result<Self, NbmError> {
        Self::connect_with_timeouts(sock, expect_uid, CONNECT_WINDOW, CALL_TIMEOUT).await
    }

    /// As [`SignerClient::connect`], with explicit retry window and per-call bound.
    pub async fn connect_with_timeouts(
        sock: &Path,
        expect_uid: u32,
        window: Duration,
        call_timeout: Duration,
    ) -> Result<Self, NbmError> {
        let start = Instant::now();
        let stream = loop {
            // Each attempt is bounded by what is left of the window.
            let left = window.saturating_sub(start.elapsed());
            let failure = match timeout(left, UnixStream::connect(sock)).await {
                Ok(Ok(s)) => break s,
                Ok(Err(e)) => e.to_string(),
                Err(_) => "the connect attempt timed out".to_string(),
            };
            if start.elapsed() >= window {
                return Err(proto_err(
                    format!(
                        "cannot connect to the signer socket {} within {}s: {failure}",
                        sock.display(),
                        window.as_secs()
                    ),
                    "check that the signer container is running and the socket directory is mounted",
                ));
            }
            sleep(RETRY_PAUSE).await;
        };
        let cred = stream.peer_cred().map_err(|e| {
            proto_err(
                format!(
                    "cannot read the peer credentials of {}: {e}",
                    sock.display()
                ),
                "check that the socket is a local unix socket",
            )
        })?;
        if cred.uid() != expect_uid {
            return Err(proto_err(
                format!(
                    "signer socket {} is owned by uid {}, expected uid {expect_uid}",
                    sock.display(),
                    cred.uid()
                ),
                "the socket may have been replaced; restart the signer and check the volume",
            ));
        }
        Ok(Self {
            stream: BufReader::new(stream),
            sock: sock.to_path_buf(),
            call_timeout,
            broken: false,
            last_sent: Instant::now(),
        })
    }

    /// How long since this connection last sent a request (or was made).
    #[must_use]
    pub fn idle_for(&self) -> Duration {
        self.last_sent.elapsed()
    }

    /// Sends one request and returns the result, or the signer's typed refusal. Any I/O, timeout or parse failure marks the
    /// connection broken; later calls fail fast until the caller reconnects.
    pub async fn call(&mut self, req: SignerRequest) -> Result<Value, CallError> {
        let sock = self.sock.display().to_string();
        if self.broken {
            return Err(CallError::Transport(proto_err(
                format!("the connection to signer socket {sock} is broken by an earlier failure"),
                "reconnect with SignerClient::connect",
            )));
        }
        let op = req.op_name();
        let mut line = serde_json::to_vec(&req).map_err(|e| {
            CallError::Transport(proto_err(
                format!("cannot encode the signer request: {e}"),
                "report this as a bug",
            ))
        })?;
        line.push(b'\n');
        self.last_sent = Instant::now();
        let outcome = match timeout(self.call_timeout, self.exchange(&line)).await {
            Ok(r) => r,
            Err(_) => Err(CallError::Transport(proto_err(
                format!(
                    "signer socket {sock} gave no complete answer to `{op}` within {}s",
                    self.call_timeout.as_secs_f32()
                ),
                "check that the signer is healthy; reconnect before retrying",
            ))),
        };
        match outcome {
            Ok(SignerResponse::Ok(v)) => Ok(v),
            Ok(SignerResponse::Err { code, message }) => Err(CallError::Refused { code, message }),
            Err(e) => {
                self.broken = true;
                Err(e)
            }
        }
    }

    async fn exchange(&mut self, line: &[u8]) -> Result<SignerResponse, CallError> {
        send_line(self.stream.get_mut(), line).await?;
        self.read_response().await.map_err(CallError::Transport)
    }

    async fn read_response(&mut self) -> Result<SignerResponse, NbmError> {
        let mut buf = Vec::new();
        let n = (&mut self.stream)
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut buf)
            .await
            .map_err(io)?;
        if n == 0 {
            return Err(proto_err(
                "the signer closed the connection without answering",
                "check the signer's logs",
            ));
        }
        if buf.last() != Some(&b'\n') {
            let too_long = u64::try_from(n).map_or(true, |n| n > MAX_LINE);
            return Err(if too_long {
                proto_err(
                    "signer response line exceeds 64 KiB",
                    "this is a signer bug; report it",
                )
            } else {
                proto_err(
                    "the signer closed the connection mid-response",
                    "check the signer's logs",
                )
            });
        }
        serde_json::from_slice::<SignerResponse>(&buf).map_err(|e| {
            proto_err(
                format!("malformed signer response: {e}"),
                "this is a signer bug; report it",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{send_line, CallError};
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;

    /// Takes `first` bytes on the first write (none: fails it), then fails every write.
    struct Breaks {
        first: Option<usize>,
        writes: usize,
    }

    impl AsyncWrite for Breaks {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes = self.writes.saturating_add(1);
            match (self.writes, self.first) {
                (1, Some(n)) => Poll::Ready(Ok(n.min(buf.len()))),
                _ => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_first_write_that_fails_is_undelivered() {
        let mut w = Breaks {
            first: None,
            writes: 0,
        };
        let r = send_line(&mut w, b"{\"op\":\"ping\"}\n").await;
        assert!(matches!(r, Err(CallError::Undelivered(_))), "{r:?}");
    }

    /// Bytes of the request were taken, so the signer may act on it: never `Undelivered`,
    /// which is the only failure a mutating call is sent again after.
    #[tokio::test]
    async fn a_partial_write_is_never_resent() {
        let mut w = Breaks {
            first: Some(3),
            writes: 0,
        };
        let r = send_line(&mut w, b"{\"op\":\"key.generate\"}\n").await;
        assert!(matches!(r, Err(CallError::Transport(_))), "{r:?}");
        assert_eq!(
            w.writes, 2,
            "the rest was tried once, on the same connection"
        );
    }
}
