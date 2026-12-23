//! Signer wire protocol and its async client.
#![forbid(unsafe_code)]

mod client;
mod signer;

pub use client::{CallError, SignerClient, IDLE_CLOSE, SIGNER_FRONT_CONNECTIONS, STOP_GRACE};
pub use signer::{SignerCode, SignerRequest, SignerResponse, TokenKind};
