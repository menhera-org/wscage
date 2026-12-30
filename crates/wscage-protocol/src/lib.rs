//! The `wscage.v2` protocol: a mutually signed hybrid key exchange, sealed CBOR records and
//! flow-controlled PTY and TCP streams.
//!
//! This crate never touches the filesystem, a shell or a socket. Callers move opaque binary
//! messages between the peers.
//!
//! The composition is new and has had no independent review.

#![cfg_attr(not(test), forbid(unsafe_code))]

pub mod cbor;
pub mod driver;
#[cfg(test)]
mod freed;
pub mod handshake;
pub mod keytext;
pub mod msg;
pub mod mux;
pub mod names;
pub mod record;
pub mod secret;
pub mod suite;

/// Domain-separation label of the whole transcript. Pins contain it too, so it never changes. Clients
/// up to 0.1.1 also offer it as the WebSocket subprotocol.
pub const PROTOCOL: &str = "wscage.v2";
// DECISION(2026-12-29): a generic name that other software uses as well. Why: HTTP metadata should
//   not identify wscage. Rejected: wscage.v2 and names with our domain (they identify it).
/// WebSocket subprotocol. The handshake inside the WebSocket identifies the real protocol.
pub const SUBPROTOCOL: &str = "binary";
/// Largest binary WebSocket message on the wire.
pub const MAX_WIRE: usize = 65_536;
/// Largest handshake message.
pub const MAX_HANDSHAKE: usize = 8_192;
/// Largest DATA payload.
pub const MAX_DATA: usize = 32_768;
/// DATA credit per stream and direction.
pub const WINDOW: u32 = 262_144;

/// Every way in which a peer or its transport can fail us. Deliberately coarse: none of this
/// reaches the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not the one canonical encoding of a known message.
    Malformed,
    /// A well-formed message that this state does not allow.
    Unexpected,
    /// AEAD, signature or key agreement failure.
    Crypto,
    /// A record, stream or rate limit was exceeded.
    Limit,
    /// The peer stopped responding.
    Timeout,
    /// The transport ended without an authenticated close.
    Truncated,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Malformed => "malformed protocol message",
            Error::Unexpected => "unexpected protocol message",
            Error::Crypto => "cryptographic verification failed",
            Error::Limit => "protocol limit exceeded",
            Error::Timeout => "peer timed out",
            Error::Truncated => "connection ended without an authenticated close",
        })
    }
}

impl std::error::Error for Error {}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Fills an array from the operating system's CSPRNG.
///
/// # Panics
/// If the operating system has no randomness to give. There is no safe way to continue.
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    getrandom::fill(&mut out).expect("operating system CSPRNG failed");
    out
}
