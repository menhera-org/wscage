//! Messages between the server's processes. Each channel has its own type for each direction, and
//! the comments say which messages carry descriptors.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use wscage_protocol::msg::{Exit, Reason, TcpDest};
use wscage_protocol::mux::Open;

type Uuid = [u8; 16];

/// Why the manager refused a stream.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Denied,
    Capacity,
    Setup,
    Cancelled,
    Timeout,
}

impl From<Refusal> for Reason {
    fn from(r: Refusal) -> Reason {
        match r {
            Refusal::Denied => Reason::Denied,
            Refusal::Capacity => Reason::Capacity,
            Refusal::Setup => Reason::Setup,
            Refusal::Cancelled => Reason::Cancelled,
            Refusal::Timeout => Reason::Timeout,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Ready,
    Degraded,
    Draining,
    Unavailable,
}

/// Public facts about one profile on one ingress. Names stay with the manager.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicProfile {
    pub uuid: Uuid,
    pub health: Health,
    pub accepting: bool,
    pub connections: u64,
    pub ptys: u64,
    pub tcps: u64,
    pub accepted: u64,
    pub failed: u64,
    pub cleanup_failures: u64,
}

/// The routes of one generation. Counters follow in [`ToFrontend::Counters`].
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PublicSite {
    pub port: u16,
    pub profiles: Vec<PublicProfile>,
    /// Raw public signing keys, the active one first.
    pub host_keys: Vec<Vec<u8>>,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum ToFrontend {
    /// Carries a [`PublicSite`] blob and, for a TLS ingress, the chain and key files.
    Prepare,
    Commit,
    Abort,
    /// Carries a blob with all [`PublicProfile`]s.
    Counters,
    /// Carries the channel to a new authenticator.
    Authenticator,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum FromFrontend {
    /// Privileges are dropped and the listeners are in use.
    Ready,
    /// Answer to `Prepare`, with the TLS certificate's fingerprint.
    Prepared(Result<Option<String>, String>),
}

/// From a frontend to the authenticator. Carries one end of the WebSocket's message channel.
#[derive(Serialize, Deserialize, Debug)]
pub struct Begin {
    pub uuid: Uuid,
    pub peer: IpAddr,
}

/// What the authenticator may accept.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AuthPolicy {
    pub generation: u64,
    /// UUID and stream limit of the profiles of each frontend channel.
    pub ingress: Vec<Vec<(Uuid, u16)>>,
    /// Complete client keys with the UUIDs that they may use.
    pub clients: Vec<(Vec<u8>, Vec<Uuid>)>,
    pub max_pending: usize,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum ToAuth {
    /// Carries an [`AuthPolicy`] blob and the candidate host key channel.
    Prepare,
    Commit,
    Abort,
    /// Answers a [`FromAuth::Bind`]. Carries the one-use channel to the worker.
    Granted(u64),
    Refused(u64),
    /// Carries the channel of a restarted frontend for this ingress index.
    Frontend(u32),
}

#[derive(Serialize, Deserialize, Debug)]
pub enum FromAuth {
    Ready,
    Prepared(Result<(), String>),
    /// A client proved its key and confirmed the exchange.
    Bind(Binding),
    /// A handshake on this profile ended without a binding.
    Failed(Uuid),
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Binding {
    pub handle: u64,
    pub ingress: u32,
    pub uuid: Uuid,
    pub fingerprint: String,
    /// Shortened SHA-384 of the final transcript, for diagnostics.
    pub transcript: String,
    pub limit: u16,
    pub generation: u64,
    pub peer: IpAddr,
}

/// A stream request, reduced to what a peer may choose.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Pty { term: String, cols: u16, rows: u16 },
    Tcp { target: Target, port: u16 },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Name(String),
    Ip(IpAddr),
}

impl From<Open> for Request {
    fn from(o: Open) -> Self {
        match o {
            Open::Pty { term, cols, rows } => Request::Pty { term, cols, rows },
            Open::Tcp {
                dest: TcpDest::Name(n),
                port,
            } => Request::Tcp {
                target: Target::Name(n),
                port,
            },
            Open::Tcp {
                dest: TcpDest::Ip(a),
                port,
            } => Request::Tcp {
                target: Target::Ip(a),
                port,
            },
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub enum FromWorker {
    Open {
        channel: u32,
        request: Request,
    },
    /// The stream is over. Reclaim it.
    Close {
        channel: u32,
    },
    /// Cumulative payload bytes since the start of the stream.
    Traffic {
        channel: u32,
        from_client: u64,
        to_client: u64,
    },
}

#[derive(Serialize, Deserialize, Debug)]
pub enum ToWorker {
    /// Carries the PTY master, or the packet channel to a relay.
    Opened {
        channel: u32,
    },
    Refused {
        channel: u32,
        reason: Refusal,
    },
    Exited {
        channel: u32,
        end: End,
    },
    /// Finish the existing streams and accept no new ones.
    Drain,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
pub enum End {
    Status(u8),
    Signal(u8),
}

impl From<End> for Exit {
    fn from(e: End) -> Exit {
        match e {
            End::Status(n) => Exit::Status(n),
            End::Signal(n) => Exit::Signal(n),
        }
    }
}

/// First byte of each packet between a worker and a relay.
pub const RELAY_DATA: u8 = 0;
/// The sender has no more data. The other direction continues.
pub const RELAY_FIN: u8 = 1;
