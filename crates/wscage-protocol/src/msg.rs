//! The plaintext messages inside sealed records.

use crate::cbor::{Dec, Enc};
use crate::{Error, MAX_DATA, Result, names};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpDest {
    /// Absolute lowercase ASCII name without the final dot.
    Name(String),
    Ip(IpAddr),
}

/// How a shell ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Status(u8),
    Signal(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    Denied = 1,
    Capacity = 2,
    Setup = 3,
    Cancelled = 4,
    Timeout = 5,
    Protocol = 6,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Reason::Denied => "denied by policy",
            Reason::Capacity => "no capacity",
            Reason::Setup => "setup failed",
            Reason::Cancelled => "cancelled",
            Reason::Timeout => "timed out",
            Reason::Protocol => "stream protocol error",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    Accept(u16),
    Confirm,
    KeyUpdate,
    Ping([u8; 16]),
    Pong([u8; 16]),
    Drain,
    OpenPty {
        id: u32,
        term: String,
        cols: u16,
        rows: u16,
    },
    OpenTcp {
        id: u32,
        dest: TcpDest,
        port: u16,
    },
    OpenOk(u32),
    Data(u32, Vec<u8>),
    Credit(u32, u32),
    Resize {
        id: u32,
        cols: u16,
        rows: u16,
    },
    Fin(u32),
    Exit(u32, Exit),
    Reset(u32, Reason),
    Closed(u32),
}

/// Terminal names travel into the cage's environment.
pub fn valid_term(term: &str) -> bool {
    (1..=64).contains(&term.len())
        && term
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._+".contains(&b))
}

const DIM: std::ops::RangeInclusive<u16> = 1..=4096;

impl Msg {
    pub fn encode(&self) -> Vec<u8> {
        let head = |n: usize, op: u8| Enc::array(n).uint(op);
        match self {
            Msg::Accept(limit) => head(2, 4).uint(*limit),
            Msg::Confirm => head(1, 5),
            Msg::KeyUpdate => head(1, 6),
            Msg::Ping(c) => head(2, 7).bytes(c),
            Msg::Pong(c) => head(2, 8).bytes(c),
            Msg::Drain => head(1, 9),
            Msg::OpenPty {
                id,
                term,
                cols,
                rows,
            } => head(5, 16).uint(*id).bytes(term).uint(*cols).uint(*rows),
            Msg::OpenTcp { id, dest, port } => {
                let e = head(5, 17).uint(*id);
                match dest {
                    TcpDest::Name(n) => e.uint(0u8).bytes(n),
                    TcpDest::Ip(IpAddr::V4(a)) => e.uint(4u8).bytes(a.octets()),
                    TcpDest::Ip(IpAddr::V6(a)) => e.uint(6u8).bytes(a.octets()),
                }
                .uint(*port)
            }
            Msg::OpenOk(id) => head(2, 18).uint(*id),
            Msg::Data(id, b) => head(3, 19).uint(*id).bytes(b),
            Msg::Credit(id, n) => head(3, 20).uint(*id).uint(*n),
            Msg::Resize { id, cols, rows } => head(4, 21).uint(*id).uint(*cols).uint(*rows),
            Msg::Fin(id) => head(2, 22).uint(*id),
            Msg::Exit(id, exit) => {
                let (kind, value) = match exit {
                    Exit::Status(v) => (0u8, *v),
                    Exit::Signal(v) => (1, *v),
                };
                head(4, 23).uint(*id).uint(kind).uint(value)
            }
            Msg::Reset(id, r) => head(3, 24).uint(*id).uint(*r as u8),
            Msg::Closed(id) => head(2, 25).uint(*id),
        }
        .done()
    }

    pub fn decode(b: &[u8]) -> Result<Msg> {
        let mut d = Dec::new(b);
        let n = d.array()?;
        let op = d.uint()?;
        let want = match op {
            5 | 6 | 9 => 1,
            4 | 7 | 8 | 18 | 22 | 25 => 2,
            19 | 20 | 24 => 3,
            21 | 23 => 4,
            16 | 17 => 5,
            _ => return Err(Error::Malformed),
        };
        if n != want {
            return Err(Error::Malformed);
        }
        let id = if op >= 16 {
            d.uint_in(1..=u32::MAX).and_then(|id: u32| {
                if id % 2 == 1 {
                    Ok(id)
                } else {
                    Err(Error::Malformed)
                }
            })?
        } else {
            0
        };
        let msg = match op {
            4 => Msg::Accept(d.uint_in(1..=u16::MAX)?),
            5 => Msg::Confirm,
            6 => Msg::KeyUpdate,
            7 => Msg::Ping(d.fixed()?),
            8 => Msg::Pong(d.fixed()?),
            9 => Msg::Drain,
            16 => {
                let term = std::str::from_utf8(d.bytes(64)?).map_err(|_| Error::Malformed)?;
                if !valid_term(term) {
                    return Err(Error::Malformed);
                }
                Msg::OpenPty {
                    id,
                    term: term.into(),
                    cols: d.uint_in(DIM)?,
                    rows: d.uint_in(DIM)?,
                }
            }
            17 => {
                let dest = match d.uint()? {
                    0 => {
                        let name =
                            std::str::from_utf8(d.bytes(253)?).map_err(|_| Error::Malformed)?;
                        if !names::is_canonical_fqdn(name) {
                            return Err(Error::Malformed);
                        }
                        TcpDest::Name(name.into())
                    }
                    4 => TcpDest::Ip(Ipv4Addr::from(d.fixed::<4>()?).into()),
                    6 => TcpDest::Ip(Ipv6Addr::from(d.fixed::<16>()?).into()),
                    _ => return Err(Error::Malformed),
                };
                Msg::OpenTcp {
                    id,
                    dest,
                    port: d.uint_in(1..=u16::MAX)?,
                }
            }
            18 => Msg::OpenOk(id),
            19 => {
                let b = d.bytes(MAX_DATA)?;
                if b.is_empty() {
                    return Err(Error::Malformed);
                }
                Msg::Data(id, b.to_vec())
            }
            20 => Msg::Credit(id, d.uint_in(1..=u32::MAX)?),
            21 => Msg::Resize {
                id,
                cols: d.uint_in(DIM)?,
                rows: d.uint_in(DIM)?,
            },
            22 => Msg::Fin(id),
            23 => Msg::Exit(
                id,
                match d.uint()? {
                    0 => Exit::Status(d.uint_in(0..=u8::MAX)?),
                    1 => Exit::Signal(d.uint_in(1..=64)?),
                    _ => return Err(Error::Malformed),
                },
            ),
            24 => Msg::Reset(
                id,
                match d.uint()? {
                    1 => Reason::Denied,
                    2 => Reason::Capacity,
                    3 => Reason::Setup,
                    4 => Reason::Cancelled,
                    5 => Reason::Timeout,
                    6 => Reason::Protocol,
                    _ => return Err(Error::Malformed),
                },
            ),
            25 => Msg::Closed(id),
            _ => return Err(Error::Malformed),
        };
        d.end()?;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_out_of_range_fields() {
        let bad = [
            Enc::array(2).uint(4u8).uint(0u8),             // limit 0
            Enc::array(2).uint(18u8).uint(2u8),            // even id
            Enc::array(3).uint(19u8).uint(1u8).bytes(b""), // empty DATA
            Enc::array(3)
                .uint(19u8)
                .uint(1u8)
                .bytes(vec![0; MAX_DATA + 1]), // long DATA
            Enc::array(3).uint(20u8).uint(1u8).uint(0u8),  // zero credit
            Enc::array(5)
                .uint(16u8)
                .uint(1u8)
                .bytes(b"x y")
                .uint(80u8)
                .uint(24u8), // TERM
            Enc::array(5)
                .uint(16u8)
                .uint(1u8)
                .bytes(b"xterm")
                .uint(4097u16)
                .uint(24u8), // cols
            Enc::array(5)
                .uint(17u8)
                .uint(1u8)
                .uint(4u8)
                .bytes([1, 2, 3])
                .uint(22u8), // short IPv4
            Enc::array(5)
                .uint(17u8)
                .uint(1u8)
                .uint(0u8)
                .bytes(b"localhost")
                .uint(22u8), // bare name
            Enc::array(5)
                .uint(17u8)
                .uint(1u8)
                .uint(0u8)
                .bytes(b"A.example")
                .uint(22u8), // upper case
            Enc::array(5)
                .uint(17u8)
                .uint(1u8)
                .uint(4u8)
                .bytes([1, 2, 3, 4])
                .uint(0u8), // port 0
            Enc::array(4).uint(23u8).uint(1u8).uint(1u8).uint(65u8), // signal
            Enc::array(3).uint(24u8).uint(1u8).uint(7u8),  // reason
            Enc::array(1).uint(10u8),                      // opcode
            Enc::array(2).uint(5u8).uint(0u8),             // arity
        ];
        for b in bad {
            let b = b.done();
            assert_eq!(Msg::decode(&b), Err(Error::Malformed), "{b:x?}");
        }
    }
}
