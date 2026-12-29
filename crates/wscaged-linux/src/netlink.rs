//! A minimal netlink client for links, addresses, routes and connection tracking.

use crate::{Context as _, Res};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, netlink};
use std::io;
use std::net::IpAddr;
use std::os::fd::OwnedFd;

const REQUEST: u16 = libc::NLM_F_REQUEST as u16;
const ACK: u16 = libc::NLM_F_ACK as u16;
const CREATE: u16 = (libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;
const DUMP: u16 = libc::NLM_F_DUMP as u16;
const NESTED: u16 = 0x8000;

/// Builds one or more messages in a single buffer.
pub(crate) struct Batch {
    buf: Vec<u8>,
    seq: u32,
    /// Sequence numbers that the kernel must acknowledge.
    acks: Vec<u32>,
}

impl Batch {
    pub(crate) fn new() -> Self {
        Batch {
            buf: Vec::new(),
            seq: 0,
            acks: Vec::new(),
        }
    }

    /// Adds a message: a fixed header struct followed by attributes that `body` writes.
    pub(crate) fn message(
        &mut self,
        kind: u16,
        flags: u16,
        head: &[u8],
        body: impl FnOnce(&mut Attrs<'_>),
    ) {
        self.seq += 1;
        if flags & ACK != 0 {
            self.acks.push(self.seq);
        }
        let start = self.buf.len();
        self.buf.extend([0; 4]);
        self.buf.extend(kind.to_ne_bytes());
        self.buf.extend((flags | REQUEST).to_ne_bytes());
        self.buf.extend(self.seq.to_ne_bytes());
        self.buf.extend([0; 4]);
        self.buf.extend(head);
        pad(&mut self.buf);
        body(&mut Attrs(&mut self.buf));
        let len = (self.buf.len() - start) as u32;
        self.buf[start..start + 4].copy_from_slice(&len.to_ne_bytes());
    }
}

fn pad(b: &mut Vec<u8>) {
    b.resize(b.len().next_multiple_of(4), 0);
}

pub(crate) struct Attrs<'a>(&'a mut Vec<u8>);

impl Attrs<'_> {
    pub(crate) fn put(&mut self, kind: u16, data: &[u8]) {
        self.0.extend((data.len() as u16 + 4).to_ne_bytes());
        self.0.extend(kind.to_ne_bytes());
        self.0.extend(data);
        pad(self.0);
    }

    /// A string with its terminator.
    pub(crate) fn text(&mut self, kind: u16, s: &str) {
        self.put(kind, &[s.as_bytes(), &[0]].concat());
    }

    /// A number in host order, as rtnetlink uses it.
    pub(crate) fn native(&mut self, kind: u16, n: u32) {
        self.put(kind, &n.to_ne_bytes());
    }

    /// A number in network order, as nfnetlink uses it.
    pub(crate) fn big(&mut self, kind: u16, n: u32) {
        self.put(kind, &n.to_be_bytes());
    }

    pub(crate) fn nest(&mut self, kind: u16, body: impl FnOnce(&mut Attrs<'_>)) {
        self.nest_after(kind | NESTED, &[], body);
    }

    fn nest_after(&mut self, kind: u16, head: &[u8], body: impl FnOnce(&mut Attrs<'_>)) {
        let start = self.0.len();
        self.put(kind, head);
        body(&mut Attrs(self.0));
        let len = (self.0.len() - start) as u16;
        self.0[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }
}

/// A netlink socket. It stays in the network namespace in which it was created.
pub struct Netlink(OwnedFd);

impl Netlink {
    pub fn route() -> Res<Self> {
        // NETLINK_ROUTE is protocol 0, which rustix spells `None`.
        Self::open(None)
    }

    pub fn netfilter() -> Res<Self> {
        Self::open(Some(netlink::NETFILTER))
    }

    fn open(p: Option<rustix::net::Protocol>) -> Res<Self> {
        let fd = rustix::net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            p,
        )
        .ctx("open netlink socket")?;
        // The kernel answers synchronously. The timeout only guards against a lost answer.
        let t = Some(std::time::Duration::from_secs(5));
        rustix::net::sockopt::set_socket_timeout(&fd, rustix::net::sockopt::Timeout::Recv, t)
            .ctx("netlink timeout")?;
        Ok(Netlink(fd))
    }

    /// Sends the batch and waits for every acknowledgement. Returns the first error.
    pub(crate) fn run(&self, b: &Batch) -> io::Result<()> {
        rustix::net::send(&self.0, &b.buf, SendFlags::empty())?;
        let mut left = b.acks.clone();
        let mut result = Ok(());
        while !left.is_empty() {
            self.receive(|kind, seq, body| {
                if kind == libc::NLMSG_ERROR as u16 && body.len() >= 4 {
                    let code = i32::from_ne_bytes(body[..4].try_into().expect("length checked"));
                    if code != 0 {
                        if result.is_ok() {
                            result = Err(io::Error::from_raw_os_error(-code));
                        }
                        // nfnetlink may reject a batch as a whole, without the other answers.
                        left.clear();
                    }
                    left.retain(|s| *s != seq);
                }
            })?;
        }
        // Discard answers that follow an error.
        while rustix::net::recv(&self.0, &mut vec![0u8; 65536][..], RecvFlags::DONTWAIT).is_ok() {}
        result
    }

    fn receive(&self, mut each: impl FnMut(u16, u32, &[u8])) -> io::Result<()> {
        let mut buf = vec![0u8; 65536];
        let (_, n) = rustix::net::recv(&self.0, &mut buf[..], RecvFlags::empty())?;
        let mut rest = &buf[..n];
        while let Some((head, _)) = rest.split_at_checked(16) {
            let len = u32::from_ne_bytes(head[..4].try_into().expect("fixed")) as usize;
            if len < 16 || len > rest.len() {
                return Err(io::Error::other("malformed netlink answer"));
            }
            let kind = u16::from_ne_bytes([head[4], head[5]]);
            let seq = u32::from_ne_bytes(head[8..12].try_into().expect("fixed"));
            each(kind, seq, &rest[16..len]);
            rest = &rest[len.next_multiple_of(4).min(rest.len())..];
        }
        Ok(())
    }

    fn one(
        &self,
        kind: u16,
        flags: u16,
        head: &[u8],
        body: impl FnOnce(&mut Attrs<'_>),
    ) -> io::Result<()> {
        let mut b = Batch::new();
        b.message(kind, flags | ACK, head, body);
        self.run(&b)
    }

    /// Creates a veth pair whose peer, named `peer`, starts out in the namespace of `pid`.
    pub fn add_veth(&self, name: &str, peer: &str, pid: i32) -> Res<()> {
        self.one(libc::RTM_NEWLINK, CREATE, &ifinfo(0, 0), |a| {
            a.text(libc::IFLA_IFNAME, name);
            a.nest(libc::IFLA_LINKINFO, |a| {
                a.text(libc::IFLA_INFO_KIND, "veth");
                a.nest(libc::IFLA_INFO_DATA, |a| {
                    // VETH_INFO_PEER
                    a.nest_after(1 | NESTED, &ifinfo(0, 0), |a| {
                        a.text(libc::IFLA_IFNAME, peer);
                        a.native(libc::IFLA_NET_NS_PID, pid as u32);
                    });
                });
            });
        })
        .ctx(format_args!("create interface {name}"))
    }

    pub fn delete_link(&self, name: &str) -> Res<()> {
        self.one(libc::RTM_DELLINK, 0, &ifinfo(0, 0), |a| {
            a.text(libc::IFLA_IFNAME, name)
        })
        .ctx(format_args!("delete interface {name}"))
    }

    pub fn set_up(&self, index: u32) -> Res<()> {
        self.one(
            libc::RTM_NEWLINK,
            0,
            &ifinfo(index, libc::IFF_UP as u32),
            |_| {},
        )
        .ctx("bring interface up")
    }

    pub fn add_address(&self, index: u32, a: IpAddr, prefix: u8) -> Res<()> {
        let (family, raw) = raw(a);
        // Nobody else can own an address on a point-to-point link, so skip duplicate detection.
        let nodad = if a.is_ipv6() {
            libc::IFA_F_NODAD as u8
        } else {
            0
        };
        let mut head = vec![family, prefix, nodad, 0];
        head.extend(index.to_ne_bytes());
        self.one(libc::RTM_NEWADDR, CREATE, &head, |b| {
            b.put(libc::IFA_LOCAL, &raw);
            b.put(libc::IFA_ADDRESS, &raw);
        })
        .ctx(format_args!("assign {a}"))
    }

    /// Adds a route to `to`, or the default route of `via`'s family if `to` is `None`.
    pub fn add_route(&self, to: Option<IpAddr>, via: Option<IpAddr>, index: u32) -> Res<()> {
        let any = to
            .or(via)
            .ok_or("a route needs a destination or a gateway")?;
        let (family, _) = raw(any);
        let len = match to {
            None => 0,
            Some(IpAddr::V4(_)) => 32,
            Some(IpAddr::V6(_)) => 128,
        };
        let scope = if via.is_some() {
            libc::RT_SCOPE_UNIVERSE
        } else {
            libc::RT_SCOPE_LINK
        };
        // The gateway is reachable on this link although no prefix covers it.
        const RTNH_F_ONLINK: u32 = 4; // linux/rtnetlink.h; libc does not export it
        let flags = if via.is_some() { RTNH_F_ONLINK } else { 0 };
        let mut head = vec![
            family,
            len,
            0,
            0,
            libc::RT_TABLE_MAIN,
            libc::RTPROT_STATIC,
            scope,
            libc::RTN_UNICAST,
        ];
        head.extend(flags.to_ne_bytes());
        self.one(libc::RTM_NEWROUTE, CREATE, &head, |a| {
            if let Some(d) = to {
                a.put(libc::RTA_DST, &raw(d).1);
            }
            if let Some(g) = via {
                a.put(libc::RTA_GATEWAY, &raw(g).1);
            }
            a.native(libc::RTA_OIF, index);
        })
        .ctx(format_args!("add route for {any}"))
    }

    /// Forgets tracked connections that `address` originated, before the address is reused.
    pub fn forget_flows(&self, address: IpAddr) -> Res<()> {
        const GET: u16 = (libc::NFNL_SUBSYS_CTNETLINK as u16) << 8 | 1;
        const DELETE: u16 = (libc::NFNL_SUBSYS_CTNETLINK as u16) << 8 | 2;
        const TUPLE_ORIG: u16 = 1;
        const TUPLE_IP: u16 = 1;
        let (family, want) = raw(address);
        // Source address attribute: CTA_IP_V4_SRC or CTA_IP_V6_SRC.
        let source: u16 = if address.is_ipv4() { 1 } else { 3 };
        let head = [family, 0, 0, 0];
        let mut dump = Batch::new();
        dump.message(GET, DUMP, &head, |_| {});
        rustix::net::send(&self.0, &dump.buf, SendFlags::empty()).ctx("list connections")?;
        let mut found: Vec<Vec<u8>> = Vec::new();
        let mut done = false;
        while !done {
            self.receive(|kind, _, body| {
                if kind == libc::NLMSG_DONE as u16 || kind == libc::NLMSG_ERROR as u16 {
                    done = true;
                    return;
                }
                let tuple = body.get(4..).and_then(|b| attribute(b, TUPLE_ORIG));
                let ip = tuple
                    .and_then(|t| attribute(t, TUPLE_IP))
                    .and_then(|i| attribute(i, source));
                if let (Some(t), true) = (tuple, ip == Some(&want[..])) {
                    found.push(t.to_vec());
                }
            })
            .ctx("list connections")?;
        }
        for t in found {
            match self.one(DELETE, 0, &head, |a| a.put(TUPLE_ORIG | NESTED, &t)) {
                // It may expire in the meantime.
                Err(e) if e.raw_os_error() != Some(libc::ENOENT) => {
                    return Err(e).ctx("delete connection");
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Finds the payload of one attribute.
fn attribute(mut b: &[u8], kind: u16) -> Option<&[u8]> {
    while b.len() >= 4 {
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        if u16::from_ne_bytes([b[2], b[3]]) & 0x3fff == kind {
            return b.get(4..len);
        }
        b = b.get(len.max(4).next_multiple_of(4)..)?;
    }
    None
}

fn ifinfo(index: u32, up: u32) -> [u8; 16] {
    let mut h = [0; 16];
    h[4..8].copy_from_slice(&index.to_ne_bytes());
    h[8..12].copy_from_slice(&up.to_ne_bytes());
    h[12..].copy_from_slice(&up.to_ne_bytes());
    h
}

fn raw(a: IpAddr) -> (u8, Vec<u8>) {
    match a {
        IpAddr::V4(a) => (libc::AF_INET as u8, a.octets().to_vec()),
        IpAddr::V6(a) => (libc::AF_INET6 as u8, a.octets().to_vec()),
    }
}
