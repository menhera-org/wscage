//! Sockets that are bound to an address and device before they reach an unprivileged process.

use crate::{Context as _, Res, cvt};
use rustix::net::{AddressFamily, SocketFlags, SocketType, sockopt};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd as _, OwnedFd};

/// Local side of an endpoint, already resolved to an explicit address.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Local {
    pub address: IpAddr,
    pub device: Option<String>,
    pub v6_only: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Stream,
    Datagram,
}

impl Local {
    /// Whether this source can reach the family of `to`.
    pub fn can_reach(&self, to: IpAddr) -> bool {
        match self.address {
            IpAddr::V4(_) => to.is_ipv4(),
            IpAddr::V6(a) if a.is_unspecified() => to.is_ipv6() || !self.v6_only,
            IpAddr::V6(_) => to.is_ipv6(),
        }
    }

    /// Creates and binds one socket in the current network namespace.
    pub fn bind(&self, kind: Kind, port: u16) -> Res<OwnedFd> {
        let family = if self.address.is_ipv4() {
            AddressFamily::INET
        } else {
            AddressFamily::INET6
        };
        let ty = match kind {
            Kind::Stream => SocketType::STREAM,
            Kind::Datagram => SocketType::DGRAM,
        };
        let fd = rustix::net::socket_with(family, ty, SocketFlags::CLOEXEC, None)
            .ctx("create socket")?;
        if family == AddressFamily::INET6 {
            // Only the wildcard can carry both families. The setting is explicit because the
            // system default is configurable.
            let only = self.v6_only || !self.address.is_unspecified();
            sockopt::set_ipv6_v6only(&fd, only).ctx("set IPV6_V6ONLY")?;
            if sockopt::ipv6_v6only(&fd).ctx("get IPV6_V6ONLY")? != only {
                return Err("IPV6_V6ONLY did not take effect".into());
            }
        }
        let mut scope = 0;
        if let Some(dev) = &self.device {
            scope = crate::ns::interface_index(dev)?;
            bind_to_device(&fd, dev).ctx(format_args!("bind to device {dev}"))?;
        }
        if kind == Kind::Stream && port != 0 {
            sockopt::set_socket_reuseaddr(&fd, true).ctx("set SO_REUSEADDR")?;
        }
        let addr = match self.address {
            IpAddr::V6(a) if a.is_unicast_link_local() => {
                SocketAddrV6::new(a, port, 0, scope).into()
            }
            a => SocketAddr::new(a, port),
        };
        rustix::net::bind(&fd, &addr).ctx(format_args!("bind {addr}"))?;
        Ok(fd)
    }
}

fn bind_to_device(fd: &OwnedFd, dev: &str) -> std::io::Result<()> {
    let set = |name: &[u8]| {
        // SAFETY: the option value is `name.len()` readable bytes.
        cvt(unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.len() as u32,
            )
        })
    };
    set(dev.as_bytes())?;
    let mut buf = [0u8; libc::IFNAMSIZ];
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: `buf` has `len` writable bytes.
    cvt(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            buf.as_mut_ptr().cast(),
            &raw mut len,
        )
    })?;
    if buf.split(|b| *b == 0).next() != Some(dev.as_bytes()) {
        return Err(std::io::Error::other("SO_BINDTODEVICE did not take effect"));
    }
    Ok(())
}

pub fn listen(fd: &OwnedFd) -> Res<()> {
    rustix::net::listen(fd, 256).ctx("listen")
}

/// The address to pass to `connect`: IPv4 becomes IPv4-mapped on an IPv6 socket.
pub fn dial_address(source: &Local, to: IpAddr, port: u16) -> SocketAddr {
    match (source.address, to) {
        (IpAddr::V6(_), IpAddr::V4(a)) => SocketAddr::new(a.to_ipv6_mapped().into(), port),
        _ => SocketAddr::new(to, port),
    }
}

/// The connected peer, with an IPv4-mapped address reduced to IPv4.
pub fn peer(fd: impl AsFd) -> Res<SocketAddr> {
    let a = rustix::net::getpeername(fd)
        .ctx("getpeername")?
        .ok_or("socket has no peer")?;
    let a = SocketAddr::try_from(a).ctx("peer address")?;
    Ok(SocketAddr::new(a.ip().to_canonical(), a.port()))
}

/// Unspecified address of the family that `like` belongs to.
pub fn unspecified(like: IpAddr) -> IpAddr {
    if like.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    }
}

/// UID of the process at the other end of a Unix socket.
pub fn peer_uid(fd: impl AsFd) -> Res<u32> {
    Ok(sockopt::socket_peercred(fd)
        .ctx("SO_PEERCRED")?
        .uid
        .as_raw())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(a: &str, v6_only: bool) -> Local {
        Local {
            address: a.parse().unwrap(),
            device: None,
            v6_only,
        }
    }

    #[test]
    fn ipv4_uses_a_mapped_address_on_a_dual_stack_socket() {
        let to: IpAddr = "192.0.2.10".parse().unwrap();
        assert_eq!(
            dial_address(&local("::", false), to, 22).to_string(),
            "[::ffff:192.0.2.10]:22"
        );
        assert_eq!(
            dial_address(&local("0.0.0.0", false), to, 22).to_string(),
            "192.0.2.10:22"
        );
        assert!(local("::", false).can_reach(to));
        assert!(!local("::", true).can_reach(to));
        assert!(!local("2001:db8::1", false).can_reach(to));
        assert!(!local("0.0.0.0", false).can_reach("::1".parse().unwrap()));

        let l = local("0.0.0.0", false).bind(Kind::Stream, 0).unwrap();
        listen(&l).unwrap();
        let port = SocketAddr::try_from(rustix::net::getsockname(&l).unwrap())
            .unwrap()
            .port();
        let source = local("::", false);
        let s = source.bind(Kind::Stream, 0).unwrap();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        rustix::net::connect(&s, &dial_address(&source, lo, port)).unwrap();
        assert_eq!(peer(&s).unwrap(), SocketAddr::new(lo, port));
    }

    #[test]
    fn a_missing_device_fails() {
        let l = Local {
            device: Some("no-such-dev".into()),
            ..local("::", false)
        };
        assert!(
            l.bind(Kind::Stream, 0)
                .unwrap_err()
                .contains("does not exist")
        );
    }
}
