//! Outbound connections: a resolver, a connector per attempt and a relay per stream. All of them
//! are unprivileged processes that receive prepared sockets. The manager never dials.

use crate::config::Endpoint;
use crate::dns::{self, Answer};
use crate::proto::{RELAY_DATA, RELAY_FIN};
use crate::role::{self, Id};
use rustix::event::{PollFd, PollFlags};
use rustix::net::{RecvFlags, SendFlags, Shutdown, SocketType, sockopt};
use serde::{Deserialize, Serialize};
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsFd as _, OwnedFd};
use std::time::{Duration, Instant};
use wscage_protocol::MAX_DATA;
use wscaged_linux::netlink::Netlink;
use wscaged_linux::seccomp::Role;
use wscaged_linux::sock::{self, Kind, Local};
use wscaged_linux::{Context as _, Res, ipc, nft, ns, process};

/// An egress with its pinned network namespace.
pub struct Egress {
    pub endpoint: Endpoint,
    pub netns: Option<OwnedFd>,
}

impl Egress {
    pub fn open(endpoint: &Endpoint) -> Res<Egress> {
        let netns = endpoint.netns.as_deref().map(ns::named_net).transpose()?;
        Ok(Egress {
            endpoint: endpoint.clone(),
            netns,
        })
    }

    fn enter(&self) -> Res<()> {
        self.netns.as_ref().map_or(Ok(()), ns::enter_net)
    }

    /// Fails if the namespace, device or source address is unusable.
    pub fn probe(&self) -> Res<()> {
        process::isolated(|| {
            self.enter()?;
            self.endpoint.local.bind(Kind::Stream, 0)?;
            Ok(((), vec![]))
        })
        .map(|_| ())
    }

    /// Prepares one UDP and one TCP socket per resolver address.
    pub fn resolver_sockets(&self) -> Res<(Vec<IpAddr>, Vec<OwnedFd>)> {
        let system = "/etc/resolv.conf".to_string();
        let own = self
            .endpoint
            .netns
            .as_ref()
            .map(|n| format!("/etc/netns/{n}/resolv.conf"));
        let text = own.and_then(|p| std::fs::read_to_string(p).ok());
        let text = match text {
            Some(t) => t,
            None => std::fs::read_to_string(&system).ctx(system)?,
        };
        let local = &self.endpoint.local;
        let servers: Vec<IpAddr> = dns::servers(&text)
            .into_iter()
            .filter(|a| local.can_reach(*a))
            .collect();
        if servers.is_empty() {
            return Err(format!(
                "egress.{}: no usable resolver address",
                self.endpoint.name
            ));
        }
        process::isolated(|| {
            self.enter()?;
            let mut fds = Vec::new();
            for _ in &servers {
                fds.push(local.bind(Kind::Datagram, 0)?);
                fds.push(local.bind(Kind::Stream, 0)?);
            }
            Ok((servers, fds))
        })
    }

    /// Restricts `uid` to one destination and creates its socket. `None` if the destination is
    /// an address of the egress namespace and `deny_host` is set.
    pub fn prepare(
        &self,
        table: &str,
        uid: u32,
        to: SocketAddr,
        deny_host: bool,
    ) -> Res<Option<OwnedFd>> {
        let (_, mut fds) = process::isolated(|| {
            self.enter()?;
            if deny_host && is_local(to.ip())? {
                return Ok(((), vec![]));
            }
            nft::set_dial(&Netlink::netfilter()?, table, uid, to.ip(), to.port())?;
            wscaged_linux::privilege::set_socket_owner(uid)?;
            Ok(((), vec![self.endpoint.local.bind(Kind::Stream, 0)?]))
        })?;
        Ok(fds.pop())
    }

    /// Removes the restriction again.
    pub fn release(&self, table: &str) -> Res<()> {
        process::isolated(|| {
            self.enter()?;
            nft::remove(&Netlink::netfilter()?, table)?;
            Ok(((), vec![]))
        })
        .map(|_| ())
    }
}

/// Whether `a` reaches this machine in the current network namespace.
pub fn is_local(a: IpAddr) -> Res<bool> {
    Ok(a.is_loopback() || a.is_unspecified() || ns::local_addresses()?.contains(&a))
}

fn report<T: Serialize>(to: &OwnedFd, r: Res<T>, fds: &[&OwnedFd]) -> u8 {
    let ok = r.is_ok();
    let fds: Vec<_> = fds.iter().map(|f| f.as_fd()).collect();
    (ipc::send(to, &r, &fds, true).is_err() || !ok).into()
}

/// Child: resolves one name and reports `Res<Vec<IpAddr>>`.
pub fn resolver(
    id: Id,
    ctl: &OwnedFd,
    name: &str,
    local: &Local,
    servers: &[IpAddr],
    socks: Vec<OwnedFd>,
) -> u8 {
    let mut keep: Vec<&OwnedFd> = socks.iter().collect();
    keep.push(ctl);
    if let Err(e) = role::enter(id, Role::Dialer, &keep) {
        return report::<Vec<IpAddr>>(ctl, Err(e), &[]);
    }
    let mut socks = socks.into_iter();
    let mut servers: Vec<_> = servers
        .iter()
        .filter_map(|a| {
            let to = sock::dial_address(local, *a, 53);
            Some((
                to,
                UdpSocket::from(socks.next()?),
                Some(TcpStream::from(socks.next()?)),
            ))
        })
        .collect();
    let mut last = "no resolver answered".to_string();
    for _round in 0..2 {
        for (to, udp, tcp) in &mut servers {
            match ask(name, *to, udp, tcp) {
                Ok(list) => return report(ctl, Ok(list), &[]),
                Err(e) => last = e,
            }
        }
    }
    report::<Vec<IpAddr>>(ctl, Err(last), &[])
}

fn ask(
    name: &str,
    to: SocketAddr,
    udp: &UdpSocket,
    tcp: &mut Option<TcpStream>,
) -> Res<Vec<IpAddr>> {
    let id = u32::from_ne_bytes(wscage_protocol::random::<4>());
    let queries = [
        dns::query(id as u16, name, true),
        dns::query((id >> 16) as u16, name, false),
    ];
    let mut got: [Option<Answer>; 2] = [None, None];
    udp.connect(to).ctx("resolver")?;
    for q in &queries {
        udp.send(q).ctx("resolver")?;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut buf = [0u8; 4096];
    while got.iter().any(Option::is_none) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("resolver timed out".into());
        }
        udp.set_read_timeout(Some(left)).ctx("resolver")?;
        let n = match udp.recv(&mut buf) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            r => r.ctx("resolver")?,
        };
        for (q, slot) in queries.iter().zip(&mut got) {
            if let Some(a) = dns::answer(q, &buf[..n]) {
                slot.get_or_insert(a);
            }
        }
    }
    if got.contains(&Some(Answer::Truncated)) {
        let mut s = tcp.take().ok_or("truncated answer")?;
        sockopt::set_socket_timeout(&s, sockopt::Timeout::Send, Some(Duration::from_secs(3)))
            .ctx("resolver")?;
        s.set_read_timeout(Some(Duration::from_secs(3)))
            .ctx("resolver")?;
        rustix::net::connect(&s, &to).ctx("resolver over TCP")?;
        for (q, slot) in queries.iter().zip(&mut got) {
            s.write_all(&[&(q.len() as u16).to_be_bytes(), &q[..]].concat())
                .ctx("resolver over TCP")?;
            let mut len = [0; 2];
            s.read_exact(&mut len).ctx("resolver over TCP")?;
            let mut msg = vec![0; u16::from_be_bytes(len).into()];
            s.read_exact(&mut msg).ctx("resolver over TCP")?;
            *slot = dns::answer(q, &msg);
        }
    }
    let [Some(Answer::Addresses(v6)), Some(Answer::Addresses(v4))] = got else {
        return Err("the resolver reported a failure".into());
    };
    // Alternate between the families, so that one broken family costs one attempt at most.
    let (mut v6, mut v4) = (v6.into_iter(), v4.into_iter());
    let mut out = Vec::new();
    loop {
        let pair = [v6.next(), v4.next()];
        if pair == [None, None] {
            return Ok(out);
        }
        out.extend(pair.into_iter().flatten().map(|a| a.to_canonical()));
    }
}

/// What a connector reports along with the connected socket.
#[derive(Serialize, Deserialize, Debug)]
pub struct Connected {
    pub peer: SocketAddr,
}

/// Child: connects one prepared socket to one address and reports `Res<Connected>`.
pub fn connector(
    id: Id,
    ctl: &OwnedFd,
    source: &OwnedFd,
    local: &Local,
    to: SocketAddr,
    limit: Duration,
) -> u8 {
    let dial = || -> Res<Connected> {
        role::enter(id, Role::Dialer, &[ctl, source])?;
        sockopt::set_socket_timeout(source, sockopt::Timeout::Send, Some(limit)).ctx("connect")?;
        let addr = sock::dial_address(local, to.ip(), to.port());
        rustix::net::connect(source, &addr).ctx("connect")?;
        sockopt::set_socket_timeout(source, sockopt::Timeout::Send, None).ctx("connect")?;
        let peer = sock::peer(source)?;
        if peer != to || sockopt::socket_type(source).ctx("connect")? != SocketType::STREAM {
            return Err("connected to an unexpected peer".into());
        }
        Ok(Connected { peer })
    };
    match dial() {
        Ok(c) => report(ctl, Ok(c), &[source]),
        Err(e) => report::<Connected>(ctl, Err(e), &[]),
    }
}

/// Child: copies bytes between a connected socket and the worker's packet channel.
pub fn relay(id: Id, ctl: &OwnedFd, tcp: &OwnedFd, data: &OwnedFd) -> u8 {
    let ready = role::enter(id, Role::Sealed, &[ctl, tcp, data]);
    if report(ctl, ready, &[]) != 0 {
        return 1;
    }
    copy(ctl, tcp, data).is_err().into()
}

/// Ends without error only after both directions finished.
fn copy(ctl: &OwnedFd, tcp: &OwnedFd, data: &OwnedFd) -> io::Result<()> {
    rustix::io::ioctl_fionbio(tcp, true)?;
    // Best effort: interactive protocols dominate.
    let _ = sockopt::set_tcp_nodelay(tcp, true);
    let mut to_worker: Vec<u8> = Vec::new();
    let mut to_tcp: Vec<u8> = Vec::new();
    let mut sent = 0;
    let mut skip_tcp = false;
    let (mut reading_tcp, mut reading_worker) = (true, true);
    let mut buf = vec![0u8; MAX_DATA + 1];
    let retry = |e: &io::Error| {
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        )
    };
    while reading_tcp || reading_worker || !to_worker.is_empty() || sent < to_tcp.len() {
        let want = |on: bool, f| if on { f } else { PollFlags::empty() };
        let tcp_events = want(reading_tcp && to_worker.is_empty(), PollFlags::IN)
            | want(sent < to_tcp.len(), PollFlags::OUT);
        let data_events = want(reading_worker && sent == to_tcp.len(), PollFlags::IN)
            | want(!to_worker.is_empty(), PollFlags::OUT);
        // A dead socket reports its state without being asked. Ignore it while nothing can be done.
        let mut fds = [
            PollFd::new(data, data_events),
            PollFd::new(ctl, PollFlags::IN),
            PollFd::new(tcp, tcp_events),
        ];
        let watched = if skip_tcp && tcp_events.is_empty() {
            2
        } else {
            3
        };
        match rustix::event::poll(&mut fds[..watched], None) {
            Err(rustix::io::Errno::INTR) => continue,
            r => r?,
        };
        let [d, c, t] = [0, 1, 2].map(|i| fds[i].revents());
        let gone = PollFlags::HUP | PollFlags::ERR;
        if !c.is_empty() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        skip_tcp = t.intersects(gone) && tcp_events.is_empty();
        if skip_tcp && !reading_tcp && (reading_worker || sent < to_tcp.len()) {
            return Err(io::ErrorKind::ConnectionReset.into());
        }
        // A closed worker channel ends the stream, even while the target is slow.
        if d.intersects(gone) && !d.contains(PollFlags::IN) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if !to_worker.is_empty() && d.contains(PollFlags::OUT) {
            match ipc::send_raw(data, &to_worker, &[], false) {
                Ok(()) => to_worker.clear(),
                Err(e) if retry(&e) => {}
                Err(e) => return Err(e),
            }
        }
        if reading_tcp && to_worker.is_empty() && t.intersects(PollFlags::IN | gone) {
            match rustix::net::recv(tcp, &mut buf[1..], RecvFlags::empty()).map_err(io::Error::from)
            {
                Ok((_, 0)) => {
                    reading_tcp = false;
                    to_worker.push(RELAY_FIN);
                }
                Ok((_, n)) => {
                    buf[0] = RELAY_DATA;
                    to_worker.extend(&buf[..=n]);
                }
                Err(e) if retry(&e) => {}
                Err(e) => return Err(e),
            }
        }
        if sent < to_tcp.len() && t.intersects(PollFlags::OUT | gone) {
            match rustix::net::send(tcp, &to_tcp[sent..], SendFlags::NOSIGNAL)
                .map_err(io::Error::from)
            {
                Ok(n) => sent += n,
                Err(e) if retry(&e) => {}
                Err(e) => return Err(e),
            }
        }
        if reading_worker && sent == to_tcp.len() && d.contains(PollFlags::IN) {
            match ipc::recv_raw(data, &mut buf, false) {
                Ok((n, _)) if n > 1 && buf[0] == RELAY_DATA => {
                    to_tcp.clear();
                    to_tcp.extend(&buf[1..n]);
                    sent = 0;
                }
                Ok((1, _)) if buf[0] == RELAY_FIN => {
                    reading_worker = false;
                    rustix::net::shutdown(tcp, Shutdown::Write)?;
                }
                Ok(_) => return Err(io::ErrorKind::BrokenPipe.into()),
                Err(e) if retry(&e) => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn half_close_keeps_the_other_direction() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let near = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut far, _) = l.accept().unwrap();
        let (worker, relay_end) = ipc::pair().unwrap();
        let (_ctl, relay_ctl) = ipc::pair().unwrap();
        let t = std::thread::spawn(move || copy(&relay_ctl, &near.into(), &relay_end));
        ipc::send_raw(&worker, b"\0request", &[], true).unwrap();
        ipc::send_raw(&worker, &[RELAY_FIN], &[], true).unwrap();
        let mut got = String::new();
        far.read_to_string(&mut got).unwrap();
        assert_eq!(got, "request");
        let sender = std::thread::spawn(move || far.write_all(&vec![7; 1 << 20]));
        let (mut total, mut buf) = (0, vec![0; MAX_DATA + 1]);
        loop {
            let (n, _) = ipc::recv_raw(&worker, &mut buf, true).unwrap();
            if buf[0] == RELAY_FIN {
                break;
            }
            total += n - 1;
        }
        assert_eq!(total, 1 << 20);
        sender.join().unwrap().unwrap();
        t.join().unwrap().unwrap();
    }

    #[test]
    fn a_lost_worker_aborts() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let near = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (_far, _) = l.accept().unwrap();
        let (worker, relay_end) = ipc::pair().unwrap();
        let (_ctl, relay_ctl) = ipc::pair().unwrap();
        drop(worker);
        assert!(copy(&relay_ctl, &near.into(), &relay_end).is_err());
    }
}
