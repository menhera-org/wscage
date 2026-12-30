//! A small A and AAAA client for sockets that the manager bound beforehand. It runs in an
//! unprivileged one-shot process per lookup.

use crate::config::Network;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const A: u16 = 1;
const AAAA: u16 = 28;
const CNAME: u16 = 5;
/// Bounds the answers of one lookup.
const MAX_ADDRESSES: usize = 16;

/// Encodes a recursive query for an absolute name.
pub fn query(id: u16, name: &str, v6: bool) -> Vec<u8> {
    let mut q = Vec::with_capacity(name.len() + 18);
    q.extend(id.to_be_bytes());
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for l in name.split('.') {
        q.push(l.len() as u8);
        q.extend(l.as_bytes());
    }
    q.push(0);
    q.extend(if v6 { AAAA } else { A }.to_be_bytes());
    q.extend(1u16.to_be_bytes());
    q
}

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// Possibly empty.
    Addresses(Vec<IpAddr>),
    /// Ask again over TCP.
    Truncated,
    /// The server cannot help. Try another one.
    Failed,
}

struct Reader<'a> {
    msg: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.msg.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    /// Reads a possibly compressed name in lowercase wire format.
    fn name(&mut self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut resume = None;
        // Each pointer must go backwards, which rules out loops.
        let mut limit = self.at;
        loop {
            let len = self.take(1)?[0];
            match len {
                0 => break,
                1..=63 => {
                    out.push(len);
                    out.extend(self.take(len.into())?.iter().map(u8::to_ascii_lowercase));
                    if out.len() > 255 {
                        return None;
                    }
                }
                0xc0.. => {
                    let to = usize::from(len & 0x3f) << 8 | usize::from(self.take(1)?[0]);
                    if to >= limit {
                        return None;
                    }
                    limit = to;
                    resume.get_or_insert(self.at);
                    self.at = to;
                }
                _ => return None,
            }
        }
        if let Some(r) = resume {
            self.at = r;
        }
        Some(out)
    }
}

/// Parses the answer to `query`. `None` means that this message does not belong to it.
pub fn answer(query: &[u8], msg: &[u8]) -> Option<Answer> {
    let question = &query[12..];
    if msg.len() < 12 || msg[..2] != query[..2] || msg[2] & 0x80 == 0 || msg[4..6] != [0, 1] {
        return None;
    }
    // The echo must match in full. Servers may change the case only.
    let echo = msg.get(12..12 + question.len())?;
    if !echo.eq_ignore_ascii_case(question) {
        return None;
    }
    if msg[2] & 0x02 != 0 {
        return Some(Answer::Truncated);
    }
    match msg[3] & 0x0f {
        0 => {}
        3 => return Some(Answer::Addresses(vec![])),
        _ => return Some(Answer::Failed),
    }
    Some(records(question, msg).map_or(Answer::Failed, Answer::Addresses))
}

fn records(question: &[u8], msg: &[u8]) -> Option<Vec<IpAddr>> {
    let (name, rest) = question.split_at(question.len() - 4);
    let want = u16::from_be_bytes([rest[0], rest[1]]);
    // Names that belong to the question, extended by each CNAME in turn.
    let mut names: HashSet<Vec<u8>> = [name[..name.len() - 1].to_ascii_lowercase()].into();
    let mut r = Reader {
        msg,
        at: 12 + question.len(),
    };
    let mut out = Vec::new();
    for _ in 0..u16::from_be_bytes([msg[6], msg[7]]) {
        let owner = r.name()?;
        let (kind, class) = (r.u16()?, r.u16()?);
        r.take(4)?;
        let len = r.u16()?.into();
        let start = r.at;
        let data = r.take(len)?;
        if class != 1 || !names.contains(&owner) {
            continue;
        }
        match (kind, data.len()) {
            (CNAME, _) => {
                names.insert(Reader { msg, at: start }.name()?);
            }
            (A, 4) if want == A => out.push(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).into()),
            (AAAA, 16) if want == AAAA => {
                out.push(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).into())
            }
            _ => {}
        }
        if out.len() == MAX_ADDRESSES {
            break;
        }
    }
    Some(out)
}

/// The `nameserver` lines of a resolver file, without scoped addresses.
pub fn servers(resolv_conf: &str) -> Vec<IpAddr> {
    let line = |l: &str| {
        let mut w = l.split_whitespace();
        (w.next() == Some("nameserver"))
            .then(|| w.next()?.parse().ok())
            .flatten()
    };
    resolv_conf.lines().filter_map(line).take(3).collect()
}

/// The resolvers for terminals: the configured ones, or those of the host at this moment.
pub fn for_cages(n: &Network) -> Vec<IpAddr> {
    if !n.dns.is_empty() {
        return n.dns.clone();
    }
    // The second file has the upstream servers where the first names the stub of systemd-resolved.
    ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .map(|text| reachable(&text, n))
        .find(|l| !l.is_empty())
        .unwrap_or_default()
}

/// The servers of a resolver file that a cage with addresses from these pools can reach.
fn reachable(resolv_conf: &str, n: &Network) -> Vec<IpAddr> {
    let usable = |a: &IpAddr| {
        !a.is_loopback()
            && !a.is_unspecified()
            && match a {
                IpAddr::V4(_) => n.ipv4_pool.is_some(),
                IpAddr::V6(a) => n.ipv6_pool.is_some() && !a.is_unicast_link_local(),
            }
    };
    servers(resolv_conf).into_iter().filter(usable).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cages_get_only_reachable_resolvers() {
        let text = "nameserver 127.0.0.53\nnameserver 192.0.2.53\nnameserver 2001:db8::53\n";
        let mut n = Network {
            ipv4_pool: Some("10.9.0.0/24".parse().unwrap()),
            ..Network::default()
        };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(reachable(text, &n), [ip("192.0.2.53")]);
        n.ipv6_pool = Some("fd00:9::/64".parse().unwrap());
        assert_eq!(reachable(text, &n), [ip("192.0.2.53"), ip("2001:db8::53")]);
        assert!(reachable("nameserver 127.0.0.53\nnameserver fe80::1\n", &n).is_empty());
        n.dns = vec![ip("192.0.2.1")];
        assert_eq!(for_cages(&n), n.dns);
    }

    fn reply(q: &[u8], flags: [u8; 2], records: &[(&[u8], u16, &[u8])]) -> Vec<u8> {
        let mut m = q.to_vec();
        m[2..4].copy_from_slice(&flags);
        m[7] = records.len() as u8;
        for (owner, kind, data) in records {
            m.extend(*owner);
            m.extend(kind.to_be_bytes());
            m.extend([0, 1, 0, 0, 0, 60]);
            m.extend((data.len() as u16).to_be_bytes());
            m.extend(*data);
        }
        m
    }

    #[test]
    fn follows_aliases_only() {
        let q = query(7, "a.example", false);
        let me: &[u8] = &[0xc0, 12];
        let alias = b"\x01b\xc0\x0e"; // b.example, compressed
        let m = reply(
            &q,
            [0x81, 0x80],
            &[
                (me, CNAME, alias),
                (alias, A, &[192, 0, 2, 1]),
                (b"\x04evil\0", A, &[192, 0, 2, 66]),
                (me, AAAA, &[0; 16]),
            ],
        );
        assert_eq!(
            answer(&q, &m),
            Some(Answer::Addresses(vec!["192.0.2.1".parse().unwrap()]))
        );
        assert_eq!(answer(&query(8, "a.example", false), &m), None);
        assert_eq!(answer(&query(7, "c.example", false), &m), None);
        assert_eq!(
            answer(&q, &reply(&q, [0x83, 0x80], &[])),
            Some(Answer::Truncated)
        );
        assert_eq!(
            answer(&q, &reply(&q, [0x81, 0x83], &[])),
            Some(Answer::Addresses(vec![]))
        );
        assert_eq!(
            answer(&q, &reply(&q, [0x81, 0x82], &[])),
            Some(Answer::Failed)
        );
        // A name that points at itself, and records that end early.
        assert_eq!(
            answer(
                &q,
                &reply(&q, [0x81, 0x80], &[(&[0xc0, 27], A, &[1, 1, 1, 1])])
            ),
            Some(Answer::Failed)
        );
        for cut in 12..m.len() {
            answer(&q, &m[..cut]);
        }
    }

    #[test]
    fn reads_resolver_files() {
        let t = "# x\nnameserver 192.0.2.53\nsearch a\n nameserver fe80::1%eth0\nnameserver 2001:db8::53\n";
        assert_eq!(
            servers(t),
            [
                "192.0.2.53".parse::<IpAddr>().unwrap(),
                "2001:db8::53".parse().unwrap()
            ]
        );
    }
}
