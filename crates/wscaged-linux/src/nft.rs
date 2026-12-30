//! Per-session packet policy. Each session owns one nftables table, so that a policy is replaced
//! or removed in one transaction and never touches the site's rules.

use crate::netlink::{Attrs, Batch, Netlink};
use crate::{Context as _, Res};
use std::net::IpAddr;

const ACK: u16 = libc::NLM_F_ACK as u16;
const CREATE: u16 = libc::NLM_F_CREATE as u16;
const APPEND: u16 = libc::NLM_F_APPEND as u16;
const SUBSYSTEM: u16 = (libc::NFNL_SUBSYS_NFTABLES as u16) << 8;
const INET: [u8; 4] = [1, 0, 0, 0]; // struct nfgenmsg with NFPROTO_INET

/// An address prefix without host bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Prefix {
    pub address: IpAddr,
    pub len: u8,
}

impl Prefix {
    fn mask(&self) -> Vec<u8> {
        let bytes = if self.address.is_ipv4() { 4 } else { 16 };
        (0..bytes)
            .map(|i| match i32::from(self.len) - 8 * i {
                8.. => 0xff,
                n @ 1..8 => !(0xffu8 >> n),
                _ => 0,
            })
            .collect()
    }

    /// Whether `a`, already reduced from an IPv4-mapped form, is covered.
    pub fn contains(&self, a: IpAddr) -> bool {
        let (a, p) = (octets(a), octets(self.address));
        a.len() == p.len()
            && self
                .mask()
                .iter()
                .zip(a.iter().zip(&p))
                .all(|(m, (a, p))| a & m == *p)
    }

    /// Whether the address part has bits outside the prefix.
    pub fn has_host_bits(&self) -> bool {
        !self.contains(self.address)
    }
}

impl std::str::FromStr for Prefix {
    type Err = String;
    fn from_str(s: &str) -> Res<Self> {
        let bad = || format!("invalid address prefix {s:?}");
        let (a, l) = s.split_once('/').ok_or_else(bad)?;
        let address: IpAddr = a.parse().map_err(|_| bad())?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        let digits = !l.is_empty()
            && l.bytes().all(|b| b.is_ascii_digit())
            && (l == "0" || !l.starts_with('0'));
        let len = l
            .parse()
            .ok()
            .filter(|l| digits && *l <= max)
            .ok_or_else(bad)?;
        let p = Prefix { address, len };
        if p.has_host_bits() {
            return Err(format!("address prefix {s:?} has host bits set"));
        }
        if matches!(address, IpAddr::V6(a) if a.to_ipv4_mapped().is_some()) {
            return Err(format!("write {s:?} as an IPv4 prefix"));
        }
        Ok(p)
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.address, self.len)
    }
}

fn octets(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

#[derive(Clone, Copy)]
enum Verdict {
    Accept,
    Drop,
    Jump(&'static str),
    Return,
}

const EQ: u32 = 0;
const NEQ: u32 = 1;

/// Expressions of one rule. A comparison that fails ends the rule without a verdict.
type Expr = Box<dyn Fn(&mut Attrs<'_>)>;
struct Rule(Vec<Expr>);

impl Rule {
    fn new() -> Self {
        Rule(Vec::new())
    }

    fn expr(mut self, name: &'static str, data: impl Fn(&mut Attrs<'_>) + 'static) -> Self {
        self.0.push(Box::new(move |a| {
            a.nest(1, |a| {
                a.text(1, name);
                a.nest(2, &data);
            });
        }));
        self
    }

    fn meta(self, key: u32) -> Self {
        self.expr("meta", move |a| {
            a.big(1, 1);
            a.big(2, key);
        })
    }

    fn payload(self, base: u32, offset: u32, len: u32) -> Self {
        self.expr("payload", move |a| {
            a.big(1, 1);
            a.big(2, base);
            a.big(3, offset);
            a.big(4, len);
        })
    }

    fn cmp(self, op: u32, value: Vec<u8>) -> Self {
        self.expr("cmp", move |a| {
            a.big(1, 1);
            a.big(2, op);
            a.nest(3, |a| a.put(1, &value));
        })
    }

    fn mask(self, mask: Vec<u8>) -> Self {
        self.expr("bitwise", move |a| {
            a.big(1, 1);
            a.big(2, 1);
            a.big(3, mask.len() as u32);
            a.nest(4, |a| a.put(1, &mask));
            a.nest(5, |a| a.put(1, &vec![0; mask.len()]));
        })
    }

    fn verdict(self, v: Verdict) -> Self {
        self.expr("immediate", move |a| {
            a.big(1, 0);
            a.nest(2, |a| {
                a.nest(2, |a| {
                    let code: i32 = match v {
                        Verdict::Drop => 0,
                        Verdict::Accept => 1,
                        Verdict::Jump(_) => -3,
                        Verdict::Return => -5,
                    };
                    a.big(1, code as u32);
                    if let Verdict::Jump(chain) = v {
                        a.text(2, chain);
                    }
                });
            });
        })
    }

    /// Matches the input (6) or output (7) interface name.
    fn interface(self, key: u32, op: u32, name: &str) -> Self {
        let mut v = name.as_bytes().to_vec();
        v.resize(16, 0);
        self.meta(key).cmp(op, v)
    }

    fn family(self, a: IpAddr) -> Self {
        let f = if a.is_ipv4() {
            libc::NFPROTO_IPV4
        } else {
            libc::NFPROTO_IPV6
        };
        self.meta(15).cmp(EQ, vec![f as u8])
    }

    /// Matches a source or destination prefix, or everything outside it.
    fn address(self, source: bool, op: u32, p: &Prefix) -> Self {
        let r = self.family(p.address);
        if p.len == 0 && op == EQ {
            return r;
        }
        let (offset, len) = match (p.address, source) {
            (IpAddr::V4(_), true) => (12, 4),
            (IpAddr::V4(_), false) => (16, 4),
            (IpAddr::V6(_), true) => (8, 16),
            (IpAddr::V6(_), false) => (24, 16),
        };
        r.payload(1, offset, len)
            .mask(p.mask())
            .cmp(op, octets(p.address))
    }

    /// Neighbor solicitation (135) or advertisement (136).
    fn neighbor(self, kind: u8) -> Self {
        self.meta(16)
            .cmp(EQ, vec![libc::IPPROTO_ICMPV6 as u8])
            .payload(2, 0, 1)
            .cmp(EQ, vec![kind])
    }

    /// Matches packets of established connections and related errors.
    fn returning(self) -> Self {
        self.expr("ct", |a| {
            a.big(1, 1);
            a.big(2, 0);
        })
        .mask((2u32 | 4).to_ne_bytes().to_vec())
        .cmp(NEQ, vec![0; 4])
    }
}

struct Table {
    name: String,
    batch: Batch,
}

impl Table {
    /// Starts a transaction that replaces the table if it exists.
    fn replace(name: &str) -> Self {
        let mut t = Table {
            name: name.into(),
            batch: Batch::new(),
        };
        t.batch.message(0x10, 0, &batch_head(), |_| {});
        // Creating it first makes the deletion succeed in either case.
        for (op, flags) in [(0, CREATE), (2, 0), (0, CREATE)] {
            t.batch
                .message(SUBSYSTEM | op, flags | ACK, &INET, |a| a.text(1, name));
        }
        t
    }

    fn chain(&mut self, name: &str, hook: Option<(u32, i32)>, rules: Vec<Rule>) {
        let table = &self.name;
        self.batch.message(SUBSYSTEM | 3, CREATE | ACK, &INET, |a| {
            a.text(1, table);
            a.text(3, name);
            if let Some((hook, priority)) = hook {
                a.nest(4, |a| {
                    a.big(1, hook);
                    a.big(2, priority as u32);
                });
                a.big(5, 1); // policy accept: other interfaces are not ours
                a.text(7, if hook == POSTROUTING { "nat" } else { "filter" });
            }
        });
        for r in rules {
            self.batch
                .message(SUBSYSTEM | 6, CREATE | APPEND | ACK, &INET, |a| {
                    a.text(1, table);
                    a.text(2, name);
                    a.nest(4, |a| r.0.iter().for_each(|e| e(a)));
                });
        }
    }

    fn commit(mut self, nl: &Netlink) -> Res<()> {
        self.batch.message(0x11, 0, &batch_head(), |_| {});
        nl.run(&self.batch)
            .ctx(format_args!("nftables table {}", self.name))
    }
}

fn batch_head() -> [u8; 4] {
    let id = (libc::NFNL_SUBSYS_NFTABLES as u16).to_be_bytes();
    [0, 0, id[0], id[1]]
}

const PREROUTING: u32 = 0;
const INPUT: u32 = 1;
const FORWARD: u32 = 2;
const OUTPUT: u32 = 3;
const POSTROUTING: u32 = 4;

/// Destination policy of a profile.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Acl {
    pub allow: Vec<Prefix>,
    pub deny: Vec<Prefix>,
    pub deny_host: bool,
}

impl Acl {
    /// The same decision that the packet rules make, except for `deny_host`.
    pub fn permits(&self, a: IpAddr) -> bool {
        let a = a.to_canonical();
        !self.deny.iter().any(|p| p.contains(a)) && self.allow.iter().any(|p| p.contains(a))
    }

    fn rules(&self) -> Vec<Rule> {
        let each = |list: &[Prefix], v: Verdict| -> Vec<Rule> {
            list.iter()
                .map(|p| Rule::new().address(false, EQ, p).verdict(v))
                .collect()
        };
        let mut r = each(&self.deny, Verdict::Drop);
        r.extend(each(&self.allow, Verdict::Accept));
        r.push(Rule::new().verdict(Verdict::Drop));
        r
    }
}

/// Installs or atomically replaces the policy of one cage's host-side interface.
pub fn set_cage(
    nl: &Netlink,
    table: &str,
    interface: &str,
    addresses: &[IpAddr],
    acl: &Acl,
) -> Res<()> {
    use Verdict::{Accept, Drop, Jump, Return};
    let ours = |key| Rule::new().interface(key, EQ, interface);
    let others = |key| Rule::new().interface(key, NEQ, interface).verdict(Accept);
    let neighbor = || [135, 136].map(|k| Rule::new().neighbor(k).verdict(Accept));
    let (iif, oif) = (6, 7);

    let mut t = Table::replace(table);
    // Evaluated before and after destination translation, and for every packet of a flow, so that
    // a tightened policy also stops established connections.
    t.chain("acl", None, acl.rules());
    let sources = addresses.iter().map(|a| {
        let len = if a.is_ipv4() { 32 } else { 128 };
        Rule::new()
            .address(true, EQ, &Prefix { address: *a, len })
            .verdict(Return)
    });
    t.chain(
        "source",
        None,
        sources.chain([Rule::new().verdict(Drop)]).collect(),
    );
    let mut pre = vec![others(iif)];
    pre.extend(neighbor());
    pre.push(Rule::new().verdict(Jump("source")));
    pre.push(Rule::new().verdict(Jump("acl")));
    t.chain("prerouting", Some((PREROUTING, -310)), pre);

    let mut input = vec![others(iif)];
    input.extend(neighbor());
    input.push(Rule::new().verdict(if acl.deny_host { Drop } else { Jump("acl") }));
    t.chain("input", Some((INPUT, -10)), input);

    let to_cage = || {
        [
            ours(oif).returning().verdict(Accept),
            ours(oif).verdict(Drop),
        ]
    };
    let mut forward: Vec<Rule> = to_cage().into();
    // Traffic between two cages passes both tables, and the receiving one refuses new flows.
    forward.push(ours(iif).verdict(Jump("acl")));
    t.chain("forward", Some((FORWARD, -10)), forward);

    let mut output = vec![others(oif)];
    output.extend(neighbor());
    output.extend(to_cage());
    t.chain("output", Some((OUTPUT, -10)), output);
    t.commit(nl)
}

/// Limits sockets created by `uid` to one TCP destination in the current namespace.
pub fn set_dial(nl: &Netlink, table: &str, uid: u32, to: IpAddr, port: u16) -> Res<()> {
    let user = || Rule::new().meta(10).cmp(EQ, uid.to_ne_bytes().to_vec());
    let host = Prefix {
        address: to,
        len: if to.is_ipv4() { 32 } else { 128 },
    };
    let allow = user()
        .address(false, EQ, &host)
        .meta(16)
        .cmp(EQ, vec![libc::IPPROTO_TCP as u8])
        .payload(2, 2, 2)
        .cmp(EQ, port.to_be_bytes().to_vec())
        .verdict(Verdict::Accept);
    let mut t = Table::replace(table);
    t.chain(
        "output",
        Some((OUTPUT, -10)),
        vec![allow, user().verdict(Verdict::Drop)],
    );
    t.commit(nl)
}

/// Gives connections from `pool` the address of the interface through which they leave.
pub fn set_nat(nl: &Netlink, table: &str, pool: &Prefix) -> Res<()> {
    let rule = Rule::new().address(true, EQ, pool).expr("masq", |_| {});
    let mut t = Table::replace(table);
    t.chain("postrouting", Some((POSTROUTING, 100)), vec![rule]);
    t.commit(nl)
}

/// Removes a table. It is not an error if the table does not exist.
pub fn remove(nl: &Netlink, table: &str) -> Res<()> {
    let mut t = Table {
        name: table.into(),
        batch: Batch::new(),
    };
    t.batch.message(0x10, 0, &batch_head(), |_| {});
    for (op, flags) in [(0, CREATE), (2, 0)] {
        t.batch
            .message(SUBSYSTEM | op, flags | ACK, &INET, |a| a.text(1, table));
    }
    t.commit(nl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        let p = |s: &str| s.parse::<Prefix>();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(p("10.0.0.0/8").unwrap().contains(ip("10.255.0.1")));
        assert!(!p("10.0.0.0/8").unwrap().contains(ip("11.0.0.1")));
        assert!(p("100.64.0.0/10").unwrap().contains(ip("100.127.255.255")));
        assert!(!p("100.64.0.0/10").unwrap().contains(ip("100.128.0.0")));
        assert!(p("0.0.0.0/0").unwrap().contains(ip("1.2.3.4")));
        assert!(!p("::/0").unwrap().contains(ip("1.2.3.4")));
        assert!(p("fe80::/10").unwrap().contains(ip("febf::1")));
        for bad in [
            "10.0.0.1/8",
            "10.0.0.0/33",
            "10.0.0.0",
            "::/129",
            "10.0.0.0/08",
            "10/8",
            "::ffff:0:0/96",
            "/8",
            "a/8",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn deny_wins() {
        let list = |l: &[&str]| l.iter().map(|s| s.parse().unwrap()).collect();
        let acl = Acl {
            allow: list(&["0.0.0.0/0", "10.1.2.0/24"]),
            deny: list(&["10.0.0.0/8"]),
            deny_host: false,
        };
        assert!(acl.permits("192.0.2.1".parse().unwrap()));
        assert!(!acl.permits("10.1.2.3".parse().unwrap()));
        assert!(!acl.permits("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!acl.permits("2001:db8::1".parse().unwrap()));
        assert!(!Acl::default().permits("192.0.2.1".parse().unwrap()));
    }
}
