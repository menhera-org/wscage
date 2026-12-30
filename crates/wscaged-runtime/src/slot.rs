//! Numbered leases. A slot stands for two UIDs, two GIDs, one address per family, one interface
//! name and two packet policy tables. A journal entry exists for as long as a slot is in use.

use crate::cgroup;
use crate::config::{Network, Runtime};
use crate::dial::Egress;
use crate::site::RUN_DIR;
use crate::trusted;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use wscaged_linux::netlink::Netlink;
use wscaged_linux::nft::{self, Acl};
use wscaged_linux::{Context as _, Res, ns};

/// The cage's gateway for IPv6, on every session interface.
const GATEWAY6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
const NAT_TABLE: &str = "wscaged_nat";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Entry {
    pub session: String,
    pub slot: u32,
    pub boot: String,
    pub cgroup: PathBuf,
    /// Whether the slot has a session interface.
    pub terminal: bool,
    /// Egress whose namespace may hold a destination rule.
    pub egress: Option<String>,
}

fn dir() -> PathBuf {
    Path::new(RUN_DIR).join("journal")
}

fn file(slot: u32) -> PathBuf {
    dir().join(format!("{slot}.json"))
}

pub fn boot_id() -> Res<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ctx("read boot ID")?
        .trim()
        .into())
}

impl Entry {
    pub fn save(&self) -> Res<()> {
        let text = serde_json::to_vec(self).ctx("journal entry")?;
        trusted::write(&file(self.slot), &text, 0o600, true).map(|_| ())
    }

    pub fn forget(&self) -> Res<()> {
        match std::fs::remove_file(file(self.slot)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("remove journal entry: {e}"))
            }
            _ => Ok(()),
        }
    }
}

/// Entries of an earlier manager. An unreadable one is an error, because its lease is unknown.
pub fn journal() -> Res<Vec<Entry>> {
    let Some(d) = trusted::open_dir(&dir(), trusted::Missing::Create)? else {
        return Ok(vec![]);
    };
    let mut out = Vec::new();
    for name in trusted::list(&d)? {
        let path = dir().join(&name);
        if name.to_string_lossy().starts_with('.') {
            // An interrupted write, which never took effect.
            std::fs::remove_file(&path).ctx("remove staged journal entry")?;
            continue;
        }
        let raw = trusted::read(&path, 65536, false)?.ok_or("journal entry vanished")?;
        out.push(
            serde_json::from_slice(&raw).ctx(format_args!("journal entry {}", path.display()))?,
        );
    }
    Ok(out)
}

pub fn interface(slot: u32) -> String {
    format!("wsc{slot}")
}

fn cage_table(slot: u32) -> String {
    format!("wscaged_cage_{slot}")
}

pub fn dial_table(slot: u32) -> String {
    format!("wscaged_dial_{slot}")
}

/// Outer UIDs of the setup identity and the shell.
pub fn ids(start: u32, slot: u32) -> (u32, u32) {
    (start + 2 * slot, start + 2 * slot + 1)
}

/// Address and gateway of a slot in each configured family.
pub fn addresses(n: &Network, slot: u32) -> Vec<(IpAddr, IpAddr)> {
    let mut out = Vec::new();
    if let Some(p) = &n.ipv4_pool
        && let IpAddr::V4(base) = p.address
    {
        let at = |i: u32| IpAddr::V4(Ipv4Addr::from(u32::from(base) + i));
        out.push((at(2 + slot), at(1)));
    }
    if let Some(p) = &n.ipv6_pool
        && let IpAddr::V6(base) = p.address
    {
        out.push((
            Ipv6Addr::from(u128::from(base) + 2 + u128::from(slot)).into(),
            GATEWAY6,
        ));
    }
    out
}

/// Host-side netlink sockets, bound to the manager's network namespace.
pub struct Net {
    route: Netlink,
    filter: Netlink,
}

impl Net {
    pub fn open() -> Res<Net> {
        Ok(Net {
            route: Netlink::route()?,
            filter: Netlink::netfilter()?,
        })
    }

    /// Translates the addresses of the private pool. With other pools, removes what an earlier
    /// run may have left.
    pub fn set_nat(&self, n: &Network) -> Res<()> {
        match &n.ipv4_pool {
            Some(p) if n.nat => nft::set_nat(&self.filter, NAT_TABLE, p),
            _ => self.clear_nat(),
        }
    }

    pub fn clear_nat(&self) -> Res<()> {
        nft::remove(&self.filter, NAT_TABLE)
    }

    /// Installs or replaces the policy of a terminal.
    pub fn set_policy(&self, n: &Network, slot: u32, acl: &Acl) -> Res<()> {
        let own: Vec<IpAddr> = addresses(n, slot).into_iter().map(|a| a.0).collect();
        nft::set_cage(&self.filter, &cage_table(slot), &interface(slot), &own, acl)
    }

    /// Connects the network namespace of `pid`. The policy precedes the first packet.
    pub fn connect(&self, n: &Network, slot: u32, pid: i32, acl: &Acl) -> Res<()> {
        let name = interface(slot);
        self.set_policy(n, slot, acl)?;
        self.route.add_veth(&name, "eth0", pid)?;
        let index = ns::interface_index(&name)?;
        for (own, gateway) in addresses(n, slot) {
            self.route
                .add_address(index, gateway, if gateway.is_ipv4() { 32 } else { 64 })?;
            self.route.set_up(index)?;
            self.route.add_route(Some(own), None, index)?;
        }
        Ok(())
    }

    fn disconnect(&self, n: &Network, slot: u32) -> Res<()> {
        let name = interface(slot);
        // The kernel removes the pair on its own once the cage's namespace is gone.
        if ns::interface_index(&name).is_ok()
            && let Err(e) = self.route.delete_link(&name)
            && ns::interface_index(&name).is_ok()
        {
            return Err(e);
        }
        for (own, _) in addresses(n, slot) {
            self.filter.forget_flows(own)?;
        }
        nft::remove(&self.filter, &cage_table(slot))
    }

    /// Releases everything that an entry stands for. Its processes must be gone.
    pub fn release(&self, e: &Entry, n: &Network, egress: &[Egress]) -> Res<()> {
        if e.terminal {
            self.disconnect(n, e.slot)?;
        }
        if let Some(name) = &e.egress {
            let g = egress.iter().find(|g| g.endpoint.name == *name);
            g.ok_or("the egress of this session is gone")?
                .release(&dial_table(e.slot))?;
        }
        cgroup::remove(&e.cgroup)?;
        e.forget()
    }
}

pub enum State {
    Free,
    Used,
    /// Unavailable until a restart, with the reason.
    Quarantined(String),
}

/// Kills what an earlier manager left behind and returns the state of all slots.
pub fn reconcile(
    root: &Path,
    r: &Runtime,
    n: &Network,
    net: &Net,
    egress: &[Egress],
) -> Res<Vec<State>> {
    let list = std::fs::read_dir(root).ctx("list cgroup subtree")?;
    for e in list
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()) && e.file_name() != "manager")
    {
        let path = e.path();
        cgroup::kill(&path)?;
        wait_empty(&path, Duration::from_secs(5));
        if e.file_name() == "connections" {
            for c in std::fs::read_dir(&path).ctx("list connections")?.flatten() {
                if c.file_type().is_ok_and(|t| t.is_dir()) {
                    let _ = cgroup::remove(&c.path());
                }
            }
        } else {
            let _ = cgroup::remove(&path);
        }
    }
    let boot = boot_id()?;
    let mut slots: Vec<State> = (0..r.slots).map(|_| State::Free).collect();
    for e in journal()? {
        if e.boot != boot {
            e.forget()?;
            continue;
        }
        // Another cgroup root belongs to someone else by now, or its service manager cleaned it.
        let gone = !e.cgroup.starts_with(root) || !cgroup::populated(&e.cgroup);
        let result = if gone {
            net.release(&e, n, egress)
        } else {
            Err("processes of this session survived".into())
        };
        if let Err(why) = result {
            crate::role::log(
                "quarantine",
                &[("session", &e.session), ("slot", &e.slot), ("reason", &why)],
            );
            match slots.get_mut(e.slot as usize) {
                Some(s) => *s = State::Quarantined(why),
                None => {
                    return Err(format!(
                        "session {} of an earlier run is outside the configured slots",
                        e.session
                    ));
                }
            }
        }
    }
    Ok(slots)
}

/// Waits for the processes below `path` to end. The manager calls this only outside of its loop.
pub fn wait_empty(path: &Path, limit: Duration) -> bool {
    let end = Instant::now() + limit;
    while cgroup::populated(path) {
        if Instant::now() > end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leases_do_not_overlap() {
        let n = Network {
            ipv4_pool: Some("10.9.0.0/24".parse().unwrap()),
            ipv6_pool: Some("fd00:9::/64".parse().unwrap()),
            nat: false,
            dns: vec![],
        };
        let a = addresses(&n, 7);
        assert_eq!(
            a[0],
            ("10.9.0.9".parse().unwrap(), "10.9.0.1".parse().unwrap())
        );
        assert_eq!(
            a[1],
            ("fd00:9::9".parse().unwrap(), "fe80::1".parse().unwrap())
        );
        assert_eq!(ids(100_000, 7), (100_014, 100_015));
        assert!(interface(4095).len() <= 15);
    }
}
