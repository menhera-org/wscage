//! Service accounts and the common entry path of every unprivileged gateway process.

use std::fs;
use std::os::fd::OwnedFd;
use std::path::Path;
use wscaged_linux::seccomp::{self, Role};
use wscaged_linux::{Context as _, Res, privilege, process};

/// Root directory of every unprivileged gateway process.
pub const EMPTY: &str = "/run/wscaged/empty";
/// Members may list sessions.
pub const OPERATORS: &str = "wscaged-operator";
/// Accounts besides the configurable frontend account.
pub const ACCOUNTS: [&str; 4] = [
    "wscaged-auth",
    "wscaged-worker",
    "wscaged-resolver",
    "wscaged-connect",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Id {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Accounts {
    pub frontend: Id,
    pub auth: Id,
    pub worker: Id,
    pub resolver: Id,
    pub connect: Id,
    pub operators: Option<u32>,
}

/// Looks up one name and returns the numbers in the third and fourth fields.
fn entry(text: &str, name: &str) -> Option<(u32, Option<u32>)> {
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next() == Some(name)).then(|| {
            Some((
                f.nth(1)?.parse().ok()?,
                f.next().and_then(|g| g.parse().ok()),
            ))
        })?
    })
}

fn user_of(passwd: &str, name: &str) -> Res<Id> {
    let (uid, gid) = entry(passwd, name)
        .ok_or_else(|| format!("the account {name} does not exist; run setup"))?;
    let gid = gid.ok_or("invalid /etc/passwd")?;
    if uid == 0 || gid == 0 {
        Err(format!("the account {name} must not be root"))
    } else {
        Ok(Id { uid, gid })
    }
}

impl Accounts {
    // shortcut: reads only the local account files, use NSS if a site keeps service accounts elsewhere.
    pub fn lookup(frontend: &str) -> Res<Accounts> {
        let passwd = fs::read_to_string("/etc/passwd").ctx("read /etc/passwd")?;
        let group = fs::read_to_string("/etc/group").ctx("read /etc/group")?;
        let [auth, worker, resolver, connect] = ACCOUNTS.map(|n| user_of(&passwd, n));
        let a = Accounts {
            frontend: user_of(&passwd, frontend)?,
            auth: auth?,
            worker: worker?,
            resolver: resolver?,
            connect: connect?,
            operators: entry(&group, OPERATORS).map(|e| e.0),
        };
        let ids = [a.frontend, a.auth, a.worker, a.resolver, a.connect];
        for (i, x) in ids.iter().enumerate() {
            if ids[..i].iter().any(|y| x.uid == y.uid || x.gid == y.gid) {
                return Err(
                    "the service accounts must have distinct UIDs and private groups".into(),
                );
            }
        }
        Ok(a)
    }

    /// Fails if a leased range contains an existing account or a range assigned to someone else.
    pub fn check_leases(&self, uid_start: u32, gid_start: u32, slots: u32) -> Res<()> {
        for (what, start, names, ranges) in [
            ("UID", uid_start, "/etc/passwd", "/etc/subuid"),
            ("GID", gid_start, "/etc/group", "/etc/subgid"),
        ] {
            let end = start + 2 * slots;
            let number = |l: &str, i| l.split(':').nth(i).and_then(|n| n.parse::<u32>().ok());
            let text = fs::read_to_string(names).ctx(names)?;
            if let Some(l) = text
                .lines()
                .find(|l| number(l, 2).is_some_and(|n| (start..end).contains(&n)))
            {
                let name = l.split(':').next().unwrap_or_default();
                return Err(format!(
                    "the leased {what} range {start}-{} contains {name}",
                    end - 1
                ));
            }
            // An absent file assigns nothing.
            let text = fs::read_to_string(ranges).unwrap_or_default();
            for l in text.lines() {
                let owner = l.split(':').next().unwrap_or_default();
                if let (Some(s), Some(n)) = (number(l, 1), number(l, 2))
                    && u64::from(s) < u64::from(end)
                    && u64::from(s) + u64::from(n) > u64::from(start)
                    && owner != "wscaged"
                {
                    return Err(format!(
                        "the leased {what} range {start}-{} overlaps the range of {owner} in {ranges}",
                        end - 1
                    ));
                }
            }
            check_mapping(what, start, end)?;
        }
        Ok(())
    }
}

/// The first range at or above 100000 that a file like /etc/subuid assigns to nobody. Large enough
/// for the highest number of slots.
pub fn free_start(assigned: &str) -> u32 {
    let mut ranges: Vec<(u64, u64)> = assigned
        .lines()
        .filter_map(|l| {
            let mut n = l.split(':').skip(1).map(|n| n.trim().parse::<u64>().ok());
            let (start, len) = (n.next()??, n.next()??);
            Some((start, start.saturating_add(len)))
        })
        .collect();
    ranges.sort_unstable();
    let mut start = 100_000;
    for (from, to) in ranges {
        if from < start + 2 * 4096 && to > start {
            start = to;
        }
    }
    // Without any room, the check explains what is in the way.
    u32::try_from(start).unwrap_or(100_000)
}

/// Fails if this user namespace does not map the whole range, as in a small container.
fn check_mapping(what: &str, start: u32, end: u32) -> Res<()> {
    let file = if what == "UID" {
        "/proc/self/uid_map"
    } else {
        "/proc/self/gid_map"
    };
    let mut ranges: Vec<(u64, u64)> = fs::read_to_string(file)
        .ctx(file)?
        .lines()
        .filter_map(|l| {
            let mut n = l.split_whitespace().map(|n| n.parse::<u64>().ok());
            let (inner, _, len) = (n.next()??, n.next()??, n.next()??);
            Some((inner, inner + len))
        })
        .collect();
    ranges.sort_unstable();
    let mut at = u64::from(start);
    for (s, e) in ranges {
        if s <= at && at < e {
            at = e;
        }
    }
    if at >= u64::from(end) {
        Ok(())
    } else {
        Err(format!(
            "the leased {what} range is not mapped in this container"
        ))
    }
}

/// Turns a forked copy of the manager into an unprivileged role that holds only `keep`.
pub fn enter(id: Id, role: Role, keep: &[&OwnedFd]) -> Res<()> {
    privilege::close_others(keep)?;
    privilege::check_open(keep)?;
    process::reset_signals();
    process::set_rlimit(libc::RLIMIT_CORE as i32, 0).ctx("set resource limit")?;
    privilege::drop_to(id.uid, id.gid, Some(Path::new(EMPTY)))?;
    privilege::die_with_parent()?;
    seccomp::apply(role)
}

/// Writes one line to the service's log. Values must not contain secrets or raw peer data.
pub fn log(event: &str, fields: &[(&str, &dyn std::fmt::Display)]) {
    use std::fmt::Write as _;
    let mut line = format!("wscaged: {event}");
    for (k, v) in fields {
        let v = v
            .to_string()
            .replace(|c: char| c.is_control() || c == '"', "?");
        let _ = if v.contains(' ') || v.is_empty() {
            write!(line, " {k}=\"{v}\"")
        } else {
            write!(line, " {k}={v}")
        };
    }
    eprintln!("{line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avoids_assigned_ranges() {
        assert_eq!(free_start(""), 100_000);
        assert_eq!(free_start("a:100000:65536\n"), 165_536);
        assert_eq!(free_start("b:165536:65536\na:100000:65536\nbad\n"), 231_072);
        assert_eq!(free_start("a:200000:65536\nb:1000:10\n"), 100_000);
        assert_eq!(free_start("a:100000:4294867296\n"), 100_000);
    }

    #[test]
    fn finds_accounts() {
        let t = "root:x:0:0:root:/root:/bin/sh\nwscaged:x:990:989::/:/usr/sbin/nologin\n";
        assert_eq!(user_of(t, "wscaged").unwrap(), Id { uid: 990, gid: 989 });
        assert!(user_of(t, "root").is_err());
        assert!(user_of(t, "wscage").is_err());
        assert_eq!(
            entry("wscaged-operator:x:991:a,b\n", OPERATORS).unwrap().0,
            991
        );
    }
}
