//! Irreversible privilege drops, each followed by a check of the result.

use crate::{Context as _, Res, cvt};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::path::Path;

/// Closes every descriptor that is not in `keep`. Standard streams are kept as they are.
pub fn close_others(keep: &[&OwnedFd]) -> Res<()> {
    let mut keep: Vec<u32> = keep
        .iter()
        .map(|f| f.as_raw_fd() as u32)
        .filter(|f| *f > 2)
        .collect();
    keep.sort_unstable();
    keep.dedup();
    let mut from = 3;
    for fd in keep.into_iter().chain([u32::MAX]) {
        // The final round ends at the largest descriptor number instead.
        let last = if fd == u32::MAX { fd } else { fd - 1 };
        if from <= last {
            // SAFETY: the caller transfers this process to a new role. Owned descriptors of the
            // old role are never touched again, because the role function does not return.
            cvt(unsafe { libc::syscall(libc::SYS_close_range, from, last, 0) })
                .ctx("close_range")?;
        }
        from = fd.saturating_add(1);
    }
    Ok(())
}

/// Checks that exactly the standard streams and `keep` are open.
pub fn check_open(keep: &[&OwnedFd]) -> Res<()> {
    let mut open: Vec<RawFd> = std::fs::read_dir("/proc/self/fd")
        .ctx("list descriptors")?
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    open.retain(|f| *f > 2 && !keep.iter().any(|k| k.as_raw_fd() == *f));
    // One entry is the directory that is being read.
    if open.len() > 1 {
        Err(format!("unexpected open descriptors {open:?}"))
    } else {
        Ok(())
    }
}

fn prctl(op: i32, a: u64) -> std::io::Result<i64> {
    // SAFETY: the operations used here take integers only.
    cvt(unsafe { libc::prctl(op, a, 0, 0, 0) })
}

pub fn set_nondumpable() -> Res<()> {
    prctl(libc::PR_SET_DUMPABLE, 0).ctx("PR_SET_DUMPABLE")?;
    Ok(())
}

/// Asks for SIGKILL when the parent ends. Must follow any credential change, which clears it.
pub fn die_with_parent() -> Res<()> {
    prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as u64).ctx("PR_SET_PDEATHSIG")?;
    Ok(())
}

/// Switches permanently to an unprivileged identity without any capability.
/// If `root` is given, it becomes the root directory first.
pub fn drop_to(uid: u32, gid: u32, root: Option<&Path>) -> Res<()> {
    if uid == 0 || gid == 0 {
        return Err("refusing to run a role as root".into());
    }
    // Opened now, because the new root has no procfs.
    let status = File::open("/proc/self/status").ctx("open /proc/self/status")?;
    if let Some(r) = root {
        crate::ns::confine(r)?;
    }
    // SAFETY: these calls take plain values, and a null list with length zero is an empty set.
    unsafe {
        // Fails with EPERM where the namespace denies setgroups. The check below then decides.
        let _ = libc::setgroups(0, std::ptr::null());
        drop_bounding_set()?;
        prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as u64)
            .ctx("clear ambient capabilities")?;
        prctl(libc::PR_SET_KEEPCAPS, 0).ctx("PR_SET_KEEPCAPS")?;
        cvt(libc::setresgid(gid, gid, gid)).ctx("setresgid")?;
        cvt(libc::setresuid(uid, uid, uid)).ctx("setresuid")?;
    }
    clear_capabilities()?;
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1).ctx("PR_SET_NO_NEW_PRIVS")?;
    set_nondumpable()?;
    verify(status, uid, gid)
}

/// Removes every capability from the bounding set, so that no exec can regain one.
fn drop_bounding_set() -> Res<()> {
    for cap in 0..64 {
        match prctl(libc::PR_CAPBSET_READ, cap) {
            // The first unknown capability ends the list.
            Err(_) => break,
            Ok(0) => {}
            Ok(_) => {
                prctl(libc::PR_CAPBSET_DROP, cap).ctx("PR_CAPBSET_DROP")?;
            }
        }
    }
    Ok(())
}

fn clear_capabilities() -> Res<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    let header = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let none = [0u32; 6];
    // SAFETY: version 3 reads two 12-byte sets from the second pointer.
    cvt(unsafe { libc::syscall(libc::SYS_capset, &raw const header, none.as_ptr()) })
        .ctx("capset")?;
    Ok(())
}

/// Reads back all identities, groups and capability sets of this process.
fn verify(mut file: File, uid: u32, gid: u32) -> Res<()> {
    let mut status = String::new();
    file.read_to_string(&mut status)
        .ctx("read /proc/self/status")?;
    let field = |name: &str| {
        let line = status
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'));
        line.map(str::trim)
            .ok_or(format!("no {name} in /proc/self/status"))
    };
    let all = |name: &str, want: u32| -> Res<bool> {
        Ok(field(name)?
            .split_whitespace()
            .all(|v| v == want.to_string()))
    };
    // The PID namespace of a cage may still show the manager's view of its IDs, which the kernel
    // translates into the reader's user namespace.
    let caps = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];
    let clean = all("Uid", uid)?
        && all("Gid", gid)?
        && field("Groups")?.is_empty()
        && field("NoNewPrivs")? == "1"
        && caps
            .iter()
            .map(|c| field(c))
            .collect::<Res<Vec<_>>>()?
            .iter()
            .all(|v| v.bytes().all(|b| b == b'0'));
    if !clean {
        return Err("the privilege drop left privileges behind".into());
    }
    // SAFETY: setresuid takes plain values.
    if unsafe { libc::setresuid(0, 0, 0) } != -1 {
        return Err("the privilege drop was reversible".into());
    }
    Ok(())
}

/// Adopts ID 0 of a new user namespace after its maps were written.
pub fn become_mapped_root() -> Res<()> {
    // SAFETY: these calls take plain values.
    unsafe {
        cvt(libc::setresgid(0, 0, 0)).ctx("adopt mapped GID")?;
        cvt(libc::setresuid(0, 0, 0)).ctx("adopt mapped UID")?;
    }
    Ok(())
}

/// Clears the supplementary groups that children would inherit.
pub fn clear_groups() -> Res<()> {
    // SAFETY: a null list with length zero is an empty set.
    cvt(unsafe { libc::setgroups(0, std::ptr::null()) }).ctx("setgroups")?;
    Ok(())
}

/// Gives up all capabilities but keeps the identity. For PID 1 of a cage.
pub fn shed_capabilities() -> Res<()> {
    drop_bounding_set()?;
    prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as u64)
        .ctx("clear ambient capabilities")?;
    clear_capabilities()?;
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1).ctx("PR_SET_NO_NEW_PRIVS")?;
    set_nondumpable()
}

/// Creates sockets on behalf of `uid`, so that packet rules can match their owner.
pub fn set_socket_owner(uid: u32) -> Res<()> {
    // SAFETY: setfsuid takes a plain value. It reports the previous ID, so ask again to check.
    let now = unsafe {
        libc::setfsuid(uid);
        libc::setfsuid(u32::MAX)
    };
    if now as u32 == uid {
        Ok(())
    } else {
        Err("setfsuid failed".into())
    }
}
