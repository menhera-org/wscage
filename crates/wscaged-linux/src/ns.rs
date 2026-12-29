//! Namespaces, mounts, devices and terminals.

use crate::{Context as _, Res, cvt};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags};
use rustix::mount::{MountFlags, MountPropagationFlags, MoveMountFlags, OpenTreeFlags};
use std::ffi::CStr;
use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::Path;

/// Identity of a namespace: device and inode of its file.
pub type NsId = (u64, u64);

pub fn id_of(ns: impl AsFd) -> Res<NsId> {
    let st = rustix::fs::fstat(ns).ctx("inspect namespace")?;
    Ok((st.st_dev, st.st_ino))
}

/// The network namespace of this process.
pub fn own_net() -> Res<OwnedFd> {
    File::open("/proc/self/ns/net")
        .map(Into::into)
        .ctx("open own network namespace")
}

/// Opens a network namespace that iproute2 registered under `name`.
pub fn named_net(name: &str) -> Res<OwnedFd> {
    if name.is_empty() || name.len() > 255 || name.starts_with('.') || name.contains(['/', '\0']) {
        return Err(format!("invalid network namespace name {name:?}"));
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = rustix::fs::openat(CWD, "/run/netns", flags, Mode::empty())
        .ctx(format_args!("network namespace {name}: open /run/netns"))?;
    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let fd = rustix::fs::openat2(
        &dir,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
        resolve,
    )
    .ctx(format_args!("open network namespace {name}"))?;
    // SAFETY: NS_GET_NSTYPE takes no argument and fails with ENOTTY on other files.
    let kind = unsafe { libc::ioctl(fd.as_raw_fd(), 0xb703) };
    if kind != libc::CLONE_NEWNET {
        return Err(format!("/run/netns/{name} is not a network namespace"));
    }
    Ok(fd)
}

/// Moves this process into a network namespace. For short-lived helpers only.
pub fn enter_net(ns: impl AsFd) -> Res<()> {
    // SAFETY: setns takes a valid descriptor and a flag.
    cvt(unsafe { libc::setns(ns.as_fd().as_raw_fd(), libc::CLONE_NEWNET) })
        .ctx("enter network namespace")?;
    Ok(())
}

/// Keeps mount changes of this process out of its parent.
pub fn private_mounts() -> Res<()> {
    let flags = MountPropagationFlags::PRIVATE | MountPropagationFlags::REC;
    rustix::mount::mount_change("/", flags).ctx("make mounts private")
}

pub fn mount(kind: &str, target: &Path, flags: MountFlags, data: &str) -> Res<()> {
    let data = std::ffi::CString::new(data).ctx("mount options")?;
    rustix::mount::mount(kind, target, kind, flags, Some(data.as_c_str()))
        .ctx(format_args!("mount {kind} on {}", target.display()))
}

/// Clones one subtree without anything mounted below it. Fails if a mount below it is locked,
/// because the clone would then reveal what that mount hides.
pub fn clone_tree(source: &Path) -> Res<OwnedFd> {
    let what = || format!("export {}", source.display());
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let fd = rustix::fs::openat2(
        CWD,
        source,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        resolve,
    )
    .ctx(what())?;
    let flags = OpenTreeFlags::OPEN_TREE_CLONE
        | OpenTreeFlags::OPEN_TREE_CLOEXEC
        | OpenTreeFlags::AT_EMPTY_PATH;
    rustix::mount::open_tree(&fd, "", flags).ctx(what())
}

/// Attributes for [`set_attributes`].
pub const READ_ONLY: u64 = libc::MOUNT_ATTR_RDONLY;
pub const NO_SUID: u64 = libc::MOUNT_ATTR_NOSUID;
pub const NO_DEV: u64 = libc::MOUNT_ATTR_NODEV;
pub const NO_EXEC: u64 = libc::MOUNT_ATTR_NOEXEC;

pub fn set_attributes(tree: &OwnedFd, set: u64) -> Res<()> {
    let attr = libc::mount_attr {
        attr_set: set,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let path = c"".as_ptr();
    // SAFETY: `attr` is valid for reads of the size passed, and the empty path refers to `tree`.
    let r = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            path,
            libc::AT_EMPTY_PATH,
            &raw const attr,
            size_of_val(&attr),
        )
    };
    cvt(r).ctx("restrict mount")?;
    Ok(())
}

pub fn attach(tree: &OwnedFd, target: &Path) -> Res<()> {
    rustix::mount::move_mount(
        tree,
        "",
        CWD,
        target,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
    .ctx(format_args!("attach mount on {}", target.display()))
}

/// Clones, restricts and attaches in one step, so that no writable view is ever reachable.
pub fn bind(source: &Path, target: &Path, attributes: u64) -> Res<()> {
    let tree = clone_tree(source)?;
    set_attributes(&tree, attributes)?;
    attach(&tree, target)
}

/// Replaces the root directory and detaches the old one with everything on it.
pub fn switch_root(new: &Path) -> Res<()> {
    std::env::set_current_dir(new).ctx("enter new root")?;
    // The old root ends up on top of the new one, and is then detached.
    rustix::process::pivot_root(".", ".").ctx("pivot_root")?;
    rustix::mount::unmount(".", rustix::mount::UnmountFlags::DETACH).ctx("detach old root")?;
    std::env::set_current_dir("/").ctx("enter new root")
}

/// Confines a role to an empty directory. The caller must drop CAP_SYS_CHROOT afterwards.
pub fn confine(dir: &Path) -> Res<()> {
    rustix::process::chroot(dir).ctx("chroot")?;
    std::env::set_current_dir("/").ctx("enter empty root")
}

/// Writes the ID maps of a blocked child: internal 0 and 1000 to two leased IDs.
pub fn write_id_maps(pid: i32, uids: (u32, u32), gids: (u32, u32)) -> Res<()> {
    for (file, ids) in [("uid_map", uids), ("setgroups", (0, 0)), ("gid_map", gids)] {
        let path = format!("/proc/{pid}/{file}");
        let text = if file == "setgroups" {
            "deny".into()
        } else {
            format!("0 {} 1\n1000 {} 1\n", ids.0, ids.1)
        };
        // The kernel accepts a map in a single write only.
        let mut f = File::options().write(true).open(&path).ctx(&path)?;
        f.write_all(text.as_bytes()).ctx(&path)?;
        let back = std::fs::read_to_string(&path).ctx(&path)?;
        if back.split_whitespace().ne(text.split_whitespace()) {
            return Err(format!("{path} does not hold the requested map"));
        }
    }
    Ok(())
}

/// Opens a new terminal from the devpts instance at `ptmx`. Returns the controlling side and the
/// path of the other side.
pub fn open_pty(ptmx: &Path) -> Res<(OwnedFd, String)> {
    let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
    let main = rustix::fs::openat(CWD, ptmx, flags, Mode::empty()).ctx("open ptmx")?;
    rustix::pty::unlockpt(&main).ctx("unlockpt")?;
    let mut n: libc::c_uint = 0;
    // SAFETY: TIOCGPTN stores one unsigned integer.
    cvt(unsafe { libc::ioctl(main.as_raw_fd(), libc::TIOCGPTN, &raw mut n) }).ctx("TIOCGPTN")?;
    Ok((main, format!("/dev/pts/{n}")))
}

pub fn set_window(pty: impl AsFd, cols: u16, rows: u16) -> Res<()> {
    let w = rustix::termios::Winsize {
        ws_col: cols,
        ws_row: rows,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    rustix::termios::tcsetwinsize(pty, w).ctx("resize terminal")
}

/// Makes `tty` the controlling terminal and the standard streams of a new session.
pub fn adopt_terminal(tty: OwnedFd) -> Res<()> {
    rustix::process::setsid().ctx("setsid")?;
    rustix::process::ioctl_tiocsctty(&tty).ctx("TIOCSCTTY")?;
    for target in 0..3 {
        // SAFETY: dup2 onto the standard streams, which nothing in this process owns as OwnedFd.
        cvt(unsafe { libc::dup2(tty.as_raw_fd(), target) }).ctx("attach terminal")?;
    }
    Ok(())
}

/// Marks every descriptor above the standard streams close-on-exec, without closing any.
pub fn cloexec_all() -> Res<()> {
    // SAFETY: CLOSE_RANGE_CLOEXEC only sets a flag.
    cvt(unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    })
    .ctx("close_range")?;
    Ok(())
}

/// Replaces this process. Returns only on failure.
pub fn exec(path: &CStr, args: &[&CStr], env: &[std::ffi::CString]) -> std::io::Error {
    let list = |l: &mut dyn Iterator<Item = &CStr>| -> Vec<*const libc::c_char> {
        l.map(CStr::as_ptr).chain([std::ptr::null()]).collect()
    };
    let argv = list(&mut args.iter().copied());
    let envp = list(&mut env.iter().map(|e| e.as_c_str()));
    // SAFETY: both arrays end with a null pointer and point to strings that outlive the call.
    unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    std::io::Error::last_os_error()
}

/// Interface index of `name` in the current network namespace.
pub fn interface_index(name: &str) -> Res<u32> {
    let c = std::ffi::CString::new(name).ctx("interface name")?;
    // SAFETY: `c` is a valid string.
    match unsafe { libc::if_nametoindex(c.as_ptr()) } {
        0 => Err(format!(
            "interface {name} does not exist in this network namespace"
        )),
        n => Ok(n),
    }
}

/// Names of all interfaces in the current network namespace.
pub fn interfaces() -> Res<Vec<String>> {
    let mut out = Vec::new();
    // SAFETY: the array ends with an entry whose index is zero, and is freed exactly once.
    unsafe {
        let list = libc::if_nameindex();
        if list.is_null() {
            return Err(std::io::Error::last_os_error()).ctx("list interfaces");
        }
        let mut p = list;
        while (*p).if_index != 0 {
            out.push(CStr::from_ptr((*p).if_name).to_string_lossy().into_owned());
            p = p.add(1);
        }
        libc::if_freenameindex(list);
    }
    Ok(out)
}

/// Addresses assigned to interfaces of the current network namespace.
pub fn local_addresses() -> Res<Vec<std::net::IpAddr>> {
    let mut out = Vec::new();
    let mut list = std::ptr::null_mut();
    // SAFETY: getifaddrs returns a linked list that stays valid until freeifaddrs. The family
    // field tells which concrete type an address has.
    unsafe {
        cvt(libc::getifaddrs(&raw mut list)).ctx("list addresses")?;
        let mut p = list;
        while !p.is_null() {
            let a = (*p).ifa_addr;
            if !a.is_null() {
                match i32::from((*a).sa_family) {
                    libc::AF_INET => {
                        let raw = (*a.cast::<libc::sockaddr_in>()).sin_addr.s_addr;
                        out.push(std::net::Ipv4Addr::from(raw.to_ne_bytes()).into());
                    }
                    libc::AF_INET6 => {
                        let raw = (*a.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr;
                        out.push(std::net::Ipv6Addr::from(raw).into());
                    }
                    _ => {}
                }
            }
            p = (*p).ifa_next;
        }
        libc::freeifaddrs(list);
    }
    Ok(out)
}

/// Takes ownership of an inherited descriptor.
///
/// # Safety
/// Nothing else in the process may own `fd`.
pub unsafe fn own(fd: i32) -> OwnedFd {
    // SAFETY: guaranteed by the caller.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

/// Makes the current cgroup the visible root.
pub fn hide_cgroups() -> Res<()> {
    // SAFETY: unshare takes a flag.
    cvt(unsafe { libc::unshare(libc::CLONE_NEWCGROUP) }).ctx("create cgroup namespace")?;
    Ok(())
}

pub fn set_hostname(name: &str) -> Res<()> {
    // SAFETY: the pointer is valid for the length passed.
    cvt(unsafe { libc::sethostname(name.as_ptr().cast(), name.len() as _) }).ctx("set hostname")?;
    Ok(())
}
