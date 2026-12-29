//! The exclusively owned cgroup v2 subtree. Processes live in leaves only.

use std::fs;
use std::io::ErrorKind;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use wscaged_linux::{Context as _, Res};

const MOUNT: &str = "/sys/fs/cgroup";
const CONTROLLERS: &str = "+cpu +memory +pids";

pub type Limits = [(&'static str, &'static str)];

pub const TERMINAL: &Limits = &[
    ("memory.high", "805306368"),
    ("memory.max", "1073741824"),
    ("memory.swap.max", "0"),
    ("memory.oom.group", "1"),
    ("pids.max", "128"),
    ("cpu.max", "100000 100000"),
];
pub const RELAY: &Limits = &[
    ("memory.high", "33554432"),
    ("memory.max", "67108864"),
    ("memory.swap.max", "0"),
    ("memory.oom.group", "1"),
    ("pids.max", "8"),
    ("cpu.max", "50000 100000"),
];
pub const WORKER: &Limits = &[
    ("memory.max", "134217728"),
    ("memory.oom.group", "1"),
    ("pids.max", "8"),
];
pub const FRONTEND: &Limits = &[
    ("memory.max", "536870912"),
    ("memory.oom.group", "1"),
    ("pids.max", "16"),
];
pub const AUTHENTICATOR: &Limits = &[
    ("memory.max", "134217728"),
    ("memory.oom.group", "1"),
    ("pids.max", "8"),
];

/// The subtree from the configuration, or this process's own cgroup under a service manager.
pub fn locate(configured: &Path) -> Res<PathBuf> {
    match std::env::var("WSCAGED_CGROUP_ROOT") {
        Ok(v) if v == "self" => own(),
        Ok(_) => Err("WSCAGED_CGROUP_ROOT supports only the value self".into()),
        Err(_) => Ok(configured.to_path_buf()),
    }
}

fn own() -> Res<PathBuf> {
    let text = fs::read_to_string("/proc/self/cgroup").ctx("read own cgroup")?;
    let path = text
        .lines()
        .find_map(|l| l.strip_prefix("0::/"))
        .ok_or("this system does not use cgroup v2")?;
    if path.is_empty() || path.split('/').any(|c| c == "..") {
        return Err("the service manager assigned no cgroup of its own to this process".into());
    }
    Ok(Path::new(MOUNT).join(path))
}

fn put(dir: &Path, file: &str, value: &str) -> Res<()> {
    let p = dir.join(file);
    fs::write(&p, value).ctx(format_args!("write {value:?} to {}", p.display()))
}

/// Moves this process into the leaf `manager` and enables the controllers for all other leaves.
pub fn adopt(root: &Path) -> Res<()> {
    let have = fs::read_to_string(root.join("cgroup.controllers")).ctx(format_args!(
        "cgroup subtree {}; create and delegate it first",
        root.display()
    ))?;
    for c in ["cpu", "memory", "pids"] {
        if !have.split_whitespace().any(|h| h == c) {
            return Err(format!(
                "controller {c} is not available in {}",
                root.display()
            ));
        }
    }
    create(&root.join("manager"), &[])?;
    put(&root.join("manager"), "cgroup.procs", "0")?;
    let left = fs::read_to_string(root.join("cgroup.procs")).ctx("inspect cgroup subtree")?;
    if !left.is_empty() {
        return Err(format!(
            "{} contains other processes; it must be exclusive",
            root.display()
        ));
    }
    put(root, "cgroup.subtree_control", CONTROLLERS)?;
    // The file exists only now.
    put(&root.join("manager"), "pids.max", "64")?;
    create_parent(&root.join("connections"), &[])
}

/// Creates an inner node whose children get the controllers.
pub fn create_parent(path: &Path, limits: &[(&str, &str)]) -> Res<()> {
    make(path)?;
    limits.iter().try_for_each(|(f, v)| put(path, f, v))?;
    put(path, "cgroup.subtree_control", CONTROLLERS)
}

fn make(path: &Path) -> Res<()> {
    match fs::create_dir(path) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => {
            Err(format!("create cgroup {}: {e}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Creates a leaf with its limits in place and opens it for spawning.
pub fn create(path: &Path, limits: &[(&str, &str)]) -> Res<OwnedFd> {
    make(path)?;
    for (f, v) in limits {
        // Absent without swap support in the kernel, in which case there is nothing to limit.
        if *f == "memory.swap.max" && !path.join(f).exists() {
            continue;
        }
        put(path, f, v)?;
    }
    fs::File::open(path).map(Into::into).ctx("open cgroup")
}

/// Kills everything below `path`. Not an error if it is gone.
pub fn kill(path: &Path) -> Res<()> {
    match fs::write(path.join("cgroup.kill"), "1") {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(format!("kill cgroup {}: {e}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Whether any process is left below `path`.
pub fn populated(path: &Path) -> bool {
    match fs::read_to_string(path.join("cgroup.events")) {
        Ok(t) => !t.lines().any(|l| l == "populated 0"),
        Err(e) => e.kind() != ErrorKind::NotFound && e.raw_os_error() != Some(libc::ENODEV),
    }
}

/// Removes an unpopulated subtree.
pub fn remove(path: &Path) -> Res<()> {
    let entries = match fs::read_dir(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        r => r.ctx("list cgroup")?,
    };
    for e in entries {
        let e = e.ctx("list cgroup")?;
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            remove(&e.path())?;
        }
    }
    match fs::remove_dir(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(format!("remove cgroup {}: {e}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Memory in bytes, CPU time in microseconds and number of tasks.
pub fn usage(path: &Path) -> (u64, u64, u64) {
    let read = |f: &str| fs::read_to_string(path.join(f)).unwrap_or_default();
    let number = |f: &str| read(f).trim().parse().unwrap_or(0);
    let cpu = read("cpu.stat")
        .lines()
        .find_map(|l| l.strip_prefix("usage_usec ")?.parse().ok());
    (
        number("memory.current"),
        cpu.unwrap_or(0),
        number("pids.current"),
    )
}
