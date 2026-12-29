//! PID 1 of a terminal cage: builds the filtered view of the host, starts the shell with an
//! unprivileged identity, reaps orphans and reports how the shell ended.

use crate::site::Export;
use rustix::event::{PollFd, PollFlags};
use rustix::mount::MountFlags;
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::IpAddr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, chown, symlink};
use std::path::{Path, PathBuf};
use wscaged_linux::netlink::Netlink;
use wscaged_linux::process::{self, Ended};
use wscaged_linux::seccomp::{self, Role};
use wscaged_linux::{Context as _, Res, ipc, ns, privilege};

/// UID and GID of the shell inside the cage.
const USER: u32 = 1000;
const HOME: &str = "/home/user";

/// What the manager decided about one terminal.
pub struct Plan {
    pub exports: Vec<Export>,
    pub shell: PathBuf,
    /// Own address and gateway of each enabled family.
    pub addresses: Vec<(IpAddr, IpAddr)>,
    pub dns: Vec<IpAddr>,
    pub term: String,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum ToInit {
    /// The ID maps and the interface exist.
    Prepared,
    /// The network policy is active. Start the shell.
    Start,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum FromInit {
    /// The root is in place. Carries the PTY master.
    Built,
    Started,
    Failed(String),
    /// Exit status, or signal number.
    Exited(u8),
    Killed(u8),
}

/// Flags for the clone3 call that starts [`init`]. The cgroup namespace follows after placement.
pub const NAMESPACES: u64 = process::NEWUSER
    | process::NEWNS
    | process::NEWPID
    | process::NEWUTS
    | process::NEWIPC
    | process::NEWNET;

pub fn init(plan: &Plan, ctl: &OwnedFd) -> u8 {
    match run(plan, ctl) {
        Ok(()) => 0,
        Err(e) => {
            let _ = ipc::send(ctl, &FromInit::Failed(e), &[], true);
            1
        }
    }
}

fn expect(ctl: &OwnedFd) -> Res<ToInit> {
    Ok(ipc::recv(ctl, true)
        .ctx("setup channel")?
        .ok_or("the manager is gone")?
        .0)
}

fn run(plan: &Plan, ctl: &OwnedFd) -> Res<()> {
    privilege::close_others(&[ctl])?;
    process::reset_signals();
    let ToInit::Prepared = expect(ctl)? else {
        return Err("unexpected setup message".into());
    };
    privilege::become_mapped_root()?;
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    ns::hide_cgroups()?;
    ns::set_hostname("wscage")?;
    network(plan)?;
    root(plan)?;
    let (main, tty) = ns::open_pty(Path::new("/dev/pts/ptmx"))?;
    ns::set_window(&main, plan.cols, plan.rows)?;
    rustix::io::ioctl_fionbio(&main, true).ctx("configure terminal")?;
    ipc::send(ctl, &FromInit::Built, &[main.as_fd()], true).ctx("setup channel")?;
    drop(main);
    let ToInit::Start = expect(ctl)? else {
        return Err("unexpected setup message".into());
    };

    let signals = process::signalfd(&[libc::SIGCHLD]).ctx("signalfd")?;
    let (mut errors, writer) = pipe()?;
    let shell = process::spawn(0, None, || {
        let e = shell(plan, &tty).unwrap_err();
        let _ = (&writer).write_all(e.as_bytes());
        1
    })
    .ctx("start shell process")?;
    drop(writer);
    let mut failure = String::new();
    // Exec closes the other end without writing.
    errors
        .read_to_string(&mut failure)
        .ctx("wait for the shell")?;
    if !failure.is_empty() {
        return Err(failure);
    }
    privilege::shed_capabilities()?;
    seccomp::apply(Role::Init)?;
    ipc::send(ctl, &FromInit::Started, &[], true).ctx("setup channel")?;
    let end = supervise(shell.pid, ctl, &signals)?;
    let report = match end {
        Ended::Status(n) => FromInit::Exited(n),
        Ended::Signal(n) => FromInit::Killed(n),
    };
    // Returning ends the PID namespace and with it every remaining process.
    ipc::send(ctl, &report, &[], true).ctx("report exit")
}

fn pipe() -> Res<(fs::File, fs::File)> {
    let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).ctx("pipe")?;
    Ok((r.into(), w.into()))
}

/// Reaps until the shell itself ends, or the manager goes away.
fn supervise(shell: i32, ctl: &OwnedFd, signals: &OwnedFd) -> Res<Ended> {
    loop {
        while let Some((pid, end)) = process::reap_any().ctx("reap")? {
            if pid == shell {
                return Ok(end);
            }
        }
        let mut fds = [
            PollFd::new(signals, PollFlags::IN),
            PollFd::new(ctl, PollFlags::IN),
        ];
        match rustix::event::poll(&mut fds, None) {
            Err(rustix::io::Errno::INTR) => continue,
            r => r.ctx("poll")?,
        };
        if !fds[1].revents().is_empty() {
            return Err("terminated by the manager".into());
        }
        while process::next_signal(signals).is_some() {}
    }
}

/// Runs in the shell's process. Returns only an error.
fn shell(plan: &Plan, tty: &str) -> Res<()> {
    process::reset_signals();
    let tty = fs::File::options()
        .read(true)
        .write(true)
        .open(tty)
        .ctx("open terminal")?;
    ns::adopt_terminal(tty.into())?;
    ns::cloexec_all()?;
    for (resource, value) in [(libc::RLIMIT_CORE, 0), (libc::RLIMIT_NOFILE, 4096)] {
        process::set_rlimit(resource as i32, value).ctx("set resource limit")?;
    }
    std::env::set_current_dir("/work").ctx("enter /work")?;
    privilege::drop_to(USER, USER, None)?;
    seccomp::apply(Role::Payload)?;
    let path = CString::new(plan.shell.as_os_str().as_bytes()).ctx("shell path")?;
    let env = [
        format!("HOME={HOME}"),
        "USER=user".into(),
        "LOGNAME=user".into(),
        format!("SHELL={}", plan.shell.display()),
        format!("TERM={}", plan.term),
        "PATH=/usr/bin:/bin:/usr/sbin:/sbin".into(),
        "LANG=C.UTF-8".into(),
        "XDG_RUNTIME_DIR=/run/user".into(),
    ];
    let env = env
        .into_iter()
        .map(CString::new)
        .collect::<Result<Vec<_>, _>>()
        .ctx("environment")?;
    let name: &CStr = &path;
    Err(format!(
        "run {}: {}",
        plan.shell.display(),
        ns::exec(name, &[name], &env)
    ))
}

fn network(plan: &Plan) -> Res<()> {
    let nl = Netlink::route()?;
    nl.set_up(ns::interface_index("lo")?)?;
    if plan.addresses.is_empty() {
        return Ok(());
    }
    let eth = ns::interface_index("eth0")?;
    for (own, _) in &plan.addresses {
        nl.add_address(eth, *own, if own.is_ipv4() { 32 } else { 128 })?;
    }
    nl.set_up(eth)?;
    plan.addresses
        .iter()
        .try_for_each(|(_, gateway)| nl.add_route(None, Some(*gateway), eth))
}

fn dir(path: impl AsRef<Path>, mode: u32) -> Res<()> {
    let p = path.as_ref();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(p)
        .ctx(format_args!("create {}", p.display()))?;
    // Independent of the umask, and with the sticky bit.
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
        .ctx(format_args!("set mode of {}", p.display()))
}

fn file(path: PathBuf, content: &[u8]) -> Res<()> {
    fs::write(&path, content).ctx(format_args!("write {}", path.display()))
}

const SAFE: MountFlags = MountFlags::NOSUID.union(MountFlags::NODEV);
const TOOLS: u64 = ns::READ_ONLY | ns::NO_SUID | ns::NO_DEV;

/// Kernel files that reveal host state or control it.
const HIDDEN_FILES: &[&str] = &[
    "kcore",
    "kmsg",
    "keys",
    "key-users",
    "kallsyms",
    "kpagecount",
    "kpageflags",
    "kpagecgroup",
    "latency_stats",
    "timer_list",
    "sched_debug",
    "sysrq-trigger",
    "vmallocinfo",
    "slabinfo",
    "iomem",
    "ioports",
    "modules",
];
const HIDDEN_DIRS: &[&str] = &["acpi", "scsi", "bus", "fs", "irq", "asound", "driver"];
const DEVICES: &[&str] = &["null", "zero", "full", "random", "urandom", "tty"];

/// Builds the new root below /tmp of the private mount namespace, then switches to it.
fn root(plan: &Plan) -> Res<()> {
    ns::private_mounts()?;
    // Taken before anything covers the host paths, and restricted before they are reachable.
    let mut trees = Vec::new();
    for e in &plan.exports {
        let tree = ns::clone_tree(&e.source)?;
        ns::set_attributes(&tree, TOOLS)?;
        trees.push((tree, e.destination.strip_prefix("/").ctx("destination")?));
    }
    let mut devices = Vec::new();
    for d in DEVICES {
        let tree = ns::clone_tree(&Path::new("/dev").join(d))?;
        ns::set_attributes(&tree, ns::NO_SUID | ns::NO_EXEC)?;
        devices.push((tree, d));
    }

    let stage = Path::new("/tmp");
    ns::mount("tmpfs", stage, SAFE, "mode=755,size=64k")?;
    let (lower, upper, merged) = (
        stage.join("lower"),
        stage.join("upper"),
        stage.join("merged"),
    );
    for d in [&lower, &upper, &merged] {
        dir(d, 0o755)?;
    }
    ns::mount("tmpfs", &lower, SAFE, "mode=755,size=4m,nr_inodes=4096")?;
    layout(plan, &lower, trees.iter().map(|t| t.1))?;
    let sealed: OwnedFd = fs::File::open(&lower).ctx("open lower layer")?.into();
    ns::set_attributes(&sealed, ns::READ_ONLY)?;
    ns::mount("tmpfs", &upper, SAFE, "mode=755,size=512m,nr_inodes=65536")?;
    dir(upper.join("data"), 0o755)?;
    dir(upper.join("work"), 0o755)?;
    // DECISION(2026-12-29): name the layers by path. Why: the paths are fixed literals in a private
    //   tmpfs, and descriptor-based selection needs Linux 6.13. Rejected: fsconfig with
    //   descriptors (excludes supported kernels without a security gain here).
    let layers = "lowerdir=/tmp/lower,upperdir=/tmp/upper/data,workdir=/tmp/upper/work,userxattr";
    ns::mount("overlay", &merged, SAFE, layers)?;

    for (tree, destination) in &trees {
        ns::attach(tree, &merged.join(destination))?;
    }
    for (path, options) in [
        ("tmp", "mode=1777,size=128m,nr_inodes=16384"),
        ("var/tmp", "mode=1777,size=128m,nr_inodes=16384"),
        ("run", "mode=755,size=16m,nr_inodes=4096"),
        ("dev", "mode=755,size=64k,nr_inodes=64"),
    ] {
        ns::mount("tmpfs", &merged.join(path), SAFE, options)?;
    }
    dir(merged.join("run/user"), 0o700)?;
    chown(merged.join("run/user"), Some(USER), Some(USER)).ctx("own runtime directory")?;
    let dev = merged.join("dev");
    for (tree, name) in &devices {
        file(dev.join(name), b"")?;
        ns::attach(tree, &dev.join(name))?;
    }
    dir(dev.join("shm"), 0o1777)?;
    ns::mount(
        "tmpfs",
        &dev.join("shm"),
        SAFE,
        "mode=1777,size=64m,nr_inodes=4096",
    )?;
    dir(dev.join("pts"), 0o755)?;
    let options = format!("newinstance,ptmxmode=0666,mode=0620,uid={USER},gid={USER},max=1");
    ns::mount(
        "devpts",
        &dev.join("pts"),
        MountFlags::NOSUID | MountFlags::NOEXEC,
        &options,
    )?;
    for (link, to) in [
        ("ptmx", "pts/ptmx"),
        ("fd", "/proc/self/fd"),
        ("stdin", "fd/0"),
        ("stdout", "fd/1"),
        ("stderr", "fd/2"),
    ] {
        symlink(to, dev.join(link)).ctx("create device link")?;
    }

    let proc = merged.join("proc");
    ns::mount("proc", &proc, SAFE | MountFlags::NOEXEC, "")?;
    for f in HIDDEN_FILES
        .iter()
        .map(|f| proc.join(f))
        .filter(|f| f.exists())
    {
        ns::bind(
            &dev.join("null"),
            &f,
            ns::READ_ONLY | ns::NO_SUID | ns::NO_EXEC,
        )?;
    }
    for d in HIDDEN_DIRS
        .iter()
        .map(|d| proc.join(d))
        .filter(|d| d.is_dir())
    {
        ns::mount(
            "tmpfs",
            &d,
            SAFE | MountFlags::NOEXEC | MountFlags::RDONLY,
            "size=0,mode=555",
        )?;
    }
    ns::bind(&proc.join("sys"), &proc.join("sys"), TOOLS | ns::NO_EXEC)?;
    drop((trees, devices, sealed));
    ns::switch_root(&merged)?;
    verify(plan)
}

/// Fills the lower layer: mount points, merged-usr links and generated configuration.
fn layout<'a>(plan: &Plan, lower: &Path, destinations: impl Iterator<Item = &'a Path>) -> Res<()> {
    for d in ["usr", "etc", "home", "var/tmp", "tmp", "run", "dev", "proc"] {
        dir(lower.join(d), 0o755)?;
    }
    for d in destinations {
        dir(lower.join(d), 0o755)?;
    }
    for d in ["home/user", "work"] {
        dir(lower.join(d), 0o700)?;
        chown(lower.join(d), Some(USER), Some(USER)).ctx("own home directory")?;
    }
    for link in ["bin", "sbin", "lib", "lib32", "lib64", "libx32"] {
        match fs::read_link(Path::new("/").join(link)) {
            Ok(to) if to.starts_with("usr") => {
                symlink(to, lower.join(link)).ctx("create compatibility link")?
            }
            _ => {}
        }
    }
    let shell = plan.shell.display();
    let resolv: String = plan
        .dns
        .iter()
        .map(|a| format!("nameserver {a}\n"))
        .collect();
    for (name, text) in [
        (
            "passwd",
            format!(
                "root:x:0:0:setup:/nonexistent:/usr/sbin/nologin\nuser:x:{USER}:{USER}:user:{HOME}:{shell}\n"
            ),
        ),
        ("group", format!("root:x:0:\nuser:x:{USER}:\n")),
        (
            "nsswitch.conf",
            "passwd: files\ngroup: files\nhosts: files dns\nservices: files\nprotocols: files\n"
                .into(),
        ),
        (
            "hosts",
            "127.0.0.1 localhost\n::1 localhost ip6-localhost\n127.0.1.1 wscage\n".into(),
        ),
        ("hostname", "wscage\n".into()),
        ("resolv.conf", resolv),
        ("shells", format!("{shell}\n")),
    ] {
        file(lower.join("etc").join(name), text.as_bytes())?;
    }
    // Public system data that programs expect. Missing files are fine.
    for name in ["localtime", "ld.so.cache", "services", "protocols"] {
        if let Ok(f) = fs::File::open(Path::new("/etc").join(name)) {
            let mut data = Vec::new();
            f.take(1 << 20)
                .read_to_end(&mut data)
                .ctx("copy system data")?;
            file(lower.join("etc").join(name), &data)?;
        }
    }
    Ok(())
}

/// Checks the finished root from the inside.
fn verify(plan: &Plan) -> Res<()> {
    let table = fs::read_to_string("/proc/self/mountinfo").ctx("inspect mounts")?;
    let mut seen = 0;
    for l in table.lines() {
        let f: Vec<&str> = l.split(' ').collect();
        let (Some(at), Some(options)) = (f.get(4), f.get(5)) else {
            return Err("unreadable mount table".into());
        };
        let has = |o: &str| options.split(',').any(|x| x == o);
        if !has("nosuid") {
            return Err(format!("mount {at} permits set-user-ID programs"));
        }
        if plan.exports.iter().any(|e| e.destination == Path::new(at)) {
            seen += 1;
            if !has("ro") {
                return Err(format!("export {at} is writable"));
            }
        }
    }
    if seen != plan.exports.len() {
        return Err("an export is missing or mounted twice".into());
    }
    if fs::read_link("/proc/self").ctx("inspect /proc")? != Path::new("1") {
        return Err("/proc does not belong to this cage".into());
    }
    Ok(())
}
