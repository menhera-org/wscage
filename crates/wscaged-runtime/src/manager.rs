//! The privileged manager: one thread, one poll loop. It starts every other process, decides on
//! every request from its own state and reclaims whatever ends.

use crate::admin::{self, Reply, Row};
use crate::cage::{self, FromInit, Plan, ToInit};
use crate::cgroup;
use crate::config::{Config, Endpoint, Principal, Profile};
use crate::dial::{self, Connected, Egress};
use crate::dns;
use crate::proto::*;
use crate::role::{self, Accounts, log};
use crate::site::{self, Purpose, RUN_DIR, STATE_DIR, Site};
use crate::slot::{self, Entry, Net, State};
use crate::trusted;
use rustix::event::{PollFd, PollFlags, Timespec};
use serde::de::DeserializeOwned;
use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wscage_protocol::msg::valid_term;
use wscage_protocol::names;
use wscaged_linux::nft::Acl;
use wscaged_linux::process::{self, Child};
use wscaged_linux::seccomp::Role;
use wscaged_linux::sock::{self, Kind};
use wscaged_linux::{Context as _, Res, ipc, ns, privilege};

type Uuid = [u8; 16];

const OPEN_LIMIT: Duration = Duration::from_secs(15);
const DIAL_LIMIT: Duration = Duration::from_secs(5);
/// Candidates per name.
const MAX_CANDIDATES: usize = 8;
const RECLAIM_LIMIT: Duration = Duration::from_secs(10);
/// Time for sessions to finish after SIGTERM.
const DRAIN_LIMIT: Duration = Duration::from_secs(30);
const PARTICIPANT_LIMIT: Duration = Duration::from_secs(10);
const ACTIVATED: &str = "/var/lib/wscaged/activated";

/// Descriptors of a frontend process.
pub struct FrontendStart {
    pub ctl: OwnedFd,
    pub tcp: OwnedFd,
    /// The QUIC socket of a TLS ingress.
    pub udp: Option<OwnedFd>,
}

/// Descriptors of the authenticator: one channel per frontend, in order.
pub struct AuthStart {
    pub ctl: OwnedFd,
    pub key: OwnedFd,
    pub frontends: Vec<OwnedFd>,
}

/// Descriptors of a connection worker.
pub struct WorkerStart {
    pub ctl: OwnedFd,
    /// Delivers the traffic secrets and the message channel, once.
    pub handoff: OwnedFd,
    pub limit: u16,
}

/// Entry points that run in unprivileged processes after the privilege drop.
#[derive(Clone, Copy)]
pub struct Roles {
    pub frontend: fn(FrontendStart) -> Res<()>,
    pub auth: fn(AuthStart) -> Res<()>,
    pub worker: fn(WorkerStart) -> Res<()>,
}

/// A long-lived role and when to replace it.
struct Service {
    child: Child,
    ctl: OwnedFd,
}

#[derive(Default)]
struct Retry {
    at: Option<Instant>,
    failures: u32,
}

impl Retry {
    fn schedule(&mut self) {
        self.failures += 1;
        self.at = Some(Instant::now() + Duration::from_secs(1 << self.failures.min(5)));
    }

    fn due(&self) -> bool {
        self.at.is_some_and(|t| t <= Instant::now())
    }
}

struct Frontend {
    ingress: Endpoint,
    service: Option<Service>,
    retry: Retry,
}

struct Conn {
    id: String,
    child: Child,
    ctl: OwnedFd,
    binding: Binding,
    profile: String,
    principal: String,
    cgroup: PathBuf,
    /// The worker is gone or was told to go.
    closing: bool,
}

enum Step {
    Building,
    Starting(OwnedFd),
    Resolving,
    Dialing {
        left: VecDeque<IpAddr>,
        to: IpAddr,
    },
    /// The relay starts. Holds the worker's end of its channel.
    Relaying(OwnedFd),
    Running,
    Draining(Instant),
    Quarantined(String),
}

struct Session {
    entry: Entry,
    conn: u64,
    channel: u32,
    request: Request,
    step: Step,
    ctl: Option<OwnedFd>,
    /// Every process of this session, for reaping.
    children: Vec<Child>,
    deadline: Option<Instant>,
    /// Whether the worker still expects news about this channel.
    attached: bool,
    /// Counted as a live stream.
    live: bool,
    peer: Option<SocketAddr>,
    started: Instant,
    started_at: u64,
    idle_since: Instant,
    traffic: (u64, u64),
}

impl Session {
    fn finished(&self) -> bool {
        matches!(self.step, Step::Draining(_) | Step::Quarantined(_))
    }
}

#[derive(Default, Clone, Copy)]
struct Counters {
    accepted: u64,
    failed: u64,
    cleanup_failures: u64,
}

enum Source {
    Signal,
    AdminListener,
    Admin(usize),
    Frontend(usize),
    Auth,
    Worker(u64),
    Session(u64),
}

pub struct Manager {
    base: PathBuf,
    roles: Roles,
    accounts: Accounts,
    site: Site,
    cgroup: PathBuf,
    boot: String,
    net: Net,
    egress: Vec<Egress>,
    /// Why an egress or the terminal runtime is unusable.
    egress_faults: HashMap<String, String>,
    terminal_fault: Option<String>,
    frontends: Vec<Frontend>,
    auth: Option<Service>,
    auth_retry: Retry,
    /// Messages that arrived while waiting for something else.
    backlog: VecDeque<FromAuth>,
    conns: HashMap<u64, Conn>,
    sessions: HashMap<u64, Session>,
    slots: Vec<State>,
    next: u64,
    counters: HashMap<Uuid, Counters>,
    dirty: bool,
    pushed: Instant,
    signals: OwnedFd,
    admin: OwnedFd,
    calls: Vec<(OwnedFd, u32, Instant)>,
    /// Set after SIGTERM: when to stop waiting.
    draining: Option<Instant>,
    /// Only diagnostics are served, because site settings are missing.
    awaiting_setup: bool,
    _lock: std::fs::File,
}

/// Receives one message before `until`. `None` if the other side is gone.
fn await_msg<T: DeserializeOwned>(fd: &OwnedFd, until: Instant) -> Res<Option<T>> {
    if !admin::wait(fd, until)? {
        return Err("timed out".into());
    }
    match ipc::recv::<T>(fd, false) {
        Ok(m) => Ok(m.map(|m| m.0)),
        Err(e) if e.kind() == ErrorKind::ConnectionReset => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Creates the runtime directories of this boot.
pub fn prepare_run_dir(operators: Option<u32>) -> Res<()> {
    use std::os::unix::fs::{PermissionsExt as _, chown};
    let set = |p: &Path, mode| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).ctx(p.display())
    };
    trusted::open_dir(Path::new(role::EMPTY), trusted::Missing::Create)?;
    set(Path::new(role::EMPTY), 0o555)?;
    if let Some(g) = operators {
        chown(RUN_DIR, Some(0), Some(g)).ctx("own runtime directory")?;
        set(Path::new(RUN_DIR), 0o750)?;
    }
    Ok(())
}

/// Tells a service manager about the state of this process, if there is one.
fn notify(state: &str) {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let addr = match path.to_string_lossy().strip_prefix('@') {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(&path),
    };
    let sent = addr.and_then(|a| UnixDatagram::unbound()?.send_to_addr(state.as_bytes(), &a));
    if let Err(e) = sent {
        log("notify-failed", &[("error", &e)]);
    }
}

/// Binds the sockets of one ingress in its namespace: TCP, and UDP with TLS. Without `listen` they
/// stay closed, which is enough to test the settings.
pub fn bind_ingress(e: &Endpoint, listen: bool) -> Res<(OwnedFd, Option<OwnedFd>)> {
    let ns = e.netns.as_deref().map(ns::named_net).transpose()?;
    let (_, fds) = process::isolated(|| {
        ns.as_ref().map_or(Ok(()), ns::enter_net)?;
        let tcp = e.local.bind(Kind::Stream, e.port)?;
        if listen {
            sock::listen(&tcp)?;
        }
        let mut fds = vec![tcp];
        if e.tls.is_some() {
            fds.push(e.local.bind(Kind::Datagram, e.port)?);
        }
        Ok(((), fds))
    })
    .map_err(|m| format!("ingress.{}: {m}", e.name))?;
    let mut fds = fds.into_iter();
    Ok((fds.next().ok_or("no listener")?, fds.next()))
}

/// Starts a terminal's processes up to the point where init waits for `Start`.
struct Launch<'a> {
    config: &'a Config,
    net: &'a Net,
    exports: &'a [site::Export],
}

impl Launch<'_> {
    fn cage(
        &self,
        e: &Entry,
        acl: &Acl,
        term: &str,
        cols: u16,
        rows: u16,
    ) -> Res<(Child, OwnedFd)> {
        let c = self.config;
        let plan = Plan {
            exports: self.exports.to_vec(),
            shell: c.runtime.shell.clone(),
            addresses: slot::addresses(&c.network, e.slot),
            dns: dns::for_cages(&c.network),
            term: term.into(),
            cols,
            rows,
        };
        let group = cgroup::create(&e.cgroup, cgroup::TERMINAL)?;
        let (ours, theirs) = ipc::pair().ctx("setup channel")?;
        let child = process::spawn(cage::NAMESPACES, Some(group.as_fd()), || {
            cage::init(&plan, &theirs)
        })
        .ctx("start cage")?;
        let prepared = (|| {
            ns::write_id_maps(
                child.pid,
                slot::ids(c.runtime.uid_start, e.slot),
                slot::ids(c.runtime.gid_start, e.slot),
            )?;
            self.net.connect(&c.network, e.slot, child.pid, acl)?;
            ipc::send(&ours, &ToInit::Prepared, &[], false).ctx("setup channel")
        })();
        if let Err(e) = prepared {
            // The caller reclaims the cgroup. This process is still blocked and holds nothing.
            let _ = child.kill(libc::SIGKILL);
            let _ = child.reap(true);
            return Err(e);
        }
        Ok((child, ours))
    }
}

/// Runs one disposable cage without network access: starts the shell, has it exit and reclaims
/// everything.
pub fn probe_terminal(
    site: &Site,
    root: &Path,
    net: &Net,
    egress: &[Egress],
    boot: &str,
) -> Res<()> {
    let entry = Entry {
        session: site::new_id(),
        slot: 0,
        boot: boot.into(),
        cgroup: root.join("connections").join("probe"),
        terminal: true,
        egress: None,
    };
    entry.save()?;
    let until = Instant::now() + Duration::from_secs(20);
    let mut child = None;
    let result = (|| {
        let launch = Launch {
            config: &site.config,
            net,
            exports: &site.exports,
        };
        let (c, ctl) = launch.cage(&entry, &Acl::default(), "dumb", 80, 24)?;
        child = Some(c);
        let next = |want: &str| -> Res<(FromInit, Vec<OwnedFd>)> {
            if !admin::wait(&ctl, until)? {
                return Err(format!("the cage did not reach the state {want}"));
            }
            match ipc::recv(&ctl, true)
                .ctx("setup channel")?
                .ok_or("the cage ended early")?
            {
                (FromInit::Failed(e), _) => Err(e),
                m => Ok(m),
            }
        };
        let (FromInit::Built, mut fds) = next("built")? else {
            return Err("unexpected cage state".into());
        };
        let pty = fds.pop().ok_or("the cage sent no terminal")?;
        ipc::send(&ctl, &ToInit::Start, &[], true).ctx("setup channel")?;
        let (FromInit::Started, _) = next("started")? else {
            return Err("unexpected cage state".into());
        };
        rustix::io::write(&pty, b"exec 2>/dev/null; id -u >/dev/null && exit 42\n")
            .ctx("write to probe")?;
        // The little that the shell prints fits into the terminal's buffer.
        match next("exited")?.0 {
            FromInit::Exited(42) => Ok(()),
            other => Err(format!(
                "the shell did not run the probe command: {other:?}"
            )),
        }
    })();
    cgroup::kill(&entry.cgroup)?;
    if !slot::wait_empty(&entry.cgroup, Duration::from_secs(5)) {
        return Err("the probe's processes did not end".into());
    }
    if let Some(c) = child {
        c.reap(true).ctx("reap probe")?;
    }
    net.release(&entry, &site.config.network, egress)
        .map_err(|e| format!("reclaim probe: {e}"))?;
    result
}

/// Unprivileged process that ends with its role function's result.
fn start_role(
    flags: u64,
    group: &OwnedFd,
    id: role::Id,
    kind: Role,
    keep: &[&OwnedFd],
    run: impl FnOnce() -> Res<()>,
) -> Res<Child> {
    process::spawn(flags, Some(group.as_fd()), || {
        match role::enter(id, kind, keep).and_then(|()| run()) {
            Ok(()) => 0,
            Err(e) => {
                log(
                    "role-failed",
                    &[("role", &format!("{kind:?}")), ("error", &e)],
                );
                1
            }
        }
    })
    .ctx("start process")
}

/// Whether the packaged first start may serve diagnostics only.
fn may_await_setup(site: &Site) -> bool {
    let c = &site.config;
    let [p] = &c.profiles[..] else { return false };
    let [i] = &c.active_ingress()[..] else {
        return false;
    };
    std::env::var("WSCAGED_ALLOW_INITIAL_SETUP").is_ok_and(|v| v == "1")
        && !Path::new(ACTIVATED).exists()
        && p.name == "default"
        && i.name == "default"
        && i.tls.is_none()
        && i.netns.is_none()
        && i.local.device.is_none()
        && (i.local.address, i.port) == (std::net::Ipv4Addr::LOCALHOST.into(), 10987)
}

/// Runs the server in the foreground until a signal ends it.
pub fn serve(base: &Path, roles: Roles) -> Res<()> {
    if !rustix::process::geteuid().is_root() {
        return Err("serve needs root; its network-facing processes drop all privileges".into());
    }
    privilege::clear_groups()?;
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    process::set_rlimit(libc::RLIMIT_NOFILE as i32, 16384).ctx("raise descriptor limit")?;
    let signals = process::signalfd(&[libc::SIGCHLD, libc::SIGTERM, libc::SIGINT, libc::SIGHUP])
        .ctx("signalfd")?;
    let lock = site::manager_lock()?.ok_or("another instance of the server is running")?;
    let (mut site, mut fds) = site::read(base, Purpose::Activate)?;
    site.generation = 1;
    let c = &site.config;
    let accounts = Accounts::lookup(&c.gateway_user)?;
    prepare_run_dir(accounts.operators)?;
    let unfinished = site.unfinished();
    let awaiting_setup = !unfinished.is_empty();
    if awaiting_setup {
        let what = unfinished.join("; ");
        if !may_await_setup(&site) {
            return Err(format!("the site configuration is unfinished: {what}"));
        }
        log("awaiting-site-configuration", &[("missing", &what)]);
    } else {
        accounts.check_leases(c.runtime.uid_start, c.runtime.gid_start, c.runtime.slots)?;
    }
    let root = cgroup::locate(&c.runtime.cgroup_root)?;
    cgroup::adopt(&root)?;
    let egress = c
        .active_egress()
        .iter()
        .map(Egress::open)
        .collect::<Res<Vec<_>>>()?;
    let net = Net::open()?;
    let slots = slot::reconcile(&root, &c.runtime, &c.network, &net, &egress)?;
    let mut egress_faults = HashMap::new();
    for g in &egress {
        if let Err(e) = g.probe() {
            log(
                "egress-unavailable",
                &[("egress", &g.endpoint.name), ("error", &e)],
            );
            egress_faults.insert(g.endpoint.name.clone(), e);
        }
    }
    let boot = slot::boot_id()?;
    let mut terminal_fault = None;
    if awaiting_setup {
        terminal_fault = Some("awaiting site configuration".to_string());
    } else {
        // Also without a terminal profile, because a reload can add one.
        let probe = net.set_nat(&c.network).and_then(|()| {
            if !c.profiles.iter().any(|p| p.terminal) {
                Ok(())
            } else if matches!(slots[0], State::Free) {
                probe_terminal(&site, &root, &net, &egress, &boot)
            } else {
                Err("slot 0 is quarantined".into())
            }
        });
        if let Err(e) = probe {
            log("terminal-unavailable", &[("error", &e)]);
            terminal_fault = Some(e);
        }
    }
    let frontends: Vec<Frontend> = c
        .active_ingress()
        .into_iter()
        .map(|ingress| Frontend {
            ingress,
            service: None,
            retry: Retry::default(),
        })
        .collect();
    let admin = admin::listen(accounts.operators)?;
    let mut m = Manager {
        base: base.into(),
        roles,
        accounts,
        cgroup: root,
        boot,
        net,
        egress,
        egress_faults,
        terminal_fault,
        frontends,
        auth: None,
        auth_retry: Retry::default(),
        backlog: VecDeque::new(),
        conns: HashMap::new(),
        sessions: HashMap::new(),
        slots,
        next: 1,
        counters: HashMap::new(),
        dirty: false,
        pushed: Instant::now(),
        signals,
        admin,
        calls: Vec::new(),
        draining: None,
        awaiting_setup,
        site,
        _lock: lock,
    };
    if !awaiting_setup
        && !m
            .site
            .config
            .profiles
            .iter()
            .any(|p| m.health(p) != Health::Unavailable)
    {
        return Err("no profile has a usable mode".into());
    }
    let key = fds.remove(0);
    let mut fds = fds.into_iter();
    for i in 0..m.frontends.len() {
        let tls = m.frontends[i].ingress.tls.is_some();
        let credentials: Vec<OwnedFd> = fds.by_ref().take(if tls { 2 } else { 0 }).collect();
        m.start_frontend(i, &credentials)?;
    }
    if !awaiting_setup {
        m.start_auth(key)?;
        // From now on the packaged first-start exception no longer applies.
        trusted::write(Path::new(ACTIVATED), b"", 0o600, false)?;
    }
    m.push_counters();
    log("ready", &[("generation", &m.site.generation)]);
    notify(if awaiting_setup {
        "READY=1\nSTATUS=Awaiting site configuration"
    } else {
        "READY=1\nSTATUS=Serving"
    });
    let result = m.run();
    notify("STOPPING=1");
    m.shut_down();
    result
}

/// Tests everything that [`serve`] needs, without listening or admitting anyone. `credentials`
/// validates a certificate chain and its private key. Returns remarks for the operator.
pub fn check(
    base: &Path,
    credentials: impl Fn(OwnedFd, OwnedFd) -> Res<String>,
) -> Res<Vec<String>> {
    if !rustix::process::geteuid().is_root() {
        return Err("check needs root".into());
    }
    let (site, fds) = site::read(base, Purpose::Check)?;
    let mut notes = site.notes.clone();
    let c = &site.config;
    let mut fds = fds.into_iter().skip(1);
    for i in c.active_ingress().iter().filter(|i| i.tls.is_some()) {
        let (chain, key) = fds
            .next()
            .zip(fds.next())
            .ok_or("missing TLS credentials")?;
        let fingerprint =
            credentials(chain, key).map_err(|e| format!("ingress.{}: {e}", i.name))?;
        notes.push(format!("ingress.{}: certificate {fingerprint}", i.name));
    }
    let accounts = Accounts::lookup(&c.gateway_user)?;
    let missing = site.unfinished();
    if !missing.is_empty() {
        let missing = missing.join("; ");
        if !may_await_setup(&site) {
            return Err(format!("the site configuration is unfinished: {missing}"));
        }
        notes.push(format!("awaiting site configuration: {missing}"));
        return Ok(notes);
    }
    accounts.check_leases(c.runtime.uid_start, c.runtime.gid_start, c.runtime.slots)?;
    let Some(_lock) = site::manager_lock()? else {
        notes.push("a server is running; only its configuration was checked".into());
        return Ok(notes);
    };
    privilege::clear_groups()?;
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    prepare_run_dir(accounts.operators)?;
    for i in &c.active_ingress() {
        bind_ingress(i, false)?;
    }
    let root = cgroup::locate(&c.runtime.cgroup_root)?;
    cgroup::adopt(&root)?;
    let egress = c
        .active_egress()
        .iter()
        .map(Egress::open)
        .collect::<Res<Vec<_>>>()?;
    let net = Net::open()?;
    slot::reconcile(&root, &c.runtime, &c.network, &net, &egress)?;
    let mut faults: HashMap<&str, String> = HashMap::new();
    for g in &egress {
        if let Err(e) = g.probe() {
            notes.push(format!("DEGRADED: egress.{}: {e}", g.endpoint.name));
            faults.insert(&g.endpoint.name, e);
        }
    }
    let mut terminal = c.profiles.iter().any(|p| p.terminal);
    if terminal {
        let boot = slot::boot_id()?;
        let probe = net
            .set_nat(&c.network)
            .and_then(|()| probe_terminal(&site, &root, &net, &egress, &boot));
        net.clear_nat()?;
        if let Err(e) = probe {
            notes.push(format!("DEGRADED: terminals: {e}"));
            terminal = false;
        }
        if dns::for_cages(&c.network).is_empty() {
            notes.push(
                "terminals cannot resolve names, because the host has no resolver that they can \
                 reach; set network.dns"
                    .into(),
            );
        }
        let forwarding = |f: &str| std::fs::read_to_string(f).is_ok_and(|v| v.trim() != "0");
        for (pool, f) in [
            (&c.network.ipv4_pool, "/proc/sys/net/ipv4/ip_forward"),
            (
                &c.network.ipv6_pool,
                "/proc/sys/net/ipv6/conf/all/forwarding",
            ),
        ] {
            if pool.is_some() && !forwarding(f) {
                notes.push(format!(
                    "terminals have no network beyond this host, because {f} is 0"
                ));
            }
        }
    }
    let usable = |p: &Profile| {
        p.terminal && terminal || !p.acl.allow.is_empty() && !faults.contains_key(p.egress.as_str())
    };
    if !c.profiles.iter().any(usable) {
        return Err(format!(
            "no profile has a usable mode\n{}",
            notes.join("\n")
        ));
    }
    Ok(notes)
}

impl Manager {
    // ---- Public snapshots ----

    fn health(&self, p: &Profile) -> Health {
        if self.awaiting_setup {
            return Health::Unavailable;
        }
        if self.draining.is_some() {
            return Health::Draining;
        }
        let mut modes = Vec::new();
        if p.terminal {
            modes.push(self.terminal_fault.is_none());
        }
        if !p.acl.allow.is_empty() {
            modes.push(!self.egress_faults.contains_key(&p.egress));
        }
        match (modes.contains(&true), modes.contains(&false)) {
            (true, false) => Health::Ready,
            (true, true) => Health::Degraded,
            _ => Health::Unavailable,
        }
    }

    fn public_profiles(&self, ingress: &str) -> Vec<PublicProfile> {
        let live = |p: &Profile, pty: bool| {
            let of = |s: &&Session| {
                let c = self.conns.get(&s.conn);
                s.live
                    && matches!(s.request, Request::Pty { .. }) == pty
                    && c.is_some_and(|c| c.binding.uuid == p.uuid)
            };
            self.sessions.values().filter(of).count() as u64
        };
        let on_ingress = self
            .site
            .config
            .profiles
            .iter()
            .filter(|p| p.ingress == ingress);
        on_ingress
            .map(|p| {
                let health = self.health(p);
                let n = self.counters.get(&p.uuid).copied().unwrap_or_default();
                PublicProfile {
                    uuid: p.uuid,
                    accepting: matches!(health, Health::Ready | Health::Degraded)
                        && self.auth.is_some()
                        && self.conns.len() < self.site.config.max_connections as usize,
                    health,
                    connections: self
                        .conns
                        .values()
                        .filter(|c| c.binding.uuid == p.uuid && !c.closing)
                        .count() as u64,
                    ptys: live(p, true),
                    tcps: live(p, false),
                    accepted: n.accepted,
                    failed: n.failed,
                    cleanup_failures: n.cleanup_failures,
                }
            })
            .collect()
    }

    fn push_counters(&mut self) {
        self.dirty = false;
        self.pushed = Instant::now();
        for i in 0..self.frontends.len() {
            let Some(s) = &self.frontends[i].service else {
                continue;
            };
            let blob = ipc::blob(&self.public_profiles(&self.frontends[i].ingress.name));
            let sent = blob.and_then(|b| {
                ipc::send(&s.ctl, &ToFrontend::Counters, &[b.as_fd()], false).ctx("send")
            });
            // A full queue means that the frontend is behind. Try again later.
            self.dirty |= sent.is_err();
        }
    }

    fn public_site(&self, site: &Site, ingress: &Endpoint) -> PublicSite {
        let mut profiles = self.public_profiles(&ingress.name);
        profiles.retain(|p| site.config.profile_by_uuid(&p.uuid).is_some());
        for p in site
            .config
            .profiles
            .iter()
            .filter(|p| p.ingress == ingress.name)
        {
            if !profiles.iter().any(|q| q.uuid == p.uuid) {
                profiles.push(PublicProfile {
                    uuid: p.uuid,
                    health: self.health(p),
                    accepting: false,
                    connections: 0,
                    ptys: 0,
                    tcps: 0,
                    accepted: 0,
                    failed: 0,
                    cleanup_failures: 0,
                });
            }
        }
        let host_keys = [&site.host_key]
            .into_iter()
            .chain(&site.next_host_keys)
            .cloned()
            .collect();
        PublicSite {
            port: ingress.port,
            profiles,
            host_keys,
        }
    }

    fn auth_policy(&self, site: &Site) -> AuthPolicy {
        let c = &site.config;
        let routes = |f: &Frontend| {
            let on = c.profiles.iter().filter(|p| p.ingress == f.ingress.name);
            on.map(|p| (p.uuid, p.max_channels)).collect()
        };
        let grants = |k: &site::ClientKey| {
            let p = c.principal(&k.principal);
            let names = p.into_iter().flat_map(|p| &p.profiles);
            (
                k.key.clone(),
                names.filter_map(|n| Some(c.profile(n)?.uuid)).collect(),
            )
        };
        AuthPolicy {
            generation: site.generation,
            ingress: self.frontends.iter().map(routes).collect(),
            clients: site.clients.iter().map(grants).collect(),
            max_pending: (2 * c.max_connections as usize).clamp(16, 256),
        }
    }

    // ---- Long-lived roles ----

    /// Sends a public snapshot and waits for the frontend's verdict on it.
    fn prepare_frontend(
        &self,
        s: &Service,
        public: &PublicSite,
        tls: &[OwnedFd],
    ) -> Res<Option<String>> {
        let blob = ipc::blob(public)?;
        let mut fds: Vec<BorrowedFd<'_>> = vec![blob.as_fd()];
        fds.extend(tls.iter().map(|f| f.as_fd()));
        ipc::send(&s.ctl, &ToFrontend::Prepare, &fds, true).ctx("send to frontend")?;
        let until = Instant::now() + PARTICIPANT_LIMIT;
        match await_msg(&s.ctl, until).map_err(|e| format!("frontend: {e}"))? {
            Some(FromFrontend::Prepared(r)) => r,
            _ => Err("the frontend ended".into()),
        }
    }

    fn start_frontend(&mut self, i: usize, tls: &[OwnedFd]) -> Res<()> {
        let ingress = self.frontends[i].ingress.clone();
        let (tcp, udp) = bind_ingress(&ingress, true)?;
        let (ctl, theirs) = ipc::pair().ctx("control channel")?;
        let group = cgroup::create(&self.cgroup.join(format!("frontend-{i}")), cgroup::FRONTEND)?;
        let mut keep = vec![&theirs, &tcp];
        keep.extend(&udp);
        // The copies of these numbers in the child are what it owns afterwards.
        let start = || FrontendStart {
            ctl: theirs.try_clone().expect("within the descriptor limit"),
            tcp: tcp.try_clone().expect("within the descriptor limit"),
            udp: udp
                .as_ref()
                .map(|u| u.try_clone().expect("within the descriptor limit")),
        };
        let run = self.roles.frontend;
        let child = start_role(
            0,
            &group,
            self.accounts.frontend,
            Role::Frontend,
            &keep,
            || run(start()),
        )?;
        drop((theirs, tcp, udp));
        let s = Service { child, ctl };
        let result: Res<_> = (|| {
            let certificate =
                self.prepare_frontend(&s, &self.public_site(&self.site, &ingress), tls)?;
            ipc::send(&s.ctl, &ToFrontend::Commit, &[], true).ctx("send to frontend")?;
            match await_msg(&s.ctl, Instant::now() + PARTICIPANT_LIMIT)? {
                Some(FromFrontend::Ready) => Ok(certificate),
                _ => Err("the frontend did not start".into()),
            }
        })();
        match result {
            Ok(certificate) => {
                let certificate = certificate.unwrap_or_else(|| "none".into());
                log(
                    "listening",
                    &[
                        ("ingress", &ingress.name),
                        ("address", &ingress.local.address),
                        ("port", &ingress.port),
                        ("certificate", &certificate),
                    ],
                );
                if let Some(a) = &self.auth {
                    let (f, b) = ipc::pair().ctx("authentication channel")?;
                    ipc::send(&s.ctl, &ToFrontend::Authenticator, &[f.as_fd()], true)
                        .ctx("send to frontend")?;
                    ipc::send(&a.ctl, &ToAuth::Frontend(i as u32), &[b.as_fd()], true)
                        .ctx("send to authenticator")?;
                }
                self.frontends[i].service = Some(s);
                self.frontends[i].retry = Retry::default();
                self.dirty = true;
                Ok(())
            }
            Err(e) => {
                let _ = s.child.kill(libc::SIGKILL);
                let _ = s.child.reap(true);
                Err(format!("ingress.{}: {e}", ingress.name))
            }
        }
    }

    fn start_auth(&mut self, key: OwnedFd) -> Res<()> {
        let (ctl, theirs) = ipc::pair().ctx("control channel")?;
        let mut ours = Vec::new();
        let mut frontends = Vec::new();
        for _ in &self.frontends {
            let (a, b) = ipc::pair().ctx("authentication channel")?;
            ours.push(a);
            frontends.push(b);
        }
        let group = cgroup::create(&self.cgroup.join("authenticator"), cgroup::AUTHENTICATOR)?;
        let mut keep = vec![&theirs, &key];
        keep.extend(&frontends);
        let dup = |f: &OwnedFd| f.try_clone().expect("within the descriptor limit");
        let start = || AuthStart {
            ctl: dup(&theirs),
            key: dup(&key),
            frontends: frontends.iter().map(dup).collect(),
        };
        let run = self.roles.auth;
        let child = start_role(0, &group, self.accounts.auth, Role::Sealed, &keep, || {
            run(start())
        })?;
        drop((theirs, key, frontends));
        let s = Service { child, ctl };
        let result: Res<_> = (|| {
            let until = Instant::now() + PARTICIPANT_LIMIT;
            let Some(FromAuth::Ready) = await_msg(&s.ctl, until)? else {
                return Err("it ended".to_string());
            };
            let blob = ipc::blob(&self.auth_policy(&self.site))?;
            ipc::send(&s.ctl, &ToAuth::Prepare, &[blob.as_fd()], true).ctx("send")?;
            let Some(FromAuth::Prepared(r)) = await_msg(&s.ctl, until)? else {
                return Err("it ended".to_string());
            };
            r?;
            ipc::send(&s.ctl, &ToAuth::Commit, &[], true).ctx("send")?;
            for (f, fd) in self.frontends.iter().zip(&ours) {
                if let Some(f) = &f.service {
                    ipc::send(&f.ctl, &ToFrontend::Authenticator, &[fd.as_fd()], true)
                        .ctx("send")?;
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            let _ = s.child.kill(libc::SIGKILL);
            let _ = s.child.reap(true);
            return Err(format!("authenticator: {e}"));
        }
        self.auth = Some(s);
        self.auth_retry = Retry::default();
        self.dirty = true;
        Ok(())
    }

    /// Replaces roles that ended, through the same path as at startup.
    fn restart_roles(&mut self) {
        if self.draining.is_some()
            || self.awaiting_setup && self.frontends.iter().all(|f| f.service.is_some())
        {
            return;
        }
        let auth = self.auth.is_none() && self.auth_retry.due();
        let due: Vec<usize> = (0..self.frontends.len())
            .filter(|i| self.frontends[*i].service.is_none() && self.frontends[*i].retry.due())
            .collect();
        if !auth && due.is_empty() {
            return;
        }
        let fresh = site::read(&self.base, Purpose::Check).and_then(|(s, fds)| {
            // Only the credentials are taken from disk. Policy changes need a reload.
            if s.host_key != self.site.host_key {
                return Err("the host key on disk differs from the active one".into());
            }
            Ok((s, fds))
        });
        let (candidate, mut fds) = match fresh {
            Ok(f) => f,
            Err(e) => {
                log("restart-failed", &[("error", &e)]);
                due.iter().for_each(|i| self.frontends[*i].retry.schedule());
                if auth {
                    self.auth_retry.schedule();
                }
                return;
            }
        };
        let key = fds.remove(0);
        let mut fds = fds.into_iter();
        let mut tls: HashMap<String, Vec<OwnedFd>> = HashMap::new();
        for i in candidate
            .config
            .active_ingress()
            .into_iter()
            .filter(|i| i.tls.is_some())
        {
            tls.insert(i.name, fds.by_ref().take(2).collect());
        }
        for i in due {
            let credentials = tls
                .remove(&self.frontends[i].ingress.name)
                .unwrap_or_default();
            if let Err(e) = self.start_frontend(i, &credentials) {
                log("restart-failed", &[("error", &e)]);
                self.frontends[i].retry.schedule();
            }
        }
        if auth && let Err(e) = self.start_auth(key) {
            log("restart-failed", &[("error", &e)]);
            self.auth_retry.schedule();
        }
    }

    // ---- Connections ----

    /// Checks a verified client against the manager's own state.
    fn admit(&self, b: &Binding) -> Res<(&Profile, &Principal)> {
        let c = &self.site.config;
        if self.draining.is_some() || b.generation != self.site.generation {
            return Err("stale binding".into());
        }
        let ingress = self
            .frontends
            .get(b.ingress as usize)
            .ok_or("unknown ingress")?;
        let profile = c
            .profile_by_uuid(&b.uuid)
            .filter(|p| p.ingress == ingress.ingress.name)
            .ok_or("unknown profile")?;
        let principal = self.site.owner(&b.fingerprint).ok_or("unknown key")?;
        if !principal.profiles.contains(&profile.name) {
            return Err("profile not granted".into());
        }
        if b.limit == 0 || b.limit > profile.max_channels {
            return Err("stream limit exceeds the profile".into());
        }
        if self.conns.len() >= c.max_connections as usize {
            return Err("too many connections".into());
        }
        Ok((profile, principal))
    }

    fn bind(&mut self, b: Binding) {
        let handle = b.handle;
        let result = self
            .admit(&b)
            .map(|(p, q)| (p.name.clone(), q.name.clone()));
        let result = result
            .and_then(|(profile, principal)| self.start_worker(b.clone(), profile, principal));
        let sent = match result {
            Ok(fd) => {
                self.counters.entry(b.uuid).or_default().accepted += 1;
                self.auth
                    .as_ref()
                    .map(|a| ipc::send(&a.ctl, &ToAuth::Granted(handle), &[fd.as_fd()], false))
            }
            Err(e) => {
                self.counters.entry(b.uuid).or_default().failed += 1;
                log(
                    "rejected",
                    &[
                        ("fingerprint", &b.fingerprint),
                        ("peer", &b.peer),
                        ("reason", &e),
                    ],
                );
                self.auth
                    .as_ref()
                    .map(|a| ipc::send(&a.ctl, &ToAuth::Refused(handle), &[], false))
            }
        };
        if let Some(Err(e)) = sent {
            // The worker sees the end of its handoff channel and exits.
            log("authenticator-stuck", &[("error", &e)]);
        }
        self.dirty = true;
    }

    fn start_worker(
        &mut self,
        binding: Binding,
        profile: String,
        principal: String,
    ) -> Res<OwnedFd> {
        let key = self.next;
        self.next += 1;
        let id = site::new_id();
        let cgroup = self.cgroup.join("connections").join(&id);
        let n = u64::from(binding.limit);
        let limits = [
            ("memory.max", (134_217_728 + n * 1_073_741_824).to_string()),
            ("pids.max", (8 + n * 128).to_string()),
        ];
        let limits: Vec<(&str, &str)> = limits.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let started = (|| {
            cgroup::create_parent(&cgroup, &limits)?;
            let group = cgroup::create(&cgroup.join("worker"), cgroup::WORKER)?;
            let (ctl, theirs) = ipc::pair().ctx("control channel")?;
            let (to_worker, handoff) = ipc::pair().ctx("handoff channel")?;
            let dup = |f: &OwnedFd| f.try_clone().expect("within the descriptor limit");
            let start = || WorkerStart {
                ctl: dup(&theirs),
                handoff: dup(&handoff),
                limit: binding.limit,
            };
            let run = self.roles.worker;
            let child = start_role(
                process::NEWPID | process::NEWNS | process::NEWIPC,
                &group,
                self.accounts.worker,
                Role::Sealed,
                &[&theirs, &handoff],
                || run(start()),
            )?;
            Ok((child, ctl, to_worker))
        })();
        let (child, ctl, to_worker) = match started {
            Ok(s) => s,
            Err(e) => {
                let _ = cgroup::remove(&cgroup);
                return Err(e);
            }
        };
        let grant = [
            ("connection", &id as &dyn std::fmt::Display),
            ("principal", &principal),
            ("profile", &profile),
        ];
        let rest = [
            (
                "fingerprint",
                &binding.fingerprint as &dyn std::fmt::Display,
            ),
            ("peer", &binding.peer),
            ("transcript", &binding.transcript),
        ];
        log("connected", &[&grant[..], &rest[..]].concat());
        self.conns.insert(
            key,
            Conn {
                id,
                child,
                ctl,
                binding,
                profile,
                principal,
                cgroup,
                closing: false,
            },
        );
        Ok(to_worker)
    }

    /// Ends a connection and all of its sessions.
    fn close_conn(&mut self, key: u64, why: &str) {
        let Some(c) = self.conns.get_mut(&key) else {
            return;
        };
        if !c.closing {
            c.closing = true;
            log("disconnected", &[("connection", &c.id), ("reason", &why)]);
        }
        let _ = cgroup::kill(&c.cgroup);
        let _ = c.child.kill(libc::SIGKILL);
        let of: Vec<u64> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.conn == key)
            .map(|(k, _)| *k)
            .collect();
        for s in of {
            self.finish(s, None);
        }
        self.dirty = true;
    }

    fn on_worker(&mut self, key: u64) {
        let Some(c) = self.conns.get(&key) else {
            return;
        };
        let msg = match ipc::recv::<FromWorker>(&c.ctl, false) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => return,
            Ok(Some((m, fds))) if fds.is_empty() => m,
            Ok(None) => return self.close_conn(key, "worker ended"),
            _ => return self.close_conn(key, "invalid worker message"),
        };
        if c.closing {
            return;
        }
        let find = |m: &Manager, channel| {
            m.sessions
                .iter()
                .find(|(_, s)| s.conn == key && s.channel == channel && s.attached)
                .map(|(k, _)| *k)
        };
        match msg {
            FromWorker::Open { channel, request } => {
                if find(self, channel).is_some() {
                    return self.close_conn(key, "duplicate channel");
                }
                if let Err(r) = self.open(key, channel, request) {
                    self.tell(key, &ToWorker::Refused { channel, reason: r }, None);
                }
            }
            FromWorker::Close { channel } => {
                if let Some(k) = find(self, channel) {
                    self.sessions.get_mut(&k).expect("just found").attached = false;
                    self.finish(k, None);
                }
            }
            FromWorker::Traffic {
                channel,
                from_client,
                to_client,
            } => {
                if let Some(s) = find(self, channel).and_then(|k| self.sessions.get_mut(&k)) {
                    let proxy = matches!(s.request, Request::Tcp { .. });
                    if from_client != s.traffic.0 || proxy && to_client != s.traffic.1 {
                        s.idle_since = Instant::now();
                    }
                    s.traffic = (from_client, to_client);
                }
            }
        }
    }

    fn tell(&mut self, conn: u64, msg: &ToWorker, fd: Option<&OwnedFd>) {
        let Some(c) = self.conns.get(&conn).filter(|c| !c.closing) else {
            return;
        };
        let fds: Vec<_> = fd.iter().map(|f| f.as_fd()).collect();
        if ipc::send(&c.ctl, msg, &fds, false).is_err() {
            self.close_conn(conn, "worker does not respond");
        }
    }

    // ---- Sessions ----

    fn open(&mut self, conn: u64, channel: u32, request: Request) -> Result<(), Refusal> {
        let c = &self.conns[&conn];
        let config = &self.site.config;
        if self.draining.is_some() {
            return Err(Refusal::Cancelled);
        }
        let profile = config.profile(&c.profile).ok_or(Refusal::Denied)?;
        let principal = self
            .site
            .owner(&c.binding.fingerprint)
            .filter(|p| p.name == c.principal)
            .ok_or(Refusal::Denied)?;
        if !principal.profiles.contains(&profile.name) {
            return Err(Refusal::Denied);
        }
        let terminal = match &request {
            Request::Pty { term, cols, rows } => {
                if !profile.terminal || !valid_term(term) || *cols == 0 || *rows == 0 {
                    return Err(Refusal::Denied);
                }
                if self.terminal_fault.is_some() {
                    return Err(Refusal::Setup);
                }
                true
            }
            Request::Tcp { target, port } => {
                let valid = match target {
                    Target::Name(n) => names::is_canonical_fqdn(n),
                    Target::Ip(a) => profile.acl.permits(*a),
                };
                if !valid || *port == 0 || profile.acl.allow.is_empty() {
                    return Err(Refusal::Denied);
                }
                if self.egress_faults.contains_key(&profile.egress) {
                    return Err(Refusal::Setup);
                }
                false
            }
        };
        let count = |f: &dyn Fn(&Conn) -> bool| {
            let of = |s: &&Session| self.conns.get(&s.conn).is_some_and(f);
            self.sessions.values().filter(of).count()
        };
        let within = |n: usize, max: Option<u32>| max.is_none_or(|m| n < m as usize);
        let own = self.sessions.values().filter(|s| s.conn == conn).count();
        if own >= c.binding.limit.into()
            || !within(self.sessions.len(), Some(config.max_sessions))
            || !within(
                count(&|o| o.principal == c.principal),
                principal.max_sessions,
            )
            || !within(count(&|o| o.profile == c.profile), profile.max_sessions)
        {
            return Err(Refusal::Capacity);
        }
        let slot = self
            .slots
            .iter()
            .position(|s| matches!(s, State::Free))
            .ok_or(Refusal::Capacity)? as u32;
        let id = site::new_id();
        let leaf = format!("{}-{id}", if terminal { "term" } else { "proxy" });
        let entry = Entry {
            session: id,
            slot,
            boot: self.boot.clone(),
            cgroup: c.cgroup.join(leaf),
            terminal,
            egress: (!terminal).then(|| profile.egress.clone()),
        };
        let (acl, egress) = (profile.acl.clone(), profile.egress.clone());
        if let Err(e) = entry.save() {
            log("journal-failed", &[("error", &e)]);
            return Err(Refusal::Setup);
        }
        self.slots[slot as usize] = State::Used;
        let key = self.next;
        self.next += 1;
        self.sessions.insert(
            key,
            Session {
                entry: entry.clone(),
                conn,
                channel,
                request: request.clone(),
                step: Step::Building,
                ctl: None,
                children: Vec::new(),
                deadline: Some(Instant::now() + OPEN_LIMIT),
                attached: true,
                live: false,
                peer: None,
                started: Instant::now(),
                started_at: now_unix(),
                idle_since: Instant::now(),
                traffic: (0, 0),
            },
        );
        let started = match request {
            Request::Pty { term, cols, rows } => {
                let launch = Launch {
                    config: &self.site.config,
                    net: &self.net,
                    exports: &self.site.exports,
                };
                launch
                    .cage(&entry, &acl, &term, cols, rows)
                    .map(|(child, ctl)| {
                        let s = self.sessions.get_mut(&key).expect("just inserted");
                        s.children.push(child);
                        s.ctl = Some(ctl);
                    })
            }
            Request::Tcp { target, .. } => {
                cgroup::create(&entry.cgroup, cgroup::RELAY).and_then(|_| match target {
                    Target::Ip(a) => {
                        self.dial_next(key, [a.to_canonical()].into(), Refusal::Setup);
                        Ok(())
                    }
                    Target::Name(name) => self.resolve(key, &egress, &name),
                })
            }
        };
        if let Err(e) = started {
            self.fail(key, Refusal::Setup, &e);
        }
        Ok(())
    }

    fn egress(&self, name: &str) -> Res<&Egress> {
        self.egress
            .iter()
            .find(|g| g.endpoint.name == name)
            .ok_or_else(|| "unknown egress".into())
    }

    /// Starts one short-lived process in a session's cgroup.
    fn helper(&mut self, key: u64, step: Step, run: impl FnOnce(&OwnedFd) -> u8) -> Res<()> {
        let s = self.sessions.get_mut(&key).ok_or("the session is gone")?;
        let group: OwnedFd = std::fs::File::open(&s.entry.cgroup)
            .ctx("open cgroup")?
            .into();
        let (ctl, theirs) = ipc::pair().ctx("control channel")?;
        let flags = process::NEWPID | process::NEWNS | process::NEWIPC;
        s.children.push(
            process::spawn(flags, Some(group.as_fd()), || run(&theirs)).ctx("start process")?,
        );
        s.ctl = Some(ctl);
        s.step = step;
        Ok(())
    }

    fn resolve(&mut self, key: u64, egress: &str, name: &str) -> Res<()> {
        let g = self.egress(egress)?;
        let local = g.endpoint.local.clone();
        let (servers, socks) = g.resolver_sockets()?;
        let id = self.accounts.resolver;
        self.helper(key, Step::Resolving, |ctl| {
            dial::resolver(id, ctl, name, &local, &servers, socks)
        })
    }

    /// Dials the next permitted candidate, or refuses the stream with `last`.
    fn dial_next(&mut self, key: u64, mut left: VecDeque<IpAddr>, mut last: Refusal) {
        while let Some(to) = left.pop_front() {
            match self.dial(key, to, &left) {
                Ok(true) => return,
                Ok(false) => last = Refusal::Denied,
                Err(e) => {
                    let id = self
                        .sessions
                        .get(&key)
                        .map(|s| s.entry.session.clone())
                        .unwrap_or_default();
                    log("dial-failed", &[("session", &id), ("error", &e)]);
                    last = Refusal::Setup;
                }
            }
        }
        self.fail(key, last, "no candidate address could be reached");
    }

    /// False if the policy forbids this address.
    fn dial(&mut self, key: u64, to: IpAddr, left: &VecDeque<IpAddr>) -> Res<bool> {
        let s = self.sessions.get(&key).ok_or("the session is gone")?;
        let Request::Tcp { port, .. } = s.request else {
            return Err("not a TCP stream".into());
        };
        let conn = self.conns.get(&s.conn).ok_or("the connection is gone")?;
        // Looked up again for each attempt, because a reload may have changed it.
        let p = self
            .site
            .config
            .profile(&conn.profile)
            .ok_or("the profile is gone")?;
        let (slot, deadline) = (s.entry.slot, s.deadline.unwrap_or_else(Instant::now));
        let g = self.egress(&p.egress)?;
        let local = g.endpoint.local.clone();
        if !p.acl.permits(to) || p.acl.deny_host && dial::is_local(to)? {
            return Ok(false);
        }
        if !local.can_reach(to) {
            return Err("the source address cannot reach this address family".into());
        }
        let to = SocketAddr::new(to, port);
        let uid = slot::ids(self.site.config.runtime.uid_start, slot).0;
        let Some(source) = g.prepare(&slot::dial_table(slot), uid, to, p.acl.deny_host)? else {
            return Ok(false);
        };
        let id = self.accounts.connect;
        let step = Step::Dialing {
            left: left.clone(),
            to: to.ip(),
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        // Leave time for the other candidates.
        let limit = if left.is_empty() {
            remaining
        } else {
            DIAL_LIMIT.min(remaining / 2)
        }
        .max(Duration::from_millis(100));
        self.helper(key, step, |ctl| {
            dial::connector(id, ctl, &source, &local, to, limit)
        })?;
        Ok(true)
    }

    fn relay(&mut self, key: u64, tcp: OwnedFd, peer: SocketAddr) -> Res<()> {
        let (ours, theirs) = ipc::pair().ctx("relay channel")?;
        let r = &self.site.config.runtime;
        let slot = self.sessions[&key].entry.slot;
        let id = role::Id {
            uid: slot::ids(r.uid_start, slot).0,
            gid: slot::ids(r.gid_start, slot).0,
        };
        self.helper(key, Step::Relaying(ours), |ctl| {
            dial::relay(id, ctl, &tcp, &theirs)
        })?;
        self.sessions.get_mut(&key).expect("just used").peer = Some(peer);
        Ok(())
    }

    fn on_session(&mut self, key: u64) {
        let Some(s) = self.sessions.get_mut(&key) else {
            return;
        };
        let Some(ctl) = &s.ctl else { return };
        let (conn, channel) = (s.conn, s.channel);
        let mut buf = vec![0; ipc::MAX_PACKET];
        let (n, mut fds) = match ipc::recv_raw(ctl, &mut buf, false) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => return,
            Err(_) => (0, vec![]),
            Ok(r) => r,
        };
        if n == 0 {
            return match &mut s.step {
                Step::Dialing { left, .. } => {
                    let left = std::mem::take(left);
                    self.dial_next(key, left, Refusal::Setup);
                }
                // A relay signals its end to the worker through their own channel.
                Step::Running if matches!(s.request, Request::Tcp { .. }) => self.finish(key, None),
                Step::Running => self.fail(
                    key,
                    Refusal::Cancelled,
                    "the cage ended without an exit report",
                ),
                _ => self.fail(key, Refusal::Setup, "a setup process ended early"),
            };
        }
        let msg = &buf[..n];
        let fail = |e: &str| e.to_string();
        let result: Res<()> = match std::mem::replace(&mut s.step, Step::Building) {
            Step::Building => match (ipc::decode(msg), fds.pop()) {
                (Ok(FromInit::Built), Some(pty)) => {
                    let sent = ipc::send(ctl, &ToInit::Start, &[], false).ctx("setup channel");
                    s.step = Step::Starting(pty);
                    sent
                }
                (Ok(FromInit::Failed(e)), _) => Err(e),
                _ => Err(fail("unexpected message from the cage")),
            },
            Step::Starting(pty) => match ipc::decode(msg) {
                Ok(FromInit::Started) => {
                    self.running(key);
                    self.tell(conn, &ToWorker::Opened { channel }, Some(&pty));
                    Ok(())
                }
                Ok(FromInit::Failed(e)) => Err(e),
                _ => Err(fail("unexpected message from the cage")),
            },
            Step::Resolving => match ipc::decode::<Res<Vec<IpAddr>>>(msg) {
                Ok(Ok(mut list)) => {
                    list.truncate(MAX_CANDIDATES);
                    self.dial_next(key, list.into(), Refusal::Setup);
                    Ok(())
                }
                Ok(Err(e)) => Err(e),
                Err(e) => Err(e.to_string()),
            },
            Step::Dialing { left, to } => match (ipc::decode::<Res<Connected>>(msg), fds.pop()) {
                (Ok(Ok(c)), Some(tcp))
                    if c.peer.ip() == to && sock::peer(&tcp).is_ok_and(|p| p == c.peer) =>
                {
                    match self.still_permitted(conn, to) {
                        true => self.relay(key, tcp, c.peer),
                        false => {
                            self.dial_next(key, left, Refusal::Denied);
                            Ok(())
                        }
                    }
                }
                _ => {
                    self.dial_next(key, left, Refusal::Setup);
                    Ok(())
                }
            },
            Step::Relaying(data) => match ipc::decode::<Res<()>>(msg) {
                Ok(Ok(())) => {
                    self.running(key);
                    self.tell(conn, &ToWorker::Opened { channel }, Some(&data));
                    Ok(())
                }
                Ok(Err(e)) => Err(e),
                Err(e) => Err(e.to_string()),
            },
            Step::Running => {
                let end = match ipc::decode(msg) {
                    Ok(FromInit::Exited(n)) => End::Status(n),
                    Ok(FromInit::Killed(n)) => End::Signal(n),
                    _ => {
                        return self.fail(
                            key,
                            Refusal::Cancelled,
                            "unexpected message from the cage",
                        );
                    }
                };
                self.finish(key, Some(end));
                Ok(())
            }
            other => {
                s.step = other;
                Ok(())
            }
        };
        if let Err(e) = result {
            self.fail(key, Refusal::Setup, &e);
        }
    }

    fn still_permitted(&self, conn: u64, to: IpAddr) -> bool {
        let p = self
            .conns
            .get(&conn)
            .and_then(|c| self.site.config.profile(&c.profile));
        p.is_some_and(|p| {
            p.acl.permits(to) && !(p.acl.deny_host && dial::is_local(to).unwrap_or(true))
        })
    }

    fn running(&mut self, key: u64) {
        let Some(s) = self.sessions.get_mut(&key) else {
            return;
        };
        s.step = Step::Running;
        s.deadline = None;
        s.live = true;
        s.idle_since = Instant::now();
        let kind = if s.entry.terminal {
            "terminal"
        } else {
            "proxy"
        };
        let c = &self.conns[&s.conn];
        log(
            "session-started",
            &[
                ("session", &s.entry.session),
                ("connection", &c.id),
                ("kind", &kind),
                ("principal", &c.principal),
                ("profile", &c.profile),
            ],
        );
        self.dirty = true;
    }

    /// Reports a refusal or an abnormal end to the worker and reclaims the session.
    fn fail(&mut self, key: u64, reason: Refusal, why: &str) {
        let Some(s) = self.sessions.get_mut(&key) else {
            return;
        };
        if s.finished() {
            return;
        }
        log(
            "session-failed",
            &[("session", &s.entry.session), ("reason", &why)],
        );
        let (conn, channel, attached) = (s.conn, s.channel, std::mem::take(&mut s.attached));
        self.finish(key, None);
        if attached {
            self.tell(conn, &ToWorker::Refused { channel, reason }, None);
        }
    }

    /// Starts reclaiming a session. Repeated calls have no effect.
    fn finish(&mut self, key: u64, end: Option<End>) {
        let Some(s) = self.sessions.get_mut(&key) else {
            return;
        };
        if s.finished() {
            return;
        }
        s.step = Step::Draining(Instant::now() + RECLAIM_LIMIT);
        s.live = false;
        s.ctl = None;
        s.deadline = None;
        if let Err(e) = cgroup::kill(&s.entry.cgroup) {
            log(
                "kill-failed",
                &[("session", &s.entry.session), ("error", &e)],
            );
        }
        let (conn, channel) = (s.conn, s.channel);
        log("session-ended", &[("session", &s.entry.session)]);
        if let Some(end) = end {
            self.tell(conn, &ToWorker::Exited { channel, end }, None);
        }
        self.dirty = true;
    }

    /// Releases sessions and connections whose processes are gone.
    fn reclaim(&mut self) {
        let draining: Vec<u64> = self
            .sessions
            .iter()
            .filter(|(_, s)| matches!(s.step, Step::Draining(_)))
            .map(|(k, _)| *k)
            .collect();
        for key in draining {
            let s = self.sessions.get_mut(&key).expect("listed above");
            s.children
                .retain(|c| !matches!(c.reap(false), Ok(Some(_)) | Err(_)));
            let Step::Draining(until) = s.step else {
                continue;
            };
            let result = if !s.children.is_empty() || cgroup::populated(&s.entry.cgroup) {
                if Instant::now() < until {
                    continue;
                }
                Err("its processes did not end".to_string())
            } else {
                self.net
                    .release(&s.entry, &self.site.config.network, &self.egress)
            };
            match result {
                Ok(()) => {
                    self.slots[s.entry.slot as usize] = State::Free;
                    self.sessions.remove(&key);
                }
                Err(e) => {
                    log(
                        "quarantine",
                        &[
                            ("session", &s.entry.session),
                            ("slot", &s.entry.slot),
                            ("reason", &e),
                        ],
                    );
                    self.slots[s.entry.slot as usize] = State::Quarantined(e.clone());
                    s.step = Step::Quarantined(e);
                    if let Some(c) = self.conns.get(&s.conn) {
                        self.counters
                            .entry(c.binding.uuid)
                            .or_default()
                            .cleanup_failures += 1;
                    }
                }
            }
            self.dirty = true;
        }
        let closing: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| c.closing)
            .map(|(k, _)| *k)
            .collect();
        for key in closing {
            if self.sessions.values().any(|s| s.conn == key) {
                continue;
            }
            let c = &self.conns[&key];
            if matches!(c.child.reap(false), Ok(None)) || cgroup::populated(&c.cgroup) {
                continue;
            }
            if let Err(e) = cgroup::remove(&c.cgroup) {
                log("cleanup-failed", &[("connection", &c.id), ("error", &e)]);
            }
            self.conns.remove(&key);
            self.dirty = true;
        }
    }

    // ---- Administration ----

    fn row(&self, s: &Session) -> Option<Row> {
        let c = self.conns.get(&s.conn)?;
        let config = &self.site.config;
        let (memory_bytes, cpu_microseconds, tasks) = cgroup::usage(&s.entry.cgroup);
        let ids = |start| slot::ids(start, s.entry.slot).0;
        let endpoint = match &s.request {
            Request::Pty { .. } => format!("{}/pts/0", s.entry.session),
            Request::Tcp {
                target: Target::Name(n),
                port,
            } => format!("{n}:{port}"),
            Request::Tcp {
                target: Target::Ip(a),
                port,
            } => SocketAddr::new(*a, *port).to_string(),
        };
        let state = match &s.step {
            Step::Running => "running",
            Step::Draining(_) => "draining",
            Step::Quarantined(_) => "quarantined",
            _ => "starting",
        };
        let profile = config.profile(&c.profile);
        Some(Row {
            session: s.entry.session.clone(),
            connection: c.id.clone(),
            channel: s.channel,
            kind: if s.entry.terminal {
                "terminal"
            } else {
                "proxy"
            }
            .into(),
            state: state.into(),
            principal: c.principal.clone(),
            fingerprint: c.binding.fingerprint.clone(),
            profile: c.profile.clone(),
            uuid: names::format_uuid(&c.binding.uuid),
            ingress: profile.map(|p| p.ingress.clone()).unwrap_or_default(),
            egress: profile.map(|p| p.egress.clone()).unwrap_or_default(),
            generation: self.site.generation,
            peer: c.binding.peer.to_string(),
            started: s.started_at,
            elapsed_seconds: s.started.elapsed().as_secs(),
            idle_seconds: s.idle_since.elapsed().as_secs(),
            cgroup: s
                .entry
                .cgroup
                .strip_prefix(&self.cgroup)
                .unwrap_or(&s.entry.cgroup)
                .display()
                .to_string(),
            uid: ids(config.runtime.uid_start),
            gid: ids(config.runtime.gid_start),
            memory_bytes,
            cpu_microseconds,
            tasks,
            bytes_from_client: s.traffic.0,
            bytes_to_client: s.traffic.1,
            endpoint,
            connected_peer: s.peer.map(|p| p.to_string()),
            accounting: if config.login_reporting && s.entry.terminal {
                "degraded"
            } else {
                "disabled"
            }
            .into(),
            fault: if let Step::Quarantined(e) = &s.step {
                Some(e.clone())
            } else {
                None
            },
        })
    }

    fn on_call(&mut self, i: usize) {
        let (fd, uid, _) = self.calls.remove(i);
        let result = match ipc::recv::<admin::Request>(&fd, false) {
            Ok(Some((r, fds))) if fds.is_empty() => {
                if uid != 0 && !r.is_read_only() {
                    Err("this operation needs root".into())
                } else {
                    self.administer(r)
                }
            }
            _ => return,
        };
        if let Err(e) = admin::answer(&fd, &result) {
            log("control-failed", &[("error", &e)]);
        }
    }

    fn administer(&mut self, r: admin::Request) -> Res<Reply> {
        match r {
            admin::Request::Sessions => {
                let mut rows: Vec<Row> =
                    self.sessions.values().filter_map(|s| self.row(s)).collect();
                rows.sort_by(|a, b| (a.started, &a.session).cmp(&(b.started, &b.session)));
                Ok(Reply::Sessions(rows))
            }
            admin::Request::Inspect(id) => {
                let s = self.sessions.values().find(|s| s.entry.session == id);
                let row = s
                    .and_then(|s| self.row(s))
                    .ok_or("there is no session with this full ID")?;
                Ok(Reply::Sessions(vec![row]))
            }
            admin::Request::Terminate(id) => {
                let key = self
                    .sessions
                    .iter()
                    .find(|(_, s)| s.entry.session == id)
                    .map(|(k, _)| *k);
                self.fail(
                    key.ok_or("there is no session with this full ID")?,
                    Refusal::Cancelled,
                    "terminated by an administrator",
                );
                Ok(Reply::Done(format!("terminated {id}")))
            }
            admin::Request::Reload if self.awaiting_setup => Ok(Reply::AwaitingSetup),
            admin::Request::Reload => self
                .reload()
                .map(Reply::Done)
                .inspect_err(|e| log("reload-rejected", &[("error", e)])),
        }
    }

    /// Replaces the active generation as a whole, or changes nothing.
    fn reload(&mut self) -> Res<String> {
        if self.draining.is_some() {
            return Err("the server is shutting down".into());
        }
        let (mut new, mut fds) = site::read(&self.base, Purpose::Activate)?;
        new.generation = self.site.generation + 1;
        let mut fixed = self.site.config.restart_only_changes(&new.config);
        if new.host_key != self.site.host_key {
            fixed.push("server.host_key".into());
        }
        if new.exports != self.site.exports {
            fixed.push("the export manifest".into());
        }
        if !fixed.is_empty() {
            return Err(format!(
                "these changes need a restart: {}",
                fixed.join(", ")
            ));
        }
        let missing = new.unfinished();
        if !missing.is_empty() {
            return Err(format!(
                "the site configuration is unfinished: {}",
                missing.join("; ")
            ));
        }
        if self.auth.is_none() || self.frontends.iter().any(|f| f.service.is_none()) {
            return Err("a server process is restarting; try again".into());
        }

        // Phase one: every participant validates the candidate and keeps it aside.
        let key = fds.remove(0);
        let mut fds = fds.into_iter();
        let mut certificates = Vec::new();
        let mut result = Ok(());
        for f in &self.frontends {
            let s = f.service.as_ref().expect("checked above");
            let tls: Vec<OwnedFd> = fds
                .by_ref()
                .take(if f.ingress.tls.is_some() { 2 } else { 0 })
                .collect();
            match self.prepare_frontend(s, &self.public_site(&new, &f.ingress), &tls) {
                Ok(c) => certificates.extend(c.map(|c| (f.ingress.name.clone(), c))),
                Err(e) => {
                    result = Err(format!("ingress.{}: {e}", f.ingress.name));
                    break;
                }
            }
        }
        if result.is_ok() {
            result = self.prepare_auth(&new, &key);
        }
        let verdict = result.is_ok();
        for s in self.frontends.iter().filter_map(|f| f.service.as_ref()) {
            let m = if verdict {
                ToFrontend::Commit
            } else {
                ToFrontend::Abort
            };
            // A frontend that cannot take this message is replaced after its channel ends.
            if ipc::send(&s.ctl, &m, &[], true).is_err() {
                let _ = s.child.kill(libc::SIGKILL);
            }
        }
        if let Some(a) = &self.auth {
            let m = if verdict {
                ToAuth::Commit
            } else {
                ToAuth::Abort
            };
            if ipc::send(&a.ctl, &m, &[], true).is_err() {
                let _ = a.child.kill(libc::SIGKILL);
            }
        }
        result?;

        // Phase two: the manager's own decisions, then everything that is running.
        self.site = new;
        self.enforce();
        self.push_counters();
        for (ingress, c) in &certificates {
            log("certificate", &[("ingress", ingress), ("fingerprint", c)]);
        }
        log("reloaded", &[("generation", &self.site.generation)]);
        Ok(format!("generation {} is active", self.site.generation))
    }

    fn prepare_auth(&mut self, new: &Site, key: &OwnedFd) -> Res<()> {
        let blob = ipc::blob(&self.auth_policy(new))?;
        let ctl = &self
            .auth
            .as_ref()
            .ok_or("the authenticator is restarting")?
            .ctl;
        ipc::send(ctl, &ToAuth::Prepare, &[blob.as_fd(), key.as_fd()], true)
            .ctx("send to authenticator")?;
        let until = Instant::now() + PARTICIPANT_LIMIT;
        loop {
            match await_msg(ctl, until).map_err(|e| format!("authenticator: {e}"))? {
                Some(FromAuth::Prepared(r)) => return r,
                Some(other) => self.backlog.push_back(other),
                None => return Err("the authenticator ended".into()),
            }
        }
    }

    /// Applies the active generation to live connections and sessions.
    fn enforce(&mut self) {
        let revoked: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| {
                let granted = self
                    .site
                    .owner(&c.binding.fingerprint)
                    .filter(|p| p.name == c.principal);
                let profile = self
                    .site
                    .config
                    .profile(&c.profile)
                    .filter(|p| p.uuid == c.binding.uuid);
                !profile.is_some_and(|p| granted.is_some_and(|g| g.profiles.contains(&p.name)))
            })
            .map(|(k, _)| *k)
            .collect();
        for k in revoked {
            self.close_conn(k, "access withdrawn");
        }
        let live: Vec<u64> = self
            .sessions
            .iter()
            .filter(|(_, s)| !s.finished())
            .map(|(k, _)| *k)
            .collect();
        for k in live {
            let s = &self.sessions[&k];
            let Some(p) = self
                .conns
                .get(&s.conn)
                .and_then(|c| self.site.config.profile(&c.profile))
            else {
                continue;
            };
            let allowed = match (&s.request, s.peer) {
                (Request::Pty { .. }, _) => {
                    p.terminal
                        && self
                            .net
                            .set_policy(&self.site.config.network, s.entry.slot, &p.acl)
                            .is_ok()
                }
                (Request::Tcp { .. }, Some(peer)) => self.still_permitted(s.conn, peer.ip()),
                // Checked again before and after each dial.
                (Request::Tcp { .. }, None) => true,
            };
            if !allowed {
                self.fail(k, Refusal::Denied, "forbidden by the new policy");
            }
        }
    }

    // ---- Main loop ----

    fn run(&mut self) -> Res<()> {
        loop {
            while let Some(m) = self.backlog.pop_front() {
                self.on_auth(m);
            }
            self.tick();
            if self
                .draining
                .is_some_and(|t| self.conns.is_empty() || Instant::now() > t)
            {
                return Ok(());
            }
            let (sources, ready) = self.wait()?;
            for (source, _) in sources.into_iter().zip(ready).filter(|(_, r)| *r) {
                match source {
                    Source::Signal => self.on_signals(),
                    Source::AdminListener => self.on_admin(),
                    Source::Admin(i) => self.on_call(i),
                    Source::Frontend(i) => self.on_frontend(i),
                    Source::Auth => self.on_auth_channel(),
                    Source::Worker(k) => self.on_worker(k),
                    Source::Session(k) => self.on_session(k),
                }
            }
        }
    }

    /// Waits for any channel, or for the next deadline.
    fn wait(&self) -> Res<(Vec<Source>, Vec<bool>)> {
        let mut list: Vec<(Source, &OwnedFd)> = vec![
            (Source::Signal, &self.signals),
            (Source::AdminListener, &self.admin),
        ];
        // In reverse, so that handling one call does not renumber the others.
        list.extend(
            self.calls
                .iter()
                .enumerate()
                .rev()
                .map(|(i, c)| (Source::Admin(i), &c.0)),
        );
        list.extend(
            self.frontends
                .iter()
                .enumerate()
                .filter_map(|(i, f)| Some((Source::Frontend(i), &f.service.as_ref()?.ctl))),
        );
        list.extend(self.auth.iter().map(|a| (Source::Auth, &a.ctl)));
        list.extend(
            self.conns
                .iter()
                .filter(|(_, c)| !c.closing)
                .map(|(k, c)| (Source::Worker(*k), &c.ctl)),
        );
        list.extend(
            self.sessions
                .iter()
                .filter_map(|(k, s)| Some((Source::Session(*k), s.ctl.as_ref()?))),
        );

        let now = Instant::now();
        let mut until = now + Duration::from_secs(30);
        let deadlines = self.sessions.values().filter_map(|s| s.deadline);
        let retries = self
            .frontends
            .iter()
            .filter_map(|f| f.retry.at)
            .chain(self.auth_retry.at);
        for t in deadlines
            .chain(retries)
            .chain(self.calls.iter().map(|c| c.2))
            .chain(self.draining)
        {
            until = until.min(t);
        }
        if self.dirty {
            until = until.min(self.pushed + Duration::from_millis(250));
        }
        if self
            .sessions
            .values()
            .any(|s| matches!(s.step, Step::Draining(_)))
            || self.conns.values().any(|c| c.closing)
        {
            until = until.min(now + Duration::from_millis(20));
        }
        // Rounding up avoids a busy last millisecond.
        let left = until.saturating_duration_since(now) + Duration::from_millis(1);
        let t = Timespec {
            tv_sec: left.as_secs() as i64,
            tv_nsec: left.subsec_nanos().into(),
        };
        let (sources, fds): (Vec<Source>, Vec<&OwnedFd>) = list.into_iter().unzip();
        let mut polls: Vec<PollFd<'_>> =
            fds.iter().map(|f| PollFd::new(*f, PollFlags::IN)).collect();
        match rustix::event::poll(&mut polls, Some(&t)) {
            Err(rustix::io::Errno::INTR) => {}
            r => {
                r.ctx("poll")?;
            }
        }
        let ready = polls.iter().map(|p| !p.revents().is_empty()).collect();
        Ok((sources, ready))
    }

    fn tick(&mut self) {
        let now = Instant::now();
        let late: Vec<u64> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.deadline.is_some_and(|d| d <= now))
            .map(|(k, _)| *k)
            .collect();
        for k in late {
            self.fail(k, Refusal::Timeout, "setup timed out");
        }
        self.calls.retain(|c| c.2 > now);
        self.reclaim();
        self.restart_roles();
        if self.dirty && self.pushed + Duration::from_millis(250) <= now {
            self.push_counters();
        }
    }

    fn on_signals(&mut self) {
        while let Some(s) = process::next_signal(&self.signals) {
            match s {
                libc::SIGTERM | libc::SIGINT => {
                    if self.draining.is_some() {
                        // A second request ends the grace period.
                        self.draining = Some(Instant::now());
                        continue;
                    }
                    log("draining", &[("connections", &self.conns.len())]);
                    notify("STOPPING=1\nSTATUS=Draining");
                    self.draining = Some(Instant::now() + DRAIN_LIMIT);
                    let all: Vec<u64> = self.conns.keys().copied().collect();
                    all.into_iter()
                        .for_each(|k| self.tell(k, &ToWorker::Drain, None));
                    self.push_counters();
                }
                // Reload is synchronous through the control socket. Children are reaped by handle.
                _ => {}
            }
        }
    }

    fn on_admin(&mut self) {
        let Ok(fd) = rustix::net::accept_with(&self.admin, rustix::net::SocketFlags::CLOEXEC)
        else {
            return;
        };
        let Ok(uid) = sock::peer_uid(&fd) else { return };
        if self.calls.len() < 32 {
            self.calls
                .push((fd, uid, Instant::now() + Duration::from_secs(5)));
        }
    }

    fn on_frontend(&mut self, i: usize) {
        let f = &mut self.frontends[i];
        let Some(s) = &f.service else { return };
        // After startup a frontend has nothing to report. Any message or end is a failure.
        if matches!(ipc::recv::<FromFrontend>(&s.ctl, false), Err(e) if e.kind() == ErrorKind::WouldBlock)
        {
            return;
        }
        let _ = s.child.kill(libc::SIGKILL);
        let end = s.child.reap(true);
        log(
            "frontend-ended",
            &[
                ("ingress", &f.ingress.name),
                ("status", &format!("{end:?}")),
            ],
        );
        f.service = None;
        f.retry.schedule();
    }

    fn on_auth_channel(&mut self) {
        let Some(a) = &self.auth else { return };
        match ipc::recv::<FromAuth>(&a.ctl, false) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Ok(Some((m, fds))) if fds.is_empty() => self.on_auth(m),
            _ => {
                let _ = a.child.kill(libc::SIGKILL);
                let end = a.child.reap(true);
                log("authenticator-ended", &[("status", &format!("{end:?}"))]);
                self.auth = None;
                self.backlog.clear();
                self.auth_retry.schedule();
                self.dirty = true;
            }
        }
    }

    fn on_auth(&mut self, m: FromAuth) {
        match m {
            FromAuth::Bind(b) => self.bind(b),
            FromAuth::Failed(uuid) if self.site.config.profile_by_uuid(&uuid).is_some() => {
                self.counters.entry(uuid).or_default().failed += 1;
                self.dirty = true;
            }
            _ => {}
        }
    }

    fn shut_down(&mut self) {
        let all: Vec<u64> = self.conns.keys().copied().collect();
        all.into_iter()
            .for_each(|k| self.close_conn(k, "server stopped"));
        let until = Instant::now() + RECLAIM_LIMIT;
        while !self.conns.is_empty() && Instant::now() < until {
            self.reclaim();
            std::thread::sleep(Duration::from_millis(10));
        }
        for s in self
            .frontends
            .iter_mut()
            .filter_map(|f| f.service.take())
            .chain(self.auth.take())
        {
            let _ = s.child.kill(libc::SIGKILL);
            let _ = s.child.reap(true);
        }
        for e in std::fs::read_dir(&self.cgroup)
            .into_iter()
            .flatten()
            .flatten()
        {
            if e.file_type().is_ok_and(|t| t.is_dir()) && e.file_name() != "manager" {
                let _ = cgroup::remove(&e.path());
            }
        }
        if let Err(e) = self.net.clear_nat() {
            log("nat-left-behind", &[("error", &e)]);
        }
        let _ = std::fs::remove_file(Path::new(RUN_DIR).join("control.sock"));
        log("stopped", &[("state", &STATE_DIR)]);
    }
}
