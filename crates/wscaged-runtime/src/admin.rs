//! The local control socket. File permissions admit root and the operator group. Peer credentials
//! decide which of them may change anything.

use crate::site::RUN_DIR;
use rustix::event::{PollFd, PollFlags};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use serde::{Deserialize, Serialize};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use wscaged_linux::{Context as _, Res, ipc};

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub enum Request {
    Sessions,
    Inspect(String),
    Terminate(String),
    Reload,
}

impl Request {
    pub fn is_read_only(&self) -> bool {
        matches!(self, Request::Sessions | Request::Inspect(_))
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Reply {
    /// Nothing was reloaded: the server admits nobody until a restart with complete site settings.
    AwaitingSetup,
    Sessions(Vec<Row>),
    Done(String),
}

/// One stream in the session table. The field names are part of the JSON output.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Row {
    pub session: String,
    pub connection: String,
    pub channel: u32,
    /// `terminal` or `proxy`.
    pub kind: String,
    pub state: String,
    pub principal: String,
    pub fingerprint: String,
    pub profile: String,
    pub uuid: String,
    pub ingress: String,
    pub egress: String,
    pub generation: u64,
    /// The immediate network peer, which may be a proxy.
    pub peer: String,
    /// Seconds since the Unix epoch.
    pub started: u64,
    pub elapsed_seconds: u64,
    pub idle_seconds: u64,
    pub cgroup: String,
    pub uid: u32,
    pub gid: u32,
    pub memory_bytes: u64,
    pub cpu_microseconds: u64,
    pub tasks: u64,
    pub bytes_from_client: u64,
    pub bytes_to_client: u64,
    /// Session-qualified terminal, or requested destination.
    pub endpoint: String,
    pub connected_peer: Option<String>,
    /// `disabled` or `degraded`.
    pub accounting: String,
    /// Why cleanup failed, for a quarantined session.
    pub fault: Option<String>,
}

fn path() -> PathBuf {
    Path::new(RUN_DIR).join("control.sock")
}

fn socket() -> Res<OwnedFd> {
    rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .ctx("create control socket")
}

/// Replaces a stale socket. The caller holds the manager lock.
pub fn listen(operators: Option<u32>) -> Res<OwnedFd> {
    use std::os::unix::fs::{PermissionsExt as _, chown};
    let p = path();
    let _ = std::fs::remove_file(&p);
    let s = socket()?;
    let old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o177));
    let bound = rustix::net::bind(&s, &SocketAddrUnix::new(&p).ctx("control socket path")?);
    rustix::process::umask(old);
    bound.ctx("bind control socket")?;
    if let Some(g) = operators {
        chown(&p, Some(0), Some(g)).ctx("own control socket")?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o660))
            .ctx("open control socket to operators")?;
    }
    rustix::net::listen(&s, 16).ctx("listen on control socket")?;
    Ok(s)
}

/// Waits until `fd` has something to read. False on timeout.
pub fn wait(fd: impl AsFd, until: Instant) -> Res<bool> {
    loop {
        let left = until.saturating_duration_since(Instant::now());
        let t = rustix::event::Timespec {
            tv_sec: left.as_secs() as i64,
            tv_nsec: left.subsec_nanos().into(),
        };
        let mut p = [PollFd::new(&fd, PollFlags::IN)];
        match rustix::event::poll(&mut p, Some(&t)) {
            Err(rustix::io::Errno::INTR) => {}
            r => return Ok(r.ctx("poll")? > 0),
        }
    }
}

/// Sends one request. `None` if no manager is running.
pub fn call(r: &Request) -> Res<Option<Res<Reply>>> {
    let s = socket()?;
    match rustix::net::connect(&s, &SocketAddrUnix::new(path()).ctx("control socket path")?) {
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::CONNREFUSED) => return Ok(None),
        r => r.ctx("connect to the running server")?,
    }
    ipc::send(&s, r, &[], true).ctx("send request")?;
    if !wait(&s, Instant::now() + Duration::from_secs(90))? {
        return Err("the running server did not answer".into());
    }
    let (true, mut fds) = ipc::recv(&s, true)
        .ctx("receive answer")?
        .ok_or("the running server refused the request")?
    else {
        return Err("the running server sent an unexpected answer".into());
    };
    ipc::read_blob(fds.pop().ok_or("the answer is empty")?).map(Some)
}

/// The packet itself carries one byte, because an empty one would look like the end of the channel.
pub fn answer(to: &OwnedFd, r: &Res<Reply>) -> Res<()> {
    let blob = ipc::blob(r)?;
    ipc::send(to, &true, &[blob.as_fd()], false).ctx("answer request")
}
