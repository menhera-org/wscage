//! Child processes of the single-threaded manager.

use crate::{Context as _, Res, cvt, ipc};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

pub const NEWUSER: u64 = libc::CLONE_NEWUSER as u64;
pub const NEWNS: u64 = libc::CLONE_NEWNS as u64;
pub const NEWPID: u64 = libc::CLONE_NEWPID as u64;
pub const NEWUTS: u64 = libc::CLONE_NEWUTS as u64;
pub const NEWIPC: u64 = libc::CLONE_NEWIPC as u64;
pub const NEWNET: u64 = libc::CLONE_NEWNET as u64;
pub const NEWCGROUP: u64 = libc::CLONE_NEWCGROUP as u64;

/// How a child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Status(u8),
    Signal(u8),
}

/// A child, identified by a pidfd so that a reused PID can never be signalled.
#[derive(Debug)]
pub struct Child {
    pub pid: i32,
    pub pidfd: OwnedFd,
}

/// Starts `child` in a copy of this process. The copy ends with the returned status, and never
/// returns into the caller's stack.
///
/// Fails if this process has more than one thread: the copy of another thread's lock could then
/// stay locked forever.
pub fn spawn(
    flags: u64,
    cgroup: Option<BorrowedFd<'_>>,
    child: impl FnOnce() -> u8,
) -> io::Result<Child> {
    if std::fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err(io::Error::other(
            "refusing to fork a multi-threaded process",
        ));
    }
    let mut pidfd: libc::c_int = -1;
    // SAFETY: clone_args is plain data for which zero means "unused".
    let mut args: libc::clone_args = unsafe { std::mem::zeroed() };
    args.flags = flags | libc::CLONE_PIDFD as u64;
    args.pidfd = &raw mut pidfd as u64;
    args.exit_signal = libc::SIGCHLD as u64;
    if let Some(fd) = cgroup {
        args.flags |= 0x2_0000_0000; // CLONE_INTO_CGROUP, which libc lacks for musl
        args.cgroup = fd.as_raw_fd() as u64;
    }
    // SAFETY: without CLONE_VM and a stack this behaves like fork, and `args` outlives the call.
    // The check above ensures that no other thread holds a lock.
    let pid = cvt(unsafe { libc::syscall(libc::SYS_clone3, &raw mut args, size_of_val(&args)) })?;
    if pid == 0 {
        let status = std::panic::catch_unwind(std::panic::AssertUnwindSafe(child)).unwrap_or(101);
        // SAFETY: _exit has no preconditions. It skips the parent's exit handlers.
        unsafe { libc::_exit(status.into()) };
    }
    // SAFETY: the kernel stored a new descriptor that nobody else owns.
    Ok(Child {
        pid: pid as i32,
        pidfd: unsafe { OwnedFd::from_raw_fd(pidfd) },
    })
}

impl Child {
    pub fn kill(&self, signal: i32) -> io::Result<()> {
        let null = std::ptr::null::<libc::siginfo_t>();
        // SAFETY: a null siginfo is allowed and the descriptor is valid.
        cvt(unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                signal,
                null,
                0,
            )
        })?;
        Ok(())
    }

    /// Reaps the child. `None` if it still runs and `wait` is false.
    pub fn reap(&self, wait: bool) -> io::Result<Option<Ended>> {
        // SAFETY: siginfo_t is plain data that waitid fills in.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let flags = libc::WEXITED | if wait { 0 } else { libc::WNOHANG };
        loop {
            // SAFETY: `info` is valid for writes and the descriptor is a pidfd.
            match cvt(unsafe {
                libc::waitid(
                    libc::P_PIDFD,
                    self.pidfd.as_raw_fd() as u32,
                    &raw mut info,
                    flags,
                )
            }) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => {
                    r?;
                    break;
                }
            }
        }
        // SAFETY: waitid succeeded, so that the SIGCHLD fields are the valid ones.
        let (pid, status) = unsafe { (info.si_pid(), info.si_status()) };
        Ok(match (pid, info.si_code) {
            (0, _) => None,
            (_, libc::CLD_EXITED) => Some(Ended::Status(status as u8)),
            _ => Some(Ended::Signal(status as u8)),
        })
    }
}

/// Runs a short privileged task in a separate process and returns its result and descriptors.
/// Secrets and namespace changes stay there.
pub fn isolated<T: Serialize + DeserializeOwned>(
    task: impl FnOnce() -> Res<(T, Vec<OwnedFd>)>,
) -> Res<(T, Vec<OwnedFd>)> {
    use std::os::fd::AsFd as _;
    let (ours, theirs) = ipc::pair().ctx("socketpair")?;
    let child = spawn(0, None, || {
        let (msg, fds) = match task() {
            Ok((v, fds)) => (ipc::blob(&v), fds),
            Err(e) => (Err(e), vec![]),
        };
        let sent = match msg {
            Ok(blob) => {
                let mut all = vec![blob.as_fd()];
                all.extend(fds.iter().map(|f| f.as_fd()));
                ipc::send(&theirs, &Ok::<(), String>(()), &all, true)
            }
            Err(e) => ipc::send(&theirs, &Err::<(), String>(e), &[], true),
        };
        sent.is_err().into()
    })
    .ctx("start helper process")?;
    drop(theirs);
    let reply = ipc::recv::<Res<()>>(&ours, true);
    child.reap(true).ctx("reap helper process")?;
    let (r, mut fds) = reply
        .ctx("helper process")?
        .ok_or("the helper process failed")?;
    r?;
    if fds.is_empty() {
        return Err("the helper process sent no result".into());
    }
    let blob = fds.remove(0);
    Ok((ipc::read_blob(blob)?, fds))
}

/// Reaps any one finished child. PID 1 of a cage inherits orphans that it has no handle for.
pub fn reap_any() -> io::Result<Option<(i32, Ended)>> {
    let mut status = 0;
    // SAFETY: `status` is valid for writes.
    let pid = cvt(unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) })? as i32;
    Ok(match pid {
        0 => None,
        _ if libc::WIFSIGNALED(status) => Some((pid, Ended::Signal(libc::WTERMSIG(status) as u8))),
        _ => Some((pid, Ended::Status(libc::WEXITSTATUS(status) as u8))),
    })
}

/// Blocks the signals and returns a descriptor that reports them.
pub fn signalfd(signals: &[i32]) -> io::Result<OwnedFd> {
    // SAFETY: the set is initialized by sigemptyset before any other use, and signalfd returns a
    // new descriptor.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        for s in signals {
            libc::sigaddset(&raw mut set, *s);
        }
        cvt(libc::sigprocmask(
            libc::SIG_BLOCK,
            &raw const set,
            std::ptr::null_mut(),
        ))?;
        let fd = cvt(libc::signalfd(
            -1,
            &raw const set,
            libc::SFD_CLOEXEC | libc::SFD_NONBLOCK,
        ))?;
        Ok(OwnedFd::from_raw_fd(fd as i32))
    }
}

/// Takes one pending signal.
pub fn next_signal(fd: &OwnedFd) -> Option<i32> {
    let mut buf = [0u8; size_of::<libc::signalfd_siginfo>()];
    match rustix::io::read(fd, &mut buf) {
        Ok(n) if n == buf.len() => Some(i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]])),
        _ => None,
    }
}

/// Restores default dispositions and an empty mask, which a child inherits from the manager.
pub fn reset_signals() {
    // SAFETY: resetting dispositions to the default is always valid in a single-threaded process.
    unsafe {
        for s in 1..=31 {
            libc::signal(s, libc::SIG_DFL);
        }
        // Rust's runtime ignores this one; a write to a closed descriptor must return an error.
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigprocmask(libc::SIG_SETMASK, &raw const set, std::ptr::null_mut());
    }
}

/// A process's bounded resource.
pub fn set_rlimit(resource: i32, value: u64) -> io::Result<()> {
    let lim = libc::rlimit {
        rlim_cur: value,
        rlim_max: value,
    };
    // SAFETY: `lim` is valid for reads. The type of the first parameter differs between libcs.
    cvt(unsafe { libc::setrlimit(resource as _, &raw const lim) })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The test harness is multi-threaded, so that only the refusal is testable here. The
    // privileged integration tests cover the rest.
    #[test]
    fn refuses_to_fork_with_threads() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let t = std::thread::spawn(move || rx.recv());
        assert!(
            spawn(0, None, || 0)
                .unwrap_err()
                .to_string()
                .contains("multi-threaded")
        );
        drop(tx);
        let _ = t.join();
    }
}
