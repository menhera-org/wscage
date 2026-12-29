//! Tokio adapter for the packet channels between processes.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use wscaged_linux::ipc;

pub struct Packets(AsyncFd<OwnedFd>);

/// Needs a running I/O driver.
#[allow(unsafe_code)]
pub fn register(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: the `AsyncFd` owns the descriptor, and an `OwnedFd` keeps one open file until its drop.
    // Nothing in this crate takes a mutable reference to the inner descriptor.
    Ok(unsafe { AsyncFd::register(fd) }?)
}

impl AsFd for Packets {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Packets {
    /// Needs a running I/O driver.
    pub fn new(fd: OwnedFd) -> io::Result<Packets> {
        Ok(Packets(register(fd)?))
    }

    /// One packet of at most `max` bytes with its descriptors. `None` after the peer closed.
    pub async fn recv(&self, max: usize) -> io::Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
        let read = |fd: &OwnedFd| {
            let mut buf = vec![0; max];
            let (n, fds) = ipc::recv_raw(fd, &mut buf, false)?;
            buf.truncate(n);
            Ok((n > 0).then_some((buf, fds)))
        };
        match self.0.async_io(Interest::READABLE, read).await {
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(None),
            r => r,
        }
    }

    /// Data only. A descriptor is an error.
    pub async fn data(&self, max: usize) -> io::Result<Option<Vec<u8>>> {
        match self.recv(max).await? {
            Some((_, fds)) if !fds.is_empty() => Err(io::Error::other("unexpected descriptor")),
            r => Ok(r.map(|r| r.0)),
        }
    }

    pub async fn send(&self, data: &[u8], fds: &[OwnedFd]) -> io::Result<()> {
        let fds: Vec<_> = fds.iter().map(|f| f.as_fd()).collect();
        self.0
            .async_io(Interest::WRITABLE, |fd| {
                ipc::send_raw(fd, data, &fds, false)
            })
            .await
    }

    pub async fn post<T: serde::Serialize>(&self, msg: &T, fds: &[OwnedFd]) -> io::Result<()> {
        self.send(&ipc::encode(msg)?, fds).await
    }

    pub async fn next<T: serde::de::DeserializeOwned>(
        &self,
    ) -> io::Result<Option<(T, Vec<OwnedFd>)>> {
        let Some((b, fds)) = self.recv(ipc::MAX_PACKET).await? else {
            return Ok(None);
        };
        Ok(Some((ipc::decode(&b)?, fds)))
    }
}
