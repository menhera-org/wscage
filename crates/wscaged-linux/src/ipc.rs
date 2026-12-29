//! Typed messages over `SOCK_SEQPACKET` pairs, with explicitly expected descriptors.

use crate::{Context as _, Res};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::{self, IoSlice, IoSliceMut, Read as _, Seek as _, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

/// Largest message. Sealed records are at most 64 KiB on the wire.
pub const MAX_PACKET: usize = 65_536;
/// Most descriptors in one message.
const MAX_FDS: usize = 64;

pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    Ok(rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// Sends one packet. `wait` selects between blocking and `WouldBlock`.
pub fn send_raw(to: impl AsFd, data: &[u8], fds: &[BorrowedFd<'_>], wait: bool) -> io::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(io::Error::other("too many descriptors"));
    }
    let mut flags = SendFlags::NOSIGNAL;
    if !wait {
        flags |= SendFlags::DONTWAIT;
    }
    loop {
        match rustix::net::sendmsg(&to, &[IoSlice::new(data)], &mut control, flags) {
            Err(rustix::io::Errno::INTR) => {}
            r => return r.map(|_| ()).map_err(Into::into),
        }
    }
}

/// Receives one packet into `buf`. A length of zero means that the peer closed.
pub fn recv_raw(from: impl AsFd, buf: &mut [u8], wait: bool) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut flags = RecvFlags::CMSG_CLOEXEC;
    if !wait {
        flags |= RecvFlags::DONTWAIT;
    }
    let got = loop {
        match rustix::net::recvmsg(&from, &mut [IoSliceMut::new(buf)], &mut control, flags) {
            Err(rustix::io::Errno::INTR) => {}
            r => break r?,
        }
    };
    // Collected first, so that every early return closes them.
    let mut fds = Vec::new();
    for m in control.drain() {
        if let RecvAncillaryMessage::ScmRights(r) = m {
            fds.extend(r);
        }
    }
    if got
        .flags
        .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
    {
        return Err(io::Error::other("truncated IPC message"));
    }
    Ok((got.bytes, fds))
}

fn bad(e: postcard::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

pub fn encode<T: Serialize>(msg: &T) -> io::Result<Vec<u8>> {
    let b = postcard::to_stdvec(msg).map_err(bad)?;
    if b.len() > MAX_PACKET {
        Err(io::Error::other("IPC message too large"))
    } else {
        Ok(b)
    }
}

pub fn decode<T: DeserializeOwned>(b: &[u8]) -> io::Result<T> {
    match postcard::take_from_bytes(b).map_err(bad)? {
        (msg, []) => Ok(msg),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in IPC message",
        )),
    }
}

pub fn send<T: Serialize>(
    to: impl AsFd,
    msg: &T,
    fds: &[BorrowedFd<'_>],
    wait: bool,
) -> io::Result<()> {
    send_raw(to, &encode(msg)?, fds, wait)
}

/// `Ok(None)` means that the peer closed.
pub fn recv<T: DeserializeOwned>(
    from: impl AsFd,
    wait: bool,
) -> io::Result<Option<(T, Vec<OwnedFd>)>> {
    let mut buf = vec![0; MAX_PACKET];
    let (n, fds) = recv_raw(from, &mut buf, wait)?;
    if n == 0 {
        Ok(None)
    } else {
        Ok(Some((decode(&buf[..n])?, fds)))
    }
}

/// Puts a message of any size into a sealed memory file.
pub fn blob<T: Serialize>(msg: &T) -> Res<OwnedFd> {
    use rustix::fs::{MemfdFlags, SealFlags};
    let data = postcard::to_stdvec(msg).ctx("encode snapshot")?;
    let fd = rustix::fs::memfd_create("wscaged", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)
        .ctx("memfd_create")?;
    let mut f = std::fs::File::from(fd);
    f.write_all(&data).ctx("write snapshot")?;
    let seals = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
    rustix::fs::fcntl_add_seals(&f, seals).ctx("seal snapshot")?;
    Ok(f.into())
}

pub fn read_blob<T: DeserializeOwned>(fd: OwnedFd) -> Res<T> {
    let mut f = std::fs::File::from(fd);
    let mut data = Vec::new();
    f.rewind().ctx("read snapshot")?;
    f.take(64 << 20)
        .read_to_end(&mut data)
        .ctx("read snapshot")?;
    decode(&data).ctx("decode snapshot")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_carry_descriptors() {
        let (a, b) = pair().unwrap();
        let (c, d) = pair().unwrap();
        send(&a, &(7u32, "x".to_string()), &[c.as_fd()], true).unwrap();
        let (msg, mut fds) = recv::<(u32, String)>(&b, true).unwrap().unwrap();
        assert_eq!((msg, fds.len()), ((7, "x".into()), 1));
        send(fds.remove(0), &1u8, &[], true).unwrap();
        assert_eq!(recv::<u8>(&d, true).unwrap().unwrap().0, 1);
        assert_eq!(
            recv::<u8>(&b, false).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        send_raw(&a, &[1, 2, 3], &[], true).unwrap();
        assert_eq!(
            recv::<u8>(&b, true).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        send_raw(&a, &[0; 10], &[], true).unwrap();
        assert!(recv_raw(&b, &mut [0; 5], true).is_err());
        drop(a);
        assert!(recv::<u8>(&b, true).unwrap().is_none());
        let v: Vec<u32> = (0..100_000).collect();
        assert_eq!(read_blob::<Vec<u32>>(blob(&v).unwrap()).unwrap(), v);
    }
}
