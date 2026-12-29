//! Reviewed wrappers around the Linux interfaces that the wscage server needs. This is the only
//! server crate with `unsafe` code. Descriptors are owned values throughout.

#![cfg(target_os = "linux")]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod ipc;
pub mod netlink;
pub mod nft;
pub mod ns;
pub mod privilege;
pub mod process;
pub mod seccomp;
pub mod sock;

/// Errors are messages for the local operator. They never reach the network.
pub type Res<T> = Result<T, String>;

/// Adds what was being attempted to an error.
pub trait Context<T> {
    fn ctx(self, what: impl std::fmt::Display) -> Res<T>;
}

impl<T, E: std::fmt::Display> Context<T> for Result<T, E> {
    fn ctx(self, what: impl std::fmt::Display) -> Res<T> {
        self.map_err(|e| format!("{what}: {e}"))
    }
}

/// Converts the -1 convention of libc.
pub(crate) fn cvt(r: impl Into<i64>) -> std::io::Result<i64> {
    match r.into() {
        -1 => Err(std::io::Error::last_os_error()),
        n => Ok(n),
    }
}
