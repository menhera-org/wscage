//! The privileged side of the wscage server. The manager is single-threaded and never touches
//! public connections: it starts isolated processes and passes them descriptors.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

pub mod admin;
pub mod cage;
pub mod cgroup;
pub mod config;
pub mod dial;
pub mod dns;
pub mod manager;
pub mod proto;
pub mod role;
pub mod site;
pub mod slot;
pub mod trusted;

pub use wscaged_linux::{Context, Res};
