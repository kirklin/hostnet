//! The network settings of a host: interfaces, addresses, routes, policy rules and resolvers,
//! read, changed and watched; sockets bound to an interface; the process that owns a socket.

use std::net::IpAddr;

mod cover;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
mod divert;
#[cfg(not(target_os = "illumos"))]
pub mod links;
#[cfg(not(target_os = "illumos"))]
mod monitor;
#[cfg(not(target_os = "illumos"))]
mod owner;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
pub mod resolvers;
#[cfg(not(target_os = "illumos"))]
pub mod routes;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod rules;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
pub mod socket;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
mod state;
#[cfg(not(target_os = "illumos"))]
mod sys;
#[cfg(not(target_os = "illumos"))]
mod watch;

pub use cover::cover;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
pub use divert::{Builder as DivertBuilder, Divert, Exemption};
#[cfg(not(target_os = "illumos"))]
pub use monitor::{Builder as MonitorBuilder, DefaultRoute, Monitor, Reporter};
#[cfg(not(target_os = "illumos"))]
pub use owner::{Owner, Protocol, owner, set_owner_finder};
#[cfg(not(target_os = "illumos"))]
pub use watch::{Change, Watched, Watcher};

/// One of the two families of addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Family {
    /// The family of an address.
    pub fn of(ip: &IpAddr) -> Family {
        match ip {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }
}
