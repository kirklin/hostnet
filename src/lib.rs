//! The network settings of a host: interfaces, addresses, routes, policy rules and resolvers,
//! read, changed and watched; sockets bound to an interface; the process that owns a socket.

use std::net::IpAddr;

mod cover;
mod divert;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
pub mod links;
mod monitor;
mod owner;
pub mod resolvers;
pub mod routes;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod rules;
pub mod socket;
mod state;
mod sys;
mod watch;

pub use cover::cover;
pub use divert::{Builder as DivertBuilder, Divert, Exemption};
pub use monitor::{Builder as MonitorBuilder, DefaultRoute, Monitor, Reporter};
pub use owner::{Owner, Protocol, owner, set_owner_finder};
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
