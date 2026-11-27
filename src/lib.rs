//! The network settings of a host: interfaces, addresses, routes, policy rules and resolvers,
//! read, changed and watched; sockets bound to an interface; the process that owns a socket.

use std::net::IpAddr;

mod cover;

pub use cover::cover;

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
