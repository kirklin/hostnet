//! The interfaces of the host and their addresses.

use std::io;
use std::net::{IpAddr, Ipv4Addr};

use ipnet::IpNet;

use crate::sys;
use crate::watch::{Item, Watcher};

/// What an interface carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// The host's own loopback.
    Loopback,
    /// Ethernet frames, as wired and wireless adapters, bridges and TAP devices carry them.
    Ethernet,
    /// IP packets without a link header in front, as TUN devices, PPP and tunnels carry them.
    Ip,
    /// Something else.
    Other,
}

/// An interface as the system has it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Link {
    /// The index, which the system gives an interface for as long as it exists.
    pub index: u32,
    /// The name.
    pub name: String,
    /// What the interface carries.
    pub kind: Kind,
    /// The interface was brought up.
    pub up: bool,
    /// The interface is up and its link is: a cable is in, a network was joined, the other
    /// end of a virtual device is open.
    pub running: bool,
    /// The interface has one peer.
    pub point_to_point: bool,
    /// The interface reaches every host of its link at once.
    pub broadcast: bool,
    /// The interface carries multicast.
    pub multicast: bool,
    /// The largest packet the interface carries.
    pub mtu: u32,
    /// What the interface adds to the cost of its IPv4 routes and of its IPv6 routes. Windows
    /// keeps such a cost per interface and prefers the route whose own cost plus this is
    /// lowest; the other systems report 0.
    pub metrics: [u32; 2],
    /// The hardware address, empty for an interface that has none.
    pub hardware_address: Vec<u8>,
    /// The addresses, IPv4 before IPv6, each family in ascending order.
    pub addresses: Vec<Address>,
}

impl Link {
    /// The first address of the interface that hosts elsewhere can answer to: of `family`, not
    /// link-local, and neither still being checked for a duplicate nor found to be one.
    pub fn address(&self, family: crate::Family) -> Option<IpAddr> {
        self.addresses
            .iter()
            .filter(|address| !address.tentative && !address.duplicated)
            .map(|address| address.net.addr())
            .find(|ip| crate::Family::of(ip) == family && !link_local(ip))
    }
}

fn link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

impl Item for Link {
    type Key = u32;

    fn key(&self) -> u32 {
        self.index
    }
}

/// An address of an interface.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Address {
    /// The address and the length of its subnet's prefix.
    pub net: IpNet,
    /// The address of the other end of a point-to-point interface.
    pub peer: Option<IpAddr>,
    /// The broadcast address of an IPv4 subnet.
    pub broadcast: Option<Ipv4Addr>,
    /// The system is still checking that no other host of the link has the address.
    pub tentative: bool,
    /// Another host of the link has the address, and the system does not use it.
    pub duplicated: bool,
    /// The address still works but new connections choose another.
    pub deprecated: bool,
    /// The system made the address for a while, as IPv6 privacy addresses are made.
    pub temporary: bool,
}

impl Address {
    /// An address in its subnet.
    pub fn new(net: IpNet) -> Address {
        Address { net, peer: None, broadcast: None, tentative: false, duplicated: false, deprecated: false, temporary: false }
    }

    /// The address with the address of the other end of its point-to-point interface.
    pub fn peer(mut self, peer: IpAddr) -> Address {
        self.peer = Some(peer);
        self
    }
}

/// Every interface of the host, in the order of their indexes.
pub fn list() -> io::Result<Vec<Link>> {
    let mut links = sys::links::list()?;
    links.sort_unstable_by_key(|link| link.index);
    Ok(links)
}

/// The interface with this index.
pub fn get(index: u32) -> io::Result<Link> {
    sys::links::get(index)
}

/// The interface with this name.
pub fn named(name: &str) -> io::Result<Link> {
    list()?
        .into_iter()
        .find(|link| link.name == name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("the host has no interface named {name}")))
}

/// Brings an interface up or down.
pub fn set_up(index: u32, up: bool) -> io::Result<()> {
    sys::links::set_up(index, up)
}

/// Changes the largest packet an interface carries.
pub fn set_mtu(index: u32, mtu: u32) -> io::Result<()> {
    sys::links::set_mtu(index, mtu)
}

/// Gives an interface an address. The system adds the route to the address's subnet as it
/// does for any address.
pub fn add_address(index: u32, address: &Address) -> io::Result<()> {
    sys::links::add_address(index, address).map_err(|error| io::Error::new(error.kind(), format!("adding {}: {error}", address.net)))
}

/// Takes an address from an interface.
pub fn remove_address(index: u32, net: IpNet) -> io::Result<()> {
    sys::links::remove_address(index, net).map_err(|error| io::Error::new(error.kind(), format!("removing {net}: {error}")))
}

/// Watches the interfaces: one that appears, one that goes, and one whose state or addresses
/// change.
pub fn watch() -> io::Result<Watcher<Link>> {
    sys::links::watch()
}
