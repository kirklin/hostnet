//! The interfaces of illumos as the system lists them and as the library tells them.
//!
//! illumos lists logical interfaces: each holds one address, and an interface is the logical
//! interfaces that share its name up to a colon, of IPv4 and of IPv6. Its routes name an
//! interface by its name, or name none. Everything here works on what was read elsewhere.

use std::net::IpAddr;

use ipnet::IpNet;

use super::mib::{Listed, RTF_BLACKHOLE, RTF_DYNAMIC, RTF_GATEWAY, RTF_PROTO1, RTF_PROTO2, RTF_REJECT, RTF_STATIC};
use crate::Family;
use crate::links::{Address, Kind, Link};
use crate::routes::{self, Origin, Route};
use crate::watch::Item;

pub(crate) const IFF_UP: u64 = 0x1;
pub(crate) const IFF_BROADCAST: u64 = 0x2;
pub(crate) const IFF_LOOPBACK: u64 = 0x8;
pub(crate) const IFF_POINTOPOINT: u64 = 0x10;
pub(crate) const IFF_RUNNING: u64 = 0x40;
pub(crate) const IFF_MULTICAST: u64 = 0x800;
pub(crate) const IFF_DEPRECATED: u64 = 0x4_0000;
pub(crate) const IFF_TEMPORARY: u64 = 0x8_0000_0000;
pub(crate) const IFF_DUPLICATE: u64 = 0x40_0000_0000;

/// The types of interfaces.
const IFT_ETHER: u32 = 0x6;
const IFT_PPP: u32 = 0x17;
const IFT_LOOP: u32 = 0x18;
const IFT_IPV4: u32 = 0xc8;
const IFT_IPV6: u32 = 0xc9;
const IFT_6TO4: u32 = 0xca;

/// A logical interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Logical {
    /// The name: that of the interface, or that with a colon and a number behind it.
    pub name: String,
    pub family: Family,
    pub index: u32,
    /// The type of the interface.
    pub kind: u32,
    pub flags: u64,
    /// The largest packet of the interface in this family.
    pub mtu: u32,
    /// The address, or none for a logical interface that has none yet.
    pub net: Option<IpNet>,
    /// The address of the other end of a point-to-point interface, or the broadcast address
    /// of another.
    pub other: Option<IpAddr>,
}

impl Logical {
    /// The name of the interface the logical interface is of.
    pub fn interface(&self) -> &str {
        interface(&self.name)
    }
}

/// The name of the interface a logical interface with this name is of.
pub(crate) fn interface(name: &str) -> &str {
    name.split_once(':').map_or(name, |(interface, _)| interface)
}

/// The interfaces that `logical` are the logical interfaces of. `hardware` tells the
/// hardware address of the interface with a name.
pub(crate) fn links(logical: &[Logical], hardware: &dyn Fn(&str) -> Vec<u8>) -> Vec<Link> {
    let mut links: Vec<Link> = Vec::new();
    for entry in logical {
        let flag = |flag: u64| entry.flags & flag != 0;
        let at = match links.iter().position(|link| link.index == entry.index) {
            Some(at) => at,
            None => {
                links.push(Link {
                    index: entry.index,
                    name: entry.interface().to_owned(),
                    kind: Kind::Other,
                    up: false,
                    running: false,
                    point_to_point: false,
                    broadcast: false,
                    multicast: false,
                    mtu: entry.mtu,
                    metrics: [0, 0],
                    hardware_address: hardware(entry.interface()),
                    addresses: Vec::new(),
                });
                links.len() - 1
            }
        };
        let link = &mut links[at];
        // An interface is up as soon as one of its logical interfaces is, and carries a
        // packet in both families only if it is no larger than the smaller of the two.
        link.up |= flag(IFF_UP);
        link.running |= flag(IFF_RUNNING);
        link.point_to_point |= flag(IFF_POINTOPOINT);
        link.broadcast |= flag(IFF_BROADCAST);
        link.multicast |= flag(IFF_MULTICAST);
        link.mtu = link.mtu.min(entry.mtu);
        // A point-to-point interface carries packets to its one peer whatever type its driver
        // gives it: the driver of TUN devices says Ethernet.
        if flag(IFF_LOOPBACK) || entry.kind == IFT_LOOP {
            link.kind = Kind::Loopback;
        } else if flag(IFF_POINTOPOINT) || matches!(entry.kind, IFT_PPP | IFT_IPV4 | IFT_IPV6 | IFT_6TO4) {
            link.kind = Kind::Ip;
        } else if entry.kind == IFT_ETHER {
            link.kind = Kind::Ethernet;
        }
        let Some(net) = entry.net else {
            continue;
        };
        let mut address = Address::new(net);
        match entry.other {
            Some(other) if flag(IFF_POINTOPOINT) => address.peer = Some(other).filter(|other| *other != net.addr()),
            Some(IpAddr::V4(broadcast)) if flag(IFF_BROADCAST) => address.broadcast = Some(broadcast),
            _ => {}
        }
        address.duplicated = flag(IFF_DUPLICATE);
        address.deprecated = flag(IFF_DEPRECATED);
        address.temporary = flag(IFF_TEMPORARY);
        link.addresses.push(address);
    }
    for link in &mut links {
        link.running &= link.up;
        link.addresses.sort();
        link.addresses.dedup();
    }
    links.sort_by_key(|link| link.index);
    links
}

/// A route of the host, and whether the system keeps it bound to its interface: a route
/// through a router that was added without an interface is bound to none, and the interface
/// told for it is the one its router is reached through. The system may have the same route
/// twice, once bound and once not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bound {
    pub route: Route,
    pub bound: bool,
    pub unbound: bool,
}

/// The routes that `listed` are, with their interfaces as `logical` has them. A route that
/// differs from another in nothing but being bound is told once, as the bound one.
pub(crate) fn routes(listed: &[Listed], logical: &[Logical]) -> Vec<Bound> {
    let named = |name: &str| logical.iter().find(|entry| entry.interface() == name);
    // The interface a router is reached through: that of the longest prefix on a link that
    // holds the router.
    let through = |router: &IpAddr| {
        listed
            .iter()
            .filter(|other| other.on_link && !other.interface.is_empty() && other.destination.contains(router))
            .max_by_key(|other| other.destination.prefix_len())
            .and_then(|other| named(&other.interface))
            .map(|entry| entry.index)
    };
    let mut routes: Vec<Bound> = Vec::new();
    for entry in listed {
        let family = Family::of(&entry.destination.addr());
        let through_router = entry.flags & RTF_GATEWAY != 0;
        let bound = !entry.interface.is_empty();
        let link = match bound {
            // A route of an interface that went since the tables were read.
            true => match named(&entry.interface) {
                Some(named) => Some(named.index),
                None => continue,
            },
            false => through(&entry.next_hop).filter(|_| through_router),
        };
        let mut route = Route::new(entry.destination);
        route.link = link;
        match through_router {
            true => route.gateway = Some(entry.next_hop),
            // A route to a link names an address of its interface where another names its
            // router.
            false => route.source = Some(entry.next_hop).filter(|own| !own.is_unspecified()),
        }
        route.kind = if entry.flags & RTF_REJECT != 0 {
            routes::Kind::Unreachable
        } else if entry.flags & RTF_BLACKHOLE != 0 {
            routes::Kind::Blackhole
        } else {
            routes::Kind::Unicast
        };
        route.origin = if entry.flags & RTF_PROTO1 != 0 {
            Origin::Other(1)
        } else if entry.flags & RTF_PROTO2 != 0 {
            Origin::Other(2)
        } else if entry.flags & RTF_DYNAMIC != 0 {
            Origin::Redirect
        } else if entry.flags & RTF_STATIC != 0 {
            Origin::Static
        } else {
            Origin::Kernel
        };
        // The tables tell the largest packet of the interface for a route that has none of
        // its own.
        let of_link = link.and_then(|index| logical.iter().find(|entry| entry.index == index && entry.family == family)).map(|entry| entry.mtu);
        route.mtu = Some(entry.mtu).filter(|mtu| *mtu != 0 && of_link.is_some_and(|of_link| of_link != *mtu));
        match routes.iter_mut().find(|other| other.route.key() == route.key()) {
            Some(other) => {
                if bound && !other.bound {
                    other.route = route;
                }
                other.bound |= bound;
                other.unbound |= !bound;
            }
            None => routes.push(Bound { route, bound, unbound: !bound }),
        }
    }
    routes
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A logical interface with its address and the address of its other end or its
    /// broadcast address.
    fn logical(name: &str, family: Family, index: u32, kind: u32, flags: u64, mtu: u32, addresses: (Option<&str>, Option<&str>)) -> Logical {
        let (net, other) = addresses;
        Logical { name: name.to_owned(), family, index, kind, flags, mtu, net: net.map(|net| net.parse().unwrap()), other: other.map(|other| other.parse().unwrap()) }
    }

    const UP: u64 = IFF_UP | IFF_RUNNING | IFF_MULTICAST;

    fn host() -> Vec<Logical> {
        vec![
            logical("lo0", Family::V4, 1, IFT_LOOP, UP | IFF_LOOPBACK, 8232, (Some("127.0.0.1/8"), None)),
            logical("vioif0", Family::V4, 2, IFT_ETHER, UP | IFF_BROADCAST, 1500, (Some("10.0.2.15/24"), Some("10.0.2.255"))),
            logical("tun0", Family::V4, 3, IFT_ETHER,UP | IFF_POINTOPOINT, 1380, (Some("10.97.1.1/24"), Some("10.97.1.1"))),
            logical("tun0:1", Family::V4, 3, IFT_ETHER,IFF_RUNNING | IFF_POINTOPOINT | IFF_DEPRECATED, 1380, (Some("10.97.2.1/24"), Some("10.97.2.9"))),
            logical("lo0", Family::V6, 1, IFT_LOOP, UP | IFF_LOOPBACK, 8252, (Some("::1/128"), None)),
            logical("vioif0", Family::V6, 2, IFT_ETHER, IFF_RUNNING, 1500, (None, None)),
            logical("tun0", Family::V6, 3, IFT_ETHER,UP | IFF_POINTOPOINT, 1400, (Some("fd97:1::1/64"), Some("fd97:1::1"))),
        ]
    }

    #[test]
    fn logical_interfaces_are_told_as_the_interfaces_they_are_of() {
        let links = links(&host(), &|name| if name == "vioif0" { vec![2, 8, 32, 1, 2, 3] } else { Vec::new() });
        let told: Vec<(u32, &str, Kind, bool, bool, u32)> = links.iter().map(|link| (link.index, link.name.as_str(), link.kind, link.up, link.running, link.mtu)).collect();
        assert_eq!(
            told,
            [(1, "lo0", Kind::Loopback, true, true, 8232), (2, "vioif0", Kind::Ethernet, true, true, 1500), (3, "tun0", Kind::Ip, true, true, 1380)]
        );
        assert_eq!(links[1].hardware_address, [2, 8, 32, 1, 2, 3]);
        assert!(links[1].broadcast && !links[1].point_to_point && links[2].point_to_point && !links[2].broadcast);
        assert_eq!(links[1].addresses.len(), 1);
        assert_eq!(links[1].addresses[0].broadcast, Some("10.0.2.255".parse().unwrap()));
        let tun: Vec<(String, Option<String>, bool)> =
            links[2].addresses.iter().map(|address| (address.net.to_string(), address.peer.map(|peer| peer.to_string()), address.deprecated)).collect();
        // An address that stands in for the other end is no other end.
        assert_eq!(
            tun,
            [("10.97.1.1/24".to_owned(), None, false), ("10.97.2.1/24".to_owned(), Some("10.97.2.9".to_owned()), true), ("fd97:1::1/64".to_owned(), None, false)]
        );
    }

    #[test]
    fn an_interface_is_up_while_one_of_its_logical_interfaces_is() {
        let down = [
            logical("tun0", Family::V4, 3, IFT_ETHER,IFF_RUNNING | IFF_POINTOPOINT, 1500, (Some("10.97.1.1/24"), None)),
            logical("tun0", Family::V6, 3, IFT_ETHER,IFF_RUNNING | IFF_POINTOPOINT, 1500, (None, None)),
        ];
        let links = links(&down, &|_| Vec::new());
        assert!(!links[0].up && !links[0].running);
        assert_eq!(interface("tun0:12"), "tun0");
        assert_eq!(interface("tun0"), "tun0");
    }

    fn listed(destination: &str, next_hop: &str, interface: &str, on_link: bool, flags: i32, mtu: u32) -> Listed {
        Listed { destination: destination.parse().unwrap(), next_hop: next_hop.parse().unwrap(), interface: interface.to_owned(), on_link, flags, mtu }
    }

    #[test]
    fn routes_are_told_with_the_interfaces_they_leave_through() {
        let listed = [
            listed("0.0.0.0/0", "10.0.2.2", "", false, 0x803, 1500),
            listed("0.0.0.0/0", "10.0.2.2", "vioif0", false, 0x803, 1500),
            listed("10.0.2.0/24", "10.0.2.15", "vioif0", true, 0x1, 1500),
            listed("10.0.0.0/8", "10.0.2.15", "vioif0", true, 0x1, 1500),
            listed("198.51.100.0/24", "10.97.1.1", "tun0", true, 0x801, 1300),
            listed("203.0.113.0/24", "192.0.2.1", "", false, 0x803, 1500),
            listed("192.0.2.0/24", "10.0.2.2", "gone0", false, 0x803, 1500),
            listed("2001:db8::/32", "fd97:1::2", "tun0", false, 0x80b, 1400),
            listed("fd97:1::/64", "fd97:1::1", "tun0", true, 0x1, 1400),
        ];
        let routes = routes(&listed, &host());
        // The destinations, the router or, behind "from", the address of the interface, the
        // interface, and whether the route is bound to it.
        let told: Vec<String> = routes
            .iter()
            .map(|bound| {
                let route = &bound.route;
                let by = route.gateway.map(|ip| ip.to_string()).or(route.source.map(|ip| format!("from {ip}"))).unwrap_or_default();
                format!("{} {by} {:?} {}", route.destination, route.link, bound.bound)
            })
            .collect();
        assert_eq!(
            told,
            [
                "0.0.0.0/0 10.0.2.2 Some(2) true",
                "10.0.2.0/24 from 10.0.2.15 Some(2) true",
                "10.0.0.0/8 from 10.0.2.15 Some(2) true",
                "198.51.100.0/24 from 10.97.1.1 Some(3) true",
                // No link of the host holds the router.
                "203.0.113.0/24 192.0.2.1 None false",
                "2001:db8::/32 fd97:1::2 Some(3) true",
                "fd97:1::/64 from fd97:1::1 Some(3) true",
            ]
        );
        assert!(routes.iter().all(|bound| bound.route.gateway.is_none() || bound.route.source.is_none()));
        // The system has the first both ways.
        let unbound: Vec<bool> = routes.iter().map(|bound| bound.unbound).collect();
        assert_eq!(unbound, [true, false, false, false, true, false, false]);
        assert_eq!(routes[3].route.mtu, Some(1300));
        assert!(routes.iter().filter(|bound| bound.route.destination.to_string() != "198.51.100.0/24").all(|bound| bound.route.mtu.is_none()));
        assert_eq!((routes[0].route.origin, routes[1].route.origin), (Origin::Static, Origin::Kernel));
        assert_eq!(routes[5].route.kind, routes::Kind::Unreachable);
    }
}
