//! Routes over rtnetlink.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::sync::Arc;

use ipnet::IpNet;
use netlink_packet_core::{NLM_F_APPEND, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlags, RouteHeader, RouteMessage, RouteMetric, RouteNextHop, RouteNextHopFlags, RouteProtocol, RouteScope,
    RouteType, RouteVia,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use super::links::family_of;
use super::netlink::{Events, Netlink, RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_ROUTE, RTNLGRP_LINK};
use crate::routes::{Hop, Kind, Lookup, Origin, Route};
use crate::sys::unix::poller::{self, Source};
use crate::watch::{Item, Shared, Watcher};

pub(crate) const MAIN: u32 = RouteHeader::RT_TABLE_MAIN as u32;

pub(crate) fn list() -> io::Result<Vec<Route>> {
    Ok(Netlink::new()?
        .dump(RouteNetlinkMessage::GetRoute(RouteMessage::default()))?
        .into_iter()
        .filter_map(|reply| match reply {
            RouteNetlinkMessage::NewRoute(message) => kept(&message),
            _ => None,
        })
        .collect())
}

/// The route of the kernel's tables that a message describes, unless it is of another family
/// than IPv4 and IPv6. An entry the kernel made for one destination while it used a route is
/// not a route of its tables.
fn kept(message: &RouteMessage) -> Option<Route> {
    if message.header.flags.contains(RouteFlags::Cloned) {
        return None;
    }
    route(message)
}

/// The route a message describes, unless it is of another family than IPv4 and IPv6.
fn route(message: &RouteMessage) -> Option<Route> {
    let header = &message.header;
    let unspecified = match header.address_family {
        AddressFamily::Inet => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        AddressFamily::Inet6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        _ => return None,
    };
    let mut route = Route {
        destination: IpNet::new(unspecified, header.destination_prefix_length).ok()?,
        gateway: None,
        link: None,
        source: None,
        metric: 0,
        table: u32::from(header.table),
        kind: match header.kind {
            RouteType::Unicast => Kind::Unicast,
            RouteType::Local => Kind::Local,
            RouteType::Broadcast => Kind::Broadcast,
            RouteType::Multicast => Kind::Multicast,
            RouteType::BlackHole => Kind::Blackhole,
            RouteType::Unreachable => Kind::Unreachable,
            RouteType::Prohibit => Kind::Prohibit,
            RouteType::Throw => Kind::Throw,
            _ => Kind::Other,
        },
        origin: match header.protocol {
            RouteProtocol::Kernel => Origin::Kernel,
            RouteProtocol::Boot => Origin::Boot,
            RouteProtocol::Static => Origin::Static,
            RouteProtocol::Dhcp => Origin::Dhcp,
            RouteProtocol::Ra => Origin::RouterAdvertisement,
            RouteProtocol::IcmpRedirect => Origin::Redirect,
            other => Origin::Other(other.into()),
        },
        mtu: None,
        hops: Vec::new(),
    };
    for attribute in &message.attributes {
        match attribute {
            RouteAttribute::Destination(address) => route.destination = IpNet::new(ip_of(address)?, header.destination_prefix_length).ok()?,
            RouteAttribute::Gateway(address) => route.gateway = Some(ip_of(address)?),
            RouteAttribute::Via(via) => route.gateway = via_ip(via),
            RouteAttribute::Oif(index) => route.link = Some(*index),
            RouteAttribute::PrefSource(address) => route.source = Some(ip_of(address)?),
            RouteAttribute::Priority(metric) => route.metric = *metric,
            RouteAttribute::Table(table) => route.table = *table,
            RouteAttribute::Metrics(metrics) => {
                route.mtu = metrics.iter().find_map(|metric| match metric {
                    RouteMetric::Mtu(mtu) => Some(*mtu),
                    _ => None,
                });
            }
            RouteAttribute::MultiPath(hops) => route.hops = hops.iter().map(hop).collect(),
            _ => {}
        }
    }
    if let Some(first) = route.hops.first() {
        route.gateway = first.gateway;
        route.link = first.link;
    }
    Some(route)
}

fn ip_of(address: &RouteAddress) -> Option<IpAddr> {
    match address {
        RouteAddress::Inet(ip) => Some(IpAddr::V4(*ip)),
        RouteAddress::Inet6(ip) => Some(IpAddr::V6(*ip)),
        _ => None,
    }
}

fn via_ip(via: &RouteVia) -> Option<IpAddr> {
    match via {
        RouteVia::Inet(ip) => Some(IpAddr::V4(*ip)),
        RouteVia::Inet6(ip) => Some(IpAddr::V6(*ip)),
        _ => None,
    }
}

fn hop(hop: &RouteNextHop) -> Hop {
    let gateway = hop.attributes.iter().find_map(|attribute| match attribute {
        RouteAttribute::Gateway(address) => ip_of(address),
        RouteAttribute::Via(via) => via_ip(via),
        _ => None,
    });
    // The kernel keeps one less than the weight.
    Hop { gateway, link: Some(hop.interface_index).filter(|index| *index != 0), weight: u32::from(hop.hops) + 1 }
}

/// The attribute that names `gateway` as the next hop of a route of `family`: a gateway of the
/// other family goes into an attribute of its own.
fn gateway_attribute(family: AddressFamily, gateway: IpAddr) -> RouteAttribute {
    if family_of(&gateway) == family {
        return RouteAttribute::Gateway(RouteAddress::from(gateway));
    }
    RouteAttribute::Via(match gateway {
        IpAddr::V4(ip) => RouteVia::Inet(ip),
        IpAddr::V6(ip) => RouteVia::Inet6(ip),
    })
}

/// What the kernel is asked to add or to remove for `route`. To remove, only what tells the
/// route from others is named: the kernel compares what a request names and nothing else.
fn message(route: &Route, remove: bool) -> RouteMessage {
    let family = family_of(&route.destination.addr());
    let mut message = RouteMessage::default();
    message.header.address_family = family;
    message.header.destination_prefix_length = route.destination.prefix_len();
    // The header holds a table in one byte; a larger number goes into an attribute.
    match u8::try_from(route.table) {
        Ok(table) => message.header.table = table,
        Err(_) => {
            message.header.table = RouteHeader::RT_TABLE_UNSPEC;
            message.attributes.push(RouteAttribute::Table(route.table));
        }
    }
    let kind = match route.kind {
        Kind::Unicast => RouteType::Unicast,
        Kind::Local => RouteType::Local,
        Kind::Broadcast => RouteType::Broadcast,
        Kind::Multicast => RouteType::Multicast,
        Kind::Blackhole => RouteType::BlackHole,
        Kind::Unreachable => RouteType::Unreachable,
        Kind::Prohibit => RouteType::Prohibit,
        Kind::Throw => RouteType::Throw,
        Kind::Other => RouteType::Unspec,
    };
    if remove {
        message.header.scope = RouteScope::NoWhere;
        message.header.kind = if route.kind == Kind::Unicast { RouteType::Unspec } else { kind };
    } else {
        message.header.kind = kind;
        message.header.protocol = match route.origin {
            Origin::Kernel => RouteProtocol::Kernel,
            Origin::Boot => RouteProtocol::Boot,
            Origin::Static => RouteProtocol::Static,
            Origin::Dhcp => RouteProtocol::Dhcp,
            Origin::RouterAdvertisement => RouteProtocol::Ra,
            Origin::Redirect => RouteProtocol::IcmpRedirect,
            Origin::Other(number) => RouteProtocol::from(number),
        };
        message.header.scope = match route.kind {
            Kind::Local => RouteScope::Host,
            Kind::Broadcast | Kind::Multicast => RouteScope::Link,
            Kind::Unicast if route.gateway.is_none() && route.hops.is_empty() => RouteScope::Link,
            _ => RouteScope::Universe,
        };
    }
    if route.destination.prefix_len() > 0 {
        message.attributes.push(RouteAttribute::Destination(RouteAddress::from(route.destination.addr())));
    }
    if route.metric != 0 {
        message.attributes.push(RouteAttribute::Priority(route.metric));
    }
    if route.hops.is_empty() {
        if let Some(gateway) = route.gateway {
            message.attributes.push(gateway_attribute(family, gateway));
        }
        if let Some(link) = route.link {
            message.attributes.push(RouteAttribute::Oif(link));
        }
    } else {
        let hops = route.hops.iter().map(|hop| {
            let mut next = RouteNextHop::default();
            next.flags = RouteNextHopFlags::empty();
            next.hops = u8::try_from(hop.weight.saturating_sub(1)).unwrap_or(u8::MAX);
            next.interface_index = hop.link.unwrap_or(0);
            next.attributes = hop.gateway.map(|gateway| gateway_attribute(family, gateway)).into_iter().collect();
            next
        });
        message.attributes.push(RouteAttribute::MultiPath(hops.collect()));
    }
    if !remove {
        if let Some(source) = route.source {
            message.attributes.push(RouteAttribute::PrefSource(RouteAddress::from(source)));
        }
        if let Some(mtu) = route.mtu {
            message.attributes.push(RouteAttribute::Metrics(vec![RouteMetric::Mtu(mtu)]));
        }
    }
    message
}

pub(crate) fn add(route: &Route) -> io::Result<()> {
    Netlink::new()?.request(RouteNetlinkMessage::NewRoute(message(route, false)), NLM_F_CREATE | NLM_F_EXCL).map(drop)
}

pub(crate) fn replace(route: &Route) -> io::Result<()> {
    Netlink::new()?.request(RouteNetlinkMessage::NewRoute(message(route, false)), NLM_F_CREATE | NLM_F_REPLACE).map(drop)
}

pub(crate) fn remove(route: &Route) -> io::Result<()> {
    let removed = Netlink::new()?.request(RouteNetlinkMessage::DelRoute(message(route, true)), 0);
    removed.map(drop).map_err(|error| match error.raw_os_error() {
        // What the kernel answers when it has no such route.
        Some(libc::ESRCH) => io::Error::new(io::ErrorKind::NotFound, "the system has no such route"),
        _ => error,
    })
}

/// The kernel answers two questions. Which route of its tables matches, with the table, the
/// prefix and the cost; and what it would do with the packet, which names the address to send
/// from and the one next hop it picks among several.
pub(crate) fn lookup(lookup: &Lookup) -> io::Result<Route> {
    let family = family_of(&lookup.destination);
    let length = if family == AddressFamily::Inet { 32 } else { 128 };
    let question = |flags: RouteFlags| {
        let mut message = RouteMessage::default();
        message.header.address_family = family;
        message.header.destination_prefix_length = length;
        message.header.flags = flags;
        message.attributes.push(RouteAttribute::Destination(RouteAddress::from(lookup.destination)));
        if let Some(source) = lookup.source {
            message.header.source_prefix_length = length;
            message.attributes.push(RouteAttribute::Source(RouteAddress::from(source)));
        }
        if let Some(link) = lookup.link {
            message.attributes.push(RouteAttribute::Oif(link));
        }
        if let Some(mark) = lookup.mark {
            message.attributes.push(RouteAttribute::Mark(mark));
        }
        if let Some(uid) = lookup.uid {
            message.attributes.push(RouteAttribute::Uid(uid));
        }
        if let Some(input) = lookup.input {
            message.attributes.push(RouteAttribute::Iif(input));
        }
        if let Some((protocol, port)) = lookup.port {
            message.attributes.push(RouteAttribute::IpProto(match protocol {
                crate::Protocol::Tcp => libc::IPPROTO_TCP as u8,
                crate::Protocol::Udp => libc::IPPROTO_UDP as u8,
            }));
            message.attributes.push(RouteAttribute::Dport(port));
        }
        RouteNetlinkMessage::GetRoute(message)
    };
    let mut netlink = Netlink::new()?;
    let mut answer = |flags: RouteFlags| -> io::Result<Route> {
        let replies = netlink.request(question(flags), 0).map_err(unreachable)?;
        replies
            .iter()
            .find_map(|reply| match reply {
                RouteNetlinkMessage::NewRoute(message) => route(message),
                _ => None,
            })
            .ok_or_else(|| io::Error::other("the kernel did not report a route"))
    };
    let mut matched = answer(RouteFlags::FibMatch | RouteFlags::LookupTable)?;
    let chosen = answer(RouteFlags::LookupTable)?;
    if !matches!(matched.kind, Kind::Unicast | Kind::Local | Kind::Broadcast | Kind::Multicast) {
        return Err(io::Error::new(io::ErrorKind::NetworkUnreachable, format!("a route that drops packets: {:?}", matched.kind)));
    }
    matched.gateway = chosen.gateway;
    matched.link = chosen.link;
    matched.source = chosen.source;
    Ok(matched)
}

/// The kernel's ways of saying that no route leads to a destination, as one kind of error.
fn unreachable(error: io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ESRCH) => io::Error::new(io::ErrorKind::NetworkUnreachable, error),
        _ => error,
    }
}

/// The groups that tell of routes: each message is one route that was added, replaced or
/// removed.
struct RouteSource {
    events: Events,
    shared: Arc<Shared<Route>>,
}

/// Every key a route to the same destinations with the same cost in the same table can have.
fn same_place(route: &Route) -> std::ops::RangeInclusive<<Route as Item>::Key> {
    let place = (route.table, route.destination, route.metric);
    let last = Some(IpAddr::V6(Ipv6Addr::from(u128::MAX)));
    (place.0, place.1, place.2, None, None, None)..=(place.0, place.1, place.2, Some(u32::MAX), last, last)
}

impl Source for RouteSource {
    fn fd(&self) -> RawFd {
        self.events.fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        let shared = &self.shared;
        // A message about a route with several next hops, or about a route added next to
        // another in the same place, does not say what became of the routes that were there.
        // And the kernel drops the IPv4 routes of an interface that goes down or away without
        // a message for any of them: all it tells is what became of the interface.
        let mut unclear = false;
        let drained = self.events.drain(|flags, message| match message {
            RouteNetlinkMessage::NewLink(_) | RouteNetlinkMessage::DelLink(_) => unclear = true,
            RouteNetlinkMessage::NewRoute(message) => {
                if let Some(route) = kept(&message) {
                    unclear |= flags & NLM_F_APPEND != 0 || !route.hops.is_empty();
                    if flags & NLM_F_REPLACE != 0 {
                        // The kernel tells of the route that took a place, not of the one
                        // that left it.
                        shared.swap(same_place(&route), route);
                    } else {
                        shared.set(route);
                    }
                }
            }
            RouteNetlinkMessage::DelRoute(message) => {
                if let Some(route) = kept(&message) {
                    unclear |= !route.hops.is_empty();
                    shared.remove(&route.key());
                }
            }
            _ => {}
        });
        // Then, and when messages were lost, the routes are read as a whole.
        let result = match drained {
            Ok(lost) if lost || unclear => list().map(|routes| shared.replace(routes)),
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        };
        if let Err(error) = &result {
            shared.fail(error);
        }
        result
    }

    fn fail(&mut self, error: &io::Error) {
        self.shared.fail(error);
    }
}

pub(crate) fn watch() -> io::Result<Watcher<Route>> {
    let events = Events::new(&[RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_ROUTE, RTNLGRP_LINK])?;
    let shared = Shared::new(list()?);
    let registration = poller::register(RouteSource { events, shared: shared.clone() })?;
    Ok(Watcher::new(shared, registration))
}
