//! Interfaces and their addresses over rtnetlink.

use std::io;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::Arc;

use ipnet::IpNet;
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::address::{AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage, AddressScope};
use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkLayerType, LinkMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use super::netlink::{Events, Netlink, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV6_IFADDR, RTNLGRP_LINK};
use crate::links::{Address, Kind, Link};
use crate::sys::unix::poller::{self, Source};
use crate::watch::{Shared, Watcher};

/// Whether the kernel refused a question because of who asks. Android lets an application
/// ask for the addresses of the host and not for its interfaces.
fn refused(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM))
}

/// One request about the interface `name`, which the kernel answers in `request` behind the
/// name.
fn ask(socket: &socket2::Socket, request: libc::c_ulong, name: &[libc::c_char; libc::IF_NAMESIZE]) -> io::Result<libc::ifreq> {
    use std::os::fd::AsRawFd;
    // SAFETY: plain old data.
    let mut asked: libc::ifreq = unsafe { std::mem::zeroed() };
    asked.ifr_name = *name;
    // Android's C library takes the number of a request as a narrower type.
    // SAFETY: the request reads the name and writes the rest of what it is handed.
    match unsafe { libc::ioctl(socket.as_raw_fd(), request as _, &raw mut asked) } {
        0 => Ok(asked),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The interfaces that have an address, as far as a program learns of them that may not ask
/// for the interfaces themselves: the addresses say which interfaces there are, and each
/// interface is asked for its name, its flags and its MTU. What kind an interface is shows
/// in its flags alone, and its hardware address is not told.
fn by_addresses(netlink: &mut Netlink, only: Option<u32>) -> io::Result<Vec<Link>> {
    let mut links: Vec<Link> = Vec::new();
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
    for reply in netlink.dump(RouteNetlinkMessage::GetAddress(AddressMessage::default()))? {
        let RouteNetlinkMessage::NewAddress(message) = reply else {
            continue;
        };
        let index = message.header.index;
        let Some(address) = address(&message).filter(|_| only.is_none_or(|only| only == index)) else {
            continue;
        };
        if let Some(link) = links.iter_mut().find(|link| link.index == index) {
            link.addresses.push(address);
            continue;
        }
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: `name` holds the longest name and its NUL.
        if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
            // An interface that went since its address was listed.
            continue;
        }
        let gone = |error: &io::Error| error.raw_os_error() == Some(libc::ENODEV);
        let flags = match ask(&socket, libc::SIOCGIFFLAGS, &name) {
            // SAFETY: the request filled in the flags.
            Ok(asked) => libc::c_int::from(unsafe { asked.ifr_ifru.ifru_flags }),
            Err(error) if gone(&error) => continue,
            Err(error) => return Err(error),
        };
        let mtu = match ask(&socket, libc::SIOCGIFMTU, &name) {
            // SAFETY: the request filled in the MTU.
            Ok(asked) => unsafe { asked.ifr_ifru.ifru_mtu }.max(0) as u32,
            Err(error) if gone(&error) => continue,
            Err(error) => return Err(error),
        };
        let has = |flag: libc::c_int| flags & flag != 0;
        links.push(Link {
            index,
            // SAFETY: the system wrote a name that ends with a NUL.
            name: unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_string_lossy().into_owned(),
            kind: if has(libc::IFF_LOOPBACK) {
                Kind::Loopback
            } else if has(libc::IFF_POINTOPOINT) || has(libc::IFF_NOARP) {
                Kind::Ip
            } else if has(libc::IFF_BROADCAST) {
                Kind::Ethernet
            } else {
                Kind::Other
            },
            up: has(libc::IFF_UP),
            running: has(libc::IFF_UP) && has(libc::IFF_RUNNING),
            point_to_point: has(libc::IFF_POINTOPOINT),
            broadcast: has(libc::IFF_BROADCAST),
            multicast: has(libc::IFF_MULTICAST),
            mtu,
            metrics: [0, 0],
            hardware_address: Vec::new(),
            addresses: vec![address],
        });
    }
    links.sort_by_key(|link| link.index);
    for link in &mut links {
        link.addresses.sort();
    }
    Ok(links)
}

pub(crate) fn list() -> io::Result<Vec<Link>> {
    let mut netlink = Netlink::new()?;
    let dumped = match netlink.dump(RouteNetlinkMessage::GetLink(LinkMessage::default())) {
        Err(error) if refused(&error) => return by_addresses(&mut netlink, None),
        dumped => dumped?,
    };
    let mut links: Vec<Link> = dumped
        .into_iter()
        .filter_map(|reply| match reply {
            RouteNetlinkMessage::NewLink(message) => Some(link(&message)),
            _ => None,
        })
        .collect();
    for reply in netlink.dump(RouteNetlinkMessage::GetAddress(AddressMessage::default()))? {
        let RouteNetlinkMessage::NewAddress(message) = reply else {
            continue;
        };
        // An address of a link that appeared after the links were read comes with the next
        // reading.
        if let Some(address) = address(&message)
            && let Some(link) = links.iter_mut().find(|link| link.index == message.header.index)
        {
            link.addresses.push(address);
        }
    }
    for link in &mut links {
        link.addresses.sort();
    }
    Ok(links)
}

pub(crate) fn get(index: u32) -> io::Result<Link> {
    let mut netlink = Netlink::new()?;
    let mut message = LinkMessage::default();
    message.header.index = index;
    let told = match netlink.request(RouteNetlinkMessage::GetLink(message), 0) {
        Err(error) if refused(&error) => {
            let missing = || io::Error::new(io::ErrorKind::NotFound, format!("no interface with the index {index} has an address"));
            return by_addresses(&mut netlink, Some(index))?.pop().ok_or_else(missing);
        }
        Err(error) if error.raw_os_error() == Some(libc::ENODEV) => return Err(io::Error::new(io::ErrorKind::NotFound, format!("no interface has the index {index}"))),
        told => told?,
    };
    let mut found = told
        .into_iter()
        .find_map(|reply| match reply {
            RouteNetlinkMessage::NewLink(message) => Some(link(&message)),
            _ => None,
        })
        .ok_or_else(|| io::Error::other("the kernel did not report the link"))?;
    for reply in netlink.dump(RouteNetlinkMessage::GetAddress(AddressMessage::default()))? {
        if let RouteNetlinkMessage::NewAddress(message) = reply
            && message.header.index == index
            && let Some(address) = address(&message)
        {
            found.addresses.push(address);
        }
    }
    found.addresses.sort();
    Ok(found)
}

fn link(message: &LinkMessage) -> Link {
    let flags = message.header.flags;
    let mut link = Link {
        index: message.header.index,
        name: String::new(),
        kind: match message.header.link_layer_type {
            LinkLayerType::Loopback => Kind::Loopback,
            LinkLayerType::Ether => Kind::Ethernet,
            LinkLayerType::None
            | LinkLayerType::Ppp
            | LinkLayerType::Rawip
            | LinkLayerType::Tunnel
            | LinkLayerType::Tunnel6
            | LinkLayerType::Sit
            | LinkLayerType::Ipgre
            | LinkLayerType::Ip6gre => Kind::Ip,
            _ => Kind::Other,
        },
        up: flags.contains(LinkFlags::Up),
        running: flags.contains(LinkFlags::Up | LinkFlags::Running),
        point_to_point: flags.contains(LinkFlags::Pointopoint),
        broadcast: flags.contains(LinkFlags::Broadcast),
        multicast: flags.contains(LinkFlags::Multicast),
        mtu: 0,
        metrics: [0, 0],
        hardware_address: Vec::new(),
        addresses: Vec::new(),
    };
    for attribute in &message.attributes {
        match attribute {
            LinkAttribute::IfName(name) => link.name.clone_from(name),
            LinkAttribute::Mtu(mtu) => link.mtu = *mtu,
            LinkAttribute::Address(bytes) => link.hardware_address.clone_from(bytes),
            _ => {}
        }
    }
    // An interface without a link header reports an address of no bytes or of zeros only.
    if link.kind != Kind::Ethernet && link.hardware_address.iter().all(|byte| *byte == 0) {
        link.hardware_address.clear();
    }
    link
}

fn address(message: &AddressMessage) -> Option<Address> {
    let mut local = None;
    let mut other = None;
    let mut broadcast = None;
    let mut flags = AddressFlags::from_bits_retain(u32::from(message.header.flags.bits()));
    for attribute in &message.attributes {
        match attribute {
            AddressAttribute::Local(ip) => local = Some(*ip),
            AddressAttribute::Address(ip) => other = Some(*ip),
            AddressAttribute::Broadcast(ip) => broadcast = Some(*ip),
            AddressAttribute::Flags(all) => flags = *all,
            _ => {}
        }
    }
    // On a point-to-point interface the kernel calls its own address the local one and the
    // peer's the address; elsewhere both are the same, and an IPv6 address has only the latter.
    let ip = local.or(other)?;
    let v6 = ip.is_ipv6();
    Some(Address {
        net: IpNet::new(ip, message.header.prefix_len).ok()?,
        peer: other.filter(|other| *other != ip),
        broadcast,
        // An optimistic address is used while it is checked.
        tentative: flags.contains(AddressFlags::Tentative) && !flags.contains(AddressFlags::Optimistic),
        duplicated: flags.contains(AddressFlags::Dadfailed),
        deprecated: flags.contains(AddressFlags::Deprecated),
        // The flag that marks a secondary IPv4 address marks a temporary IPv6 address.
        temporary: v6 && flags.contains(AddressFlags::Secondary),
    })
}

fn set_link(index: u32, change: impl FnOnce(&mut LinkMessage)) -> io::Result<()> {
    let mut message = LinkMessage::default();
    message.header.index = index;
    change(&mut message);
    Netlink::new()?.request(RouteNetlinkMessage::SetLink(message), 0).map(drop)
}

pub(crate) fn set_up(index: u32, up: bool) -> io::Result<()> {
    set_link(index, |message| {
        message.header.flags = if up { LinkFlags::Up } else { LinkFlags::empty() };
        message.header.change_mask = LinkFlags::Up;
    })
}

pub(crate) fn set_mtu(index: u32, mtu: u32) -> io::Result<()> {
    set_link(index, |message| message.attributes.push(LinkAttribute::Mtu(mtu)))
}

fn address_message(index: u32, net: IpNet) -> AddressMessage {
    let mut message = AddressMessage::default();
    message.header.index = index;
    message.header.prefix_len = net.prefix_len();
    message.header.scope = AddressScope::Universe;
    message.header.family = if net.addr().is_ipv4() { AddressFamily::Inet } else { AddressFamily::Inet6 };
    message.header.flags = AddressHeaderFlags::Permanent;
    message.attributes.push(AddressAttribute::Local(net.addr()));
    message
}

pub(crate) fn add_address(index: u32, address: &Address) -> io::Result<()> {
    let net = address.net;
    let mut message = address_message(index, net);
    message.attributes.push(AddressAttribute::Address(address.peer.unwrap_or(net.addr())));
    let broadcast = match (net, address.peer) {
        (IpNet::V4(v4), None) if v4.prefix_len() < 31 => Some(address.broadcast.unwrap_or(v4.broadcast())),
        _ => None,
    };
    if let Some(broadcast) = broadcast {
        message.attributes.push(AddressAttribute::Broadcast(broadcast));
    }
    Netlink::new()?.request(RouteNetlinkMessage::NewAddress(message), NLM_F_CREATE | NLM_F_EXCL).map(drop)
}

pub(crate) fn remove_address(index: u32, net: IpNet) -> io::Result<()> {
    Netlink::new()?.request(RouteNetlinkMessage::DelAddress(address_message(index, net)), 0).map(drop)
}

/// The groups that tell of links and addresses. Whatever one of them says, the links are
/// read again: an interface and its addresses are one thing to a watcher, and the kernel
/// reports them apart.
struct LinkSource {
    events: Events,
    shared: Arc<Shared<Link>>,
}

impl Source for LinkSource {
    fn fd(&self) -> RawFd {
        self.events.fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        let result = self.events.drain(|_, _| {}).and_then(|_| list());
        match result {
            Ok(links) => {
                self.shared.replace(links);
                Ok(())
            }
            Err(error) => {
                self.shared.fail(&error);
                Err(error)
            }
        }
    }

    fn fail(&mut self, error: &io::Error) {
        self.shared.fail(error);
    }
}

pub(crate) fn watch() -> io::Result<Watcher<Link>> {
    // Listening begins before the first reading, so that no change falls between the two.
    let events = Events::new(&[RTNLGRP_LINK, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV6_IFADDR])?;
    let shared = Shared::new(list()?);
    let registration = poller::register(LinkSource { events, shared: shared.clone() })?;
    Ok(Watcher::new(shared, registration))
}

/// The address of `ip`'s family as the kernel names it.
pub(super) fn family_of(ip: &IpAddr) -> AddressFamily {
    if ip.is_ipv4() { AddressFamily::Inet } else { AddressFamily::Inet6 }
}
