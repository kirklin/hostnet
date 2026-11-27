//! The messages of the routing socket of the systems descended from BSD, read from bytes and
//! written to bytes. What a system lists through `sysctl` and what it sends through the
//! socket are the same messages.

// A system uses its own layout; the others are there to be tested on it.
#[allow(dead_code)]
pub(crate) mod layout;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use layout::{
    Field, IFF_BROADCAST, IFF_LOOPBACK, IFF_MULTICAST, IFF_POINTOPOINT, IFF_RUNNING, IFF_UP, Layout, Lengths, LinkHeader, RTA_BRD, RTA_DST, RTA_GATEWAY,
    RTA_IFA, RTA_IFP, RTA_NETMASK, RTF_BLACKHOLE, RTF_DYNAMIC, RTF_GATEWAY, RTF_HOST, RTF_PROTO1, RTF_PROTO2, RTF_REJECT, RTF_STATIC, RTF_UP, RTV_MTU,
    Start,
};

use crate::links::{Address, Kind as LinkKind, Link};
use crate::routes::{Kind, Origin, Route};

/// The family of IPv4 addresses, which every system numbers the same.
const AF_INET: u8 = 2;

/// How many socket addresses a message can name.
const SLOTS: usize = 16;

/// The types of interfaces, as every one of these systems numbers them.
const IFT_ETHER: u8 = 0x6;
const IFT_PPP: u8 = 0x17;
const IFT_LOOP: u8 = 0x18;
const IFT_IEEE80211: u8 = 0x47;
const IFT_TUNNEL: u8 = 0x83;
const IFT_L2VLAN: u8 = 0x87;
const IFT_BRIDGE: u8 = 0xd1;
const IFT_GIF: u8 = 0xf0;

fn number(bytes: &[u8], field: Field) -> Option<u64> {
    let bytes = bytes.get(field.at..field.at + field.width)?;
    Some(match field.width {
        1 => u64::from(bytes[0]),
        2 => u64::from(u16::from_ne_bytes(bytes.try_into().ok()?)),
        4 => u64::from(u32::from_ne_bytes(bytes.try_into().ok()?)),
        _ => u64::from_ne_bytes(bytes.try_into().ok()?),
    })
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    number(bytes, Field { at, width: 2 }).map(|value| value as u16)
}

fn i32_at(bytes: &[u8], at: usize) -> Option<i32> {
    number(bytes, Field { at, width: 4 }).map(|value| value as i32)
}

fn begin(message: &[u8], start: Start) -> Option<usize> {
    match start {
        Start::After(size) => Some(size),
        Start::At(at) => u16_at(message, at).map(usize::from),
    }
}

/// The socket addresses of a message, each in its place by the bit that announces it.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Addresses<'a> {
    slots: [Option<&'a [u8]>; SLOTS],
}

impl<'a> Addresses<'a> {
    /// Reads the addresses that the bits of `present` announce from `bytes`, as far as they
    /// are there.
    fn read(layout: &Layout, present: i32, mut bytes: &'a [u8]) -> Addresses<'a> {
        let mut addresses = Addresses::default();
        for (slot, place) in addresses.slots.iter_mut().enumerate() {
            if present & (1 << slot) == 0 {
                continue;
            }
            let (length, step) = match layout.lengths {
                Lengths::Counted(unit) => match bytes.first() {
                    Some(0) => (0, unit),
                    Some(length) => (usize::from(*length), usize::from(*length).next_multiple_of(unit)),
                    None => break,
                },
                Lengths::ByFamily => {
                    let Some(family) = bytes.first_chunk::<2>().map(|family| u16::from_ne_bytes(*family)) else {
                        break;
                    };
                    let length = if family == u16::from(AF_INET) {
                        16
                    } else if family == u16::from(layout.inet6) {
                        32
                    } else if family == u16::from(layout.link_family) {
                        layout.link_address
                    } else {
                        16
                    };
                    (length, length)
                }
            };
            // An address may be cut short by the end of the message: a mask is.
            *place = Some(&bytes[..length.min(bytes.len())]);
            bytes = bytes.get(step..).unwrap_or(&[]);
        }
        addresses
    }

    fn raw(&self, slot: usize) -> Option<&'a [u8]> {
        self.slots[slot]
    }

    /// Where in a socket address the family is, and where the address of each family is.
    fn family(layout: &Layout, address: &[u8]) -> Option<u8> {
        match layout.lengths {
            Lengths::Counted(_) => address.get(1).copied(),
            Lengths::ByFamily => address.first_chunk::<2>().map(|family| u16::from_ne_bytes(*family) as u8),
        }
    }

    /// The IP address in a slot, and the interface a link-local IPv6 address is on.
    fn ip(&self, layout: &Layout, slot: usize) -> Option<(IpAddr, u32)> {
        let address = self.raw(slot)?;
        let family = Addresses::family(layout, address)?;
        if family == AF_INET {
            return Some((IpAddr::V4(Ipv4Addr::from(*address.get(4..8)?.first_chunk::<4>()?)), 0));
        }
        if family != layout.inet6 {
            return None;
        }
        let mut bytes = *address.get(8..24)?.first_chunk::<16>()?;
        let mut scope = address.get(24..28).and_then(|scope| scope.first_chunk::<4>()).map_or(0, |scope| u32::from_ne_bytes(*scope));
        // An address of one link, or a group of one link or one interface, may carry the
        // index of its interface in its third and fourth bytes.
        let of_a_link = (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80) || (bytes[0] == 0xff && matches!(bytes[1] & 0x0f, 1 | 2));
        if of_a_link && (bytes[2] != 0 || bytes[3] != 0) {
            scope = u32::from(u16::from_be_bytes([bytes[2], bytes[3]]));
            bytes[2] = 0;
            bytes[3] = 0;
        }
        Some((IpAddr::V6(Ipv6Addr::from(bytes)), scope))
    }

    /// The index and the hardware address of the interface a slot names.
    fn link(&self, layout: &Layout, slot: usize) -> Option<(u32, &'a [u8])> {
        let address = self.raw(slot)?;
        if Addresses::family(layout, address)? != layout.link_family {
            return None;
        }
        // The fields of the address begin behind its family, which is two bytes with or
        // without a length in front.
        let index = u32::from(u16_at(address, 2)?);
        let name = usize::from(*address.get(5)?);
        let hardware = usize::from(*address.get(6)?);
        Some((index, address.get(8 + name..8 + name + hardware).unwrap_or(&[])))
    }

    /// The length of the prefix a mask stands for. A mask comes whole or cut off behind its
    /// last byte that is not zero, and its family is not to be relied on: `of` is the address
    /// it is the mask of.
    fn prefix(&self, layout: &Layout, slot: usize, of: &IpAddr) -> Option<u8> {
        let mask = self.raw(slot)?;
        let range = if of.is_ipv4() { 4..8 } else { 8..24 };
        let counted = match layout.lengths {
            Lengths::Counted(_) => mask.first().map_or(0, |length| usize::from(*length)).min(mask.len()),
            Lengths::ByFamily => mask.len(),
        };
        let mut length = 0u8;
        for at in range {
            let byte = if at < counted { mask[at] } else { 0 };
            length += byte.leading_ones() as u8;
            if byte != 0xff {
                break;
            }
        }
        Some(length)
    }
}

/// A message about a route.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RouteMessage<'a> {
    pub kind: u8,
    pub flags: i32,
    pub index: u32,
    pub table: u32,
    pub priority: u8,
    pub pid: i32,
    pub seq: i32,
    pub errno: i32,
    /// The largest packet, if the route has one of its own.
    pub mtu: Option<u32>,
    pub addresses: Addresses<'a>,
}

/// A message about an interface.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LinkMessage<'a> {
    pub index: u32,
    pub flags: i32,
    pub kind: u8,
    pub mtu: u32,
    /// Whether the link is up, where the message says.
    pub link_up: Option<bool>,
    pub addresses: Addresses<'a>,
}

/// A message about an address of an interface.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AddressMessage<'a> {
    pub index: u32,
    pub addresses: Addresses<'a>,
}

/// One message.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Message<'a> {
    Route(RouteMessage<'a>),
    Link(LinkMessage<'a>),
    /// An address that is there, or that changed.
    Address(AddressMessage<'a>),
    /// An address is gone.
    AddressGone,
    /// An interface arrived or left.
    Announce,
    /// Messages were lost.
    Lost,
    /// A message the library has no use for.
    Other,
}

/// The messages in `bytes`, which holds what a listing returned or what was read from the
/// socket: each message begins with its own length.
pub(crate) fn messages<'a>(layout: &'a Layout, mut bytes: &'a [u8]) -> impl Iterator<Item = Message<'a>> + 'a {
    std::iter::from_fn(move || {
        let length = usize::from(u16_at(bytes, 0)?);
        if length < 4 || length > bytes.len() {
            bytes = &[];
            return None;
        }
        let (message, rest) = bytes.split_at(length);
        bytes = rest;
        Some(read(layout, message).unwrap_or(Message::Other))
    })
}

fn read<'a>(layout: &Layout, message: &'a [u8]) -> Option<Message<'a>> {
    if message[2] != layout.version {
        return Some(Message::Other);
    }
    let kind = message[3];
    let after = |start: Start, present: i32| Some(Addresses::read(layout, present, message.get(begin(message, start)?..)?));
    let link = |header: &LinkHeader| -> Option<Message<'a>> {
        let data = message.get(begin(message, header.data)?..)?;
        Some(Message::Link(LinkMessage {
            index: u32::from(u16_at(message, header.index)?),
            flags: i32_at(message, header.flags)?,
            kind: *data.first()?,
            mtu: number(data, header.mtu)? as u32,
            // A state of zero says that the interface does not know, as a loopback does not.
            link_up: header.link_state.and_then(|state| number(data, state)).map(|state| state == 0 || state >= header.link_up),
            addresses: after(header.start, i32_at(message, header.addrs)?)?,
        }))
    };
    if kind == layout.info {
        return link(&layout.link);
    }
    if let Some((listed, header)) = &layout.listed_info
        && kind == *listed
    {
        return link(header);
    }
    if kind == layout.deleted_address {
        return Some(Message::AddressGone);
    }
    if kind == layout.new_address || Some(kind) == layout.changed_address {
        return Some(Message::Address(AddressMessage {
            index: u32::from(u16_at(message, layout.address.index)?),
            addresses: after(layout.address.start, i32_at(message, layout.address.addrs)?)?,
        }));
    }
    if layout.announce.is_some_and(|announce| announce.kind == kind) {
        return Some(Message::Announce);
    }
    if Some(kind) == layout.desync {
        return Some(Message::Lost);
    }
    if !(layout::RTM_ADD..=layout::RTM_GET).contains(&kind) && Some(kind) != layout.listed_route {
        return Some(Message::Other);
    }
    let header = &layout.route;
    let flags = i32_at(message, header.flags)?;
    let fixed = flags & layout.flags.fixed_mtu != 0 || number(message, header.locks)? & RTV_MTU != 0;
    Some(Message::Route(RouteMessage {
        kind,
        flags,
        index: u32::from(u16_at(message, header.index)?),
        table: header.table.and_then(|at| u16_at(message, at)).map_or(0, u32::from),
        priority: header.priority.and_then(|at| message.get(at).copied()).unwrap_or(0),
        pid: i32_at(message, header.pid)?,
        seq: i32_at(message, header.seq)?,
        errno: i32_at(message, header.errno)?,
        mtu: Some(number(message, header.mtu)? as u32).filter(|mtu| fixed && *mtu != 0),
        addresses: after(header.start, i32_at(message, header.addrs)?)?,
    }))
}

/// The priorities OpenBSD gives the routes it makes itself and those its programs propose.
const RTP_LOCAL: u8 = 1;
const RTP_CONNECTED: u8 = 4;
const RTP_PROPOSAL_DHCLIENT: u8 = 58;
const RTP_PROPOSAL_SLAAC: u8 = 59;
/// The part of a priority that is the priority.
const RTP_MASK: u8 = 0x7f;

impl RouteMessage<'_> {
    /// Whether the message is about a route of the system's table: one that is up and was
    /// not made for one neighbor or one destination while a route was used.
    pub fn of_the_table(&self, layout: &Layout) -> bool {
        self.flags & RTF_UP != 0 && self.flags & layout.flags.made_in_use == 0
    }

    /// The route the message describes, if it is one of IPv4 or IPv6. `table` is the table
    /// that was listed, on a system whose messages do not name one.
    pub fn route(&self, layout: &Layout, table: u32) -> Option<Route> {
        let (destination, _) = self.addresses.ip(layout, RTA_DST)?;
        let whole = if destination.is_ipv4() { 32 } else { 128 };
        let length = if self.flags & RTF_HOST != 0 { whole } else { self.addresses.prefix(layout, RTA_NETMASK, &destination).unwrap_or(whole) };
        let mut route = Route::new(IpNet::new(destination, length).ok()?);
        route.gateway = self.addresses.ip(layout, RTA_GATEWAY).map(|(gateway, _)| gateway).filter(|_| self.flags & RTF_GATEWAY != 0);
        // The interface is in the header, or in the address that names it in the router's
        // place, or in the one an answer to a question has for it.
        let named = |slot: usize| self.addresses.link(layout, slot).map(|(index, _)| index).filter(|index| *index != 0);
        route.link = Some(self.index).filter(|index| *index != 0).or_else(|| named(RTA_GATEWAY)).or_else(|| named(RTA_IFP));
        route.source = self.addresses.ip(layout, RTA_IFA).map(|(source, _)| source);
        route.metric = u32::from(self.priority & RTP_MASK);
        // A route for packets bound to one interface is in a table of that interface's own.
        route.table = if layout.flags.scoped != 0 && self.flags & layout.flags.scoped != 0 {
            self.index
        } else if layout.route.table.is_some() {
            self.table
        } else {
            table
        };
        let flags = &layout.flags;
        route.kind = if self.flags & RTF_REJECT != 0 {
            Kind::Unreachable
        } else if self.flags & RTF_BLACKHOLE != 0 {
            Kind::Blackhole
        } else if self.flags & flags.local != 0 {
            Kind::Local
        } else if self.flags & flags.broadcast != 0 {
            Kind::Broadcast
        } else if self.flags & flags.multicast != 0 {
            Kind::Multicast
        } else {
            Kind::Unicast
        };
        route.origin = match self.priority & RTP_MASK {
            RTP_PROPOSAL_DHCLIENT => Origin::Dhcp,
            RTP_PROPOSAL_SLAAC => Origin::RouterAdvertisement,
            RTP_LOCAL | RTP_CONNECTED => Origin::Kernel,
            _ if self.flags & RTF_PROTO1 != 0 => Origin::Other(1),
            _ if self.flags & RTF_PROTO2 != 0 => Origin::Other(2),
            _ if self.flags & RTF_DYNAMIC != 0 => Origin::Redirect,
            _ if self.flags & RTF_STATIC != 0 => Origin::Static,
            _ => Origin::Kernel,
        };
        route.mtu = self.mtu;
        Some(route)
    }
}

/// The routes of the table among the messages in `bytes`.
pub(crate) fn routes(layout: &Layout, bytes: &[u8], table: u32) -> Vec<Route> {
    messages(layout, bytes)
        .filter_map(|message| match message {
            Message::Route(route) if route.of_the_table(layout) => route.route(layout, table),
            _ => None,
        })
        .collect()
}

/// The interfaces among the messages in `bytes`, each with the addresses that follow it.
pub(crate) fn links(layout: &Layout, bytes: &[u8]) -> Vec<Link> {
    let mut links: Vec<Link> = Vec::new();
    for message in messages(layout, bytes) {
        match message {
            Message::Link(message) => {
                let (name, hardware) = message.addresses.raw(RTA_IFP).map_or((String::new(), Vec::new()), |address| named(layout, address));
                let point_to_point = message.flags & IFF_POINTOPOINT != 0;
                let loopback = message.flags & IFF_LOOPBACK != 0 || message.kind == IFT_LOOP;
                links.push(Link {
                    index: message.index,
                    name,
                    kind: if loopback {
                        LinkKind::Loopback
                    } else if matches!(message.kind, IFT_ETHER | IFT_IEEE80211 | IFT_L2VLAN | IFT_BRIDGE) {
                        LinkKind::Ethernet
                    } else if point_to_point || matches!(message.kind, IFT_PPP | IFT_TUNNEL | IFT_GIF) {
                        LinkKind::Ip
                    } else {
                        LinkKind::Other
                    },
                    up: message.flags & IFF_UP != 0,
                    running: message.flags & IFF_UP != 0 && message.flags & IFF_RUNNING != 0 && message.link_up.unwrap_or(true),
                    point_to_point,
                    broadcast: message.flags & IFF_BROADCAST != 0,
                    multicast: message.flags & IFF_MULTICAST != 0,
                    mtu: message.mtu,
                    metrics: [0, 0],
                    hardware_address: hardware,
                    addresses: Vec::new(),
                });
            }
            Message::Address(message) => {
                let Some(link) = links.iter_mut().rev().find(|link| link.index == message.index) else {
                    continue;
                };
                let Some((ip, _)) = message.addresses.ip(layout, RTA_IFA) else {
                    continue;
                };
                let whole = if ip.is_ipv4() { 32 } else { 128 };
                let length = message.addresses.prefix(layout, RTA_NETMASK, &ip).unwrap_or(whole);
                let Ok(net) = IpNet::new(ip, length) else {
                    continue;
                };
                let mut address = Address::new(net);
                // The slot holds the other end of a point-to-point interface, and the
                // broadcast address of any other.
                match message.addresses.ip(layout, RTA_BRD) {
                    Some((other, _)) if link.point_to_point => address.peer = Some(other).filter(|other| *other != ip),
                    Some((IpAddr::V4(broadcast), _)) if link.broadcast => address.broadcast = Some(broadcast),
                    _ => {}
                }
                link.addresses.push(address);
            }
            _ => {}
        }
    }
    for link in &mut links {
        link.addresses.sort();
        link.addresses.dedup();
    }
    links
}

/// The name and the hardware address in the socket address that names an interface.
fn named(layout: &Layout, address: &[u8]) -> (String, Vec<u8>) {
    if Addresses::family(layout, address) != Some(layout.link_family) {
        return (String::new(), Vec::new());
    }
    let name = address.get(5).map_or(0, |length| usize::from(*length));
    let hardware = address.get(6).map_or(0, |length| usize::from(*length));
    let text = address.get(8..8 + name).map_or(String::new(), |name| String::from_utf8_lossy(name).into_owned());
    (text, address.get(8 + name..8 + name + hardware).unwrap_or(&[]).to_vec())
}

/// What a message about a route is to do, and for which route.
pub(crate) struct Request<'a> {
    pub kind: u8,
    pub route: &'a Route,
    pub seq: i32,
    /// For a question: the route may be any that leads to the destination, not only the one
    /// to exactly these destinations.
    pub best: bool,
    /// An address of the route's interface, for a route to a link on a system that names the
    /// interface so.
    pub own: Option<IpAddr>,
}

/// The bytes of a message that asks the system to add, change, remove or tell a route.
pub(crate) fn write(layout: &Layout, request: &Request) -> Vec<u8> {
    let route = request.route;
    let header = &layout.route;
    let mut message = vec![0u8; header.size];
    let host = route.destination.prefix_len() == route.destination.max_prefix_len();
    let mut flags = RTF_UP | RTF_STATIC;
    let mut present: i32 = 1 << RTA_DST;
    let mut body = Vec::new();
    push_ip(layout, &mut body, route.destination.addr(), 0);
    let scoped = layout.flags.scoped != 0 && route.table != 0;
    // A route through a router names the router; one to destinations on a link names the
    // interface in the router's place.
    match (route.gateway, route.link) {
        (Some(gateway), _) => {
            flags |= RTF_GATEWAY;
            present |= 1 << RTA_GATEWAY;
            push_ip(layout, &mut body, gateway, route.link.unwrap_or(0));
        }
        // A question about the routes of one interface, on a system that names an interface
        // besides everything else, names it where an answer does.
        (None, Some(_)) if request.kind == layout::RTM_GET && layout.link_besides_address => {}
        (None, Some(link)) => {
            present |= 1 << RTA_GATEWAY;
            match request.own.filter(|_| layout.link_by_address) {
                Some(own) => push_ip(layout, &mut body, own, link),
                None => push_link(layout, &mut body, link),
            }
        }
        (None, None) => {}
    }
    let named_besides = layout.link_besides_address && request.own.is_some() && route.gateway.is_none();
    if host && !request.best {
        flags |= RTF_HOST;
    } else if !request.best {
        present |= 1 << RTA_NETMASK;
        push_ip(layout, &mut body, mask(&route.destination), 0);
    }
    match route.kind {
        Kind::Unreachable | Kind::Prohibit => flags |= RTF_REJECT,
        Kind::Blackhole => flags |= RTF_BLACKHOLE,
        _ => {}
    }
    match route.origin {
        Origin::Other(1) => flags |= RTF_PROTO1,
        Origin::Other(2) => flags |= RTF_PROTO2,
        _ => {}
    }
    // The interface is named besides the router where the caller chose it, and always asked
    // for in a question.
    if request.kind == layout::RTM_GET {
        present |= 1 << RTA_IFP;
        push_link(layout, &mut body, route.link.filter(|_| layout.link_besides_address).unwrap_or(0));
    } else if let (true, Some(link)) = (route.gateway.is_some() || named_besides, route.link) {
        present |= 1 << RTA_IFP;
        push_link(layout, &mut body, link);
    }
    if scoped {
        flags |= layout.flags.scoped;
    }
    message.extend_from_slice(&body);
    let length = message.len() as u16;
    message[0..2].copy_from_slice(&length.to_ne_bytes());
    message[2] = layout.version;
    message[3] = request.kind;
    if let Start::At(at) = header.start {
        message[at..at + 2].copy_from_slice(&(header.size as u16).to_ne_bytes());
    }
    let index = if scoped { route.table } else { route.link.unwrap_or(0) };
    message[header.index..header.index + 2].copy_from_slice(&(index as u16).to_ne_bytes());
    if let Some(at) = header.table {
        message[at..at + 2].copy_from_slice(&(route.table as u16).to_ne_bytes());
    }
    if let Some(at) = header.priority {
        message[at] = route.metric as u8;
    }
    message[header.flags..header.flags + 4].copy_from_slice(&flags.to_ne_bytes());
    message[header.addrs..header.addrs + 4].copy_from_slice(&present.to_ne_bytes());
    message[header.seq..header.seq + 4].copy_from_slice(&request.seq.to_ne_bytes());
    if let Some(mtu) = route.mtu {
        for (field, value) in [(header.inits, RTV_MTU), (header.locks, RTV_MTU), (header.mtu, u64::from(mtu))] {
            message[field.at..field.at + field.width].copy_from_slice(&value.to_ne_bytes()[..field.width]);
        }
    }
    message
}

/// The mask of a prefix as an address of its family.
fn mask(net: &IpNet) -> IpAddr {
    match net {
        IpNet::V4(net) => IpAddr::V4(net.netmask()),
        IpNet::V6(net) => IpAddr::V6(net.netmask()),
    }
}

/// Starts a socket address of `length` bytes and `family`, padded to the unit of the layout.
fn begin_address(layout: &Layout, body: &mut Vec<u8>, length: usize, family: u8) -> usize {
    let at = body.len();
    match layout.lengths {
        Lengths::Counted(unit) => {
            body.resize(at + length.next_multiple_of(unit), 0);
            body[at] = length as u8;
            body[at + 1] = family;
        }
        Lengths::ByFamily => {
            body.resize(at + length, 0);
            body[at..at + 2].copy_from_slice(&u16::from(family).to_ne_bytes());
        }
    }
    at
}

/// Adds the socket address of `ip`; `link` is the interface of a link-local IPv6 address.
fn push_ip(layout: &Layout, body: &mut Vec<u8>, ip: IpAddr, link: u32) {
    match ip {
        IpAddr::V4(ip) => {
            let at = begin_address(layout, body, 16, AF_INET);
            body[at + 4..at + 8].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            let length = if matches!(layout.lengths, Lengths::ByFamily) { 32 } else { 28 };
            let at = begin_address(layout, body, length, layout.inet6);
            let mut bytes = ip.octets();
            if ip.is_unicast_link_local() && link != 0 {
                if layout.embedded_scope {
                    bytes[2..4].copy_from_slice(&(link as u16).to_be_bytes());
                } else {
                    body[at + 24..at + 28].copy_from_slice(&link.to_ne_bytes());
                }
            }
            body[at + 8..at + 24].copy_from_slice(&bytes);
        }
    }
}

/// Adds the socket address that names the interface with this index, or no interface.
fn push_link(layout: &Layout, body: &mut Vec<u8>, index: u32) {
    let at = begin_address(layout, body, layout.link_address, layout.link_family);
    body[at + 2..at + 4].copy_from_slice(&(index as u16).to_ne_bytes());
}

#[cfg(test)]
mod tests;
