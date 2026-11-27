//! The tables illumos hands out when a stream of its IP driver is asked for them, as
//! `netstat` asks: the routes, and the connections of TCP and UDP with the processes that
//! made them. An answer is a row of tables, each a row of entries of one size, which the
//! answer itself tells. Everything here reads bytes that were read elsewhere.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::IpNet;

use crate::owner::Protocol;

/// What a request names to get the tables of IP, of TCP and of UDP.
pub(crate) const MIB2_IP: u32 = 260;
pub(crate) const MIB2_TCP: u32 = 262;
pub(crate) const MIB2_UDP: u32 = 263;
const MIB2_IP6: u32 = 268;
const MIB2_TCP6: u32 = 270;
const MIB2_UDP6: u32 = 271;

/// The tables of a group, by the name each has in its group.
const MIB2_IP_ROUTE: u32 = 21;
const MIB2_IP6_ROUTE: u32 = 23;
const MIB2_TCP_CONN: u32 = 13;
const MIB2_TCP6_CONN: u32 = 14;
const MIB2_UDP_ENTRY: u32 = 5;
const MIB2_UDP6_ENTRY: u32 = 6;
/// The table that has, for each entry of the table of connections before it, the socket
/// behind the entry.
const EXPER_SOCK_INFO: u32 = 106;

/// The messages of the transport interface that carry a request and its answers.
const T_SVR4_OPTMGMT_REQ: i32 = 9;
const T_ERROR_ACK: i32 = 18;
const T_OPTMGMT_ACK: i32 = 22;
/// The request asks for what is, and the answer says that it is given.
const T_CURRENT: i32 = 0x080;
const T_SUCCESS: i32 = 0x020;
/// The error of an answer is one of the system's own.
const TSYSERR: i32 = 8;
/// The system's error for a protocol that was not kept, which an answer with an error of
/// another kind is told as.
const EPROTO: i32 = 71;

/// The kinds of the entries of a table of routes that are no routes of the host: an address
/// of the host or of a network it is on, a copy the system made for one destination, and
/// entries that stand for no route.
const IRE_BROADCAST: i32 = 0x1;
const IRE_LOCAL: i32 = 0x4;
const IRE_LOOPBACK: i32 = 0x8;
const IRE_IF_CLONE: i32 = 0x400;
const IRE_MULTICAST: i32 = 0x800;
const IRE_NOROUTE: i32 = 0x1000;
/// A route to the destinations on a link.
const IRE_INTERFACE: i32 = 0x40 | 0x80;

pub(crate) const RTF_GATEWAY: i32 = 0x2;
pub(crate) const RTF_REJECT: i32 = 0x8;
pub(crate) const RTF_DYNAMIC: i32 = 0x10;
pub(crate) const RTF_STATIC: i32 = 0x800;
pub(crate) const RTF_BLACKHOLE: i32 = 0x1000;
/// The marks a program gives the routes it makes, to find them again.
pub(crate) const RTF_PROTO2: i32 = 0x4000;
pub(crate) const RTF_PROTO1: i32 = 0x8000;

/// The states of a UDP endpoint that has no peer and that has one.
const MIB2_UDP_IDLE: i32 = 2;
const MIB2_UDP_CONNECTED: i32 = 3;

/// One table of an answer: the group it is of, its name in the group, and its entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Table {
    pub level: u32,
    pub name: u32,
    pub data: Vec<u8>,
}

/// What the control part of one message of an answer says: which table the data part of
/// the message is, and how many bytes it has. The message that ends an answer has no data
/// part and says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Part {
    pub level: u32,
    pub name: u32,
    pub length: usize,
}

fn malformed(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("the tables of the system: {what}"))
}

fn i32_at(bytes: &[u8], at: usize) -> Option<i32> {
    bytes.get(at..at + 4).and_then(|bytes| bytes.first_chunk::<4>()).map(|bytes| i32::from_ne_bytes(*bytes))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    i32_at(bytes, at).map(|value| value as u32)
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    bytes.get(at..at + 8).and_then(|bytes| bytes.first_chunk::<8>()).map(|bytes| u64::from_ne_bytes(*bytes))
}

fn v4_at(bytes: &[u8], at: usize) -> Option<Ipv4Addr> {
    bytes.get(at..at + 4).and_then(|bytes| bytes.first_chunk::<4>()).map(|bytes| Ipv4Addr::from(*bytes))
}

fn v6_at(bytes: &[u8], at: usize) -> Option<Ipv6Addr> {
    bytes.get(at..at + 16).and_then(|bytes| bytes.first_chunk::<16>()).map(|bytes| Ipv6Addr::from(*bytes))
}

/// The control part of the message that asks for the tables of the group `level`.
pub(crate) fn request(level: u32) -> [u8; 28] {
    let mut bytes = [0u8; 28];
    // The request, the length and the place of the one option behind it, and what is asked
    // of the option; then the option: its group, its name, and a length that is not zero.
    let fields = [T_SVR4_OPTMGMT_REQ, 12, 16, T_CURRENT, level as i32, 0, 1];
    for (field, value) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
        *field = value.to_ne_bytes();
    }
    bytes
}

/// What the control part of a message of the answer says.
pub(crate) fn part(control: &[u8]) -> io::Result<Part> {
    let kind = i32_at(control, 0).ok_or_else(|| malformed("an answer without a kind"))?;
    if kind == T_ERROR_ACK {
        // The request that failed, the kind of the error, and the system's own error.
        let code = match (i32_at(control, 8), i32_at(control, 12)) {
            (Some(TSYSERR), Some(code)) if code != 0 => code,
            _ => EPROTO,
        };
        return Err(io::Error::from_raw_os_error(code));
    }
    if kind != T_OPTMGMT_ACK || i32_at(control, 12) != Some(T_SUCCESS) {
        return Err(malformed("an answer that is none"));
    }
    // The option of the answer begins where the answer says.
    let option = i32_at(control, 8).filter(|at| *at >= 16).ok_or_else(|| malformed("an answer without a table"))? as usize;
    match (u32_at(control, option), u32_at(control, option + 4), u32_at(control, option + 8)) {
        (Some(level), Some(name), Some(length)) => Ok(Part { level, name, length: length as usize }),
        _ => Err(malformed("an answer that is cut short")),
    }
}


/// A route as the tables have it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    pub destination: IpNet,
    /// The router of a route through a router; an address of the interface itself for a
    /// route to the destinations on a link.
    pub next_hop: IpAddr,
    /// The name of the interface the route is bound to, empty for a route that is bound to
    /// none.
    pub interface: String,
    /// The route leads to the destinations on a link.
    pub on_link: bool,
    pub flags: i32,
    /// The largest packet of the route, which is that of its interface for a route that has
    /// none of its own.
    pub mtu: u32,
}

/// The name in the place of a table where an interface is named: its length, then its bytes.
fn device(entry: &[u8], at: usize) -> Option<String> {
    let length = i32_at(entry, at)?.clamp(0, 32) as usize;
    let name = entry.get(at + 4..at + 4 + length)?;
    let name = name.split(|byte| *byte == 0).next().unwrap_or(&[]);
    Some(String::from_utf8_lossy(name).into_owned())
}

fn table<'a>(tables: &'a [Table], level: u32, name: u32) -> impl Iterator<Item = &'a Table> + 'a {
    tables.iter().filter(move |table| table.level == level && table.name == name)
}

/// The entries of the tables `name` of the group `level`, each `size` bytes of which the
/// first `known` are understood.
fn entries<'a>(tables: &'a [Table], level: u32, name: u32, size: Option<usize>, known: usize) -> io::Result<impl Iterator<Item = &'a [u8]> + 'a> {
    let mut found = table(tables, level, name).peekable();
    let size = match (size, found.peek()) {
        (Some(size), _) if size >= known => size,
        (_, None) => known,
        _ => return Err(malformed("a table whose entries have no size, or one that is too small")),
    };
    Ok(found.flat_map(move |table| table.data.chunks_exact(size)))
}

/// The size of an entry as the first table of its group says at `at`.
fn size(tables: &[Table], level: u32, at: usize) -> Option<usize> {
    table(tables, level, 0).next().and_then(|table| u32_at(&table.data, at)).map(|size| size as usize)
}

/// The routes of the host among the tables of the group of IP.
pub(crate) fn routes(tables: &[Table]) -> io::Result<Vec<Listed>> {
    let mut routes = Vec::new();
    let skipped = IRE_BROADCAST | IRE_LOCAL | IRE_LOOPBACK | IRE_IF_CLONE | IRE_MULTICAST | IRE_NOROUTE;
    for entry in entries(tables, MIB2_IP, MIB2_IP_ROUTE, size(tables, MIB2_IP, 80), 116)? {
        let read = || {
            let kind = i32_at(entry, 100)?;
            let length = u32::from(v4_at(entry, 72)?);
            // A mask whose ones do not all come first is no prefix.
            let destination = IpNet::new(IpAddr::V4(v4_at(entry, 0)?), length.leading_ones() as u8).ok().filter(|_| length.leading_ones() == length.count_ones())?;
            (kind & skipped == 0).then_some(Listed {
                destination,
                next_hop: IpAddr::V4(v4_at(entry, 56)?),
                interface: device(entry, 4)?,
                on_link: kind & IRE_INTERFACE != 0,
                flags: i32_at(entry, 112)?,
                mtu: u32_at(entry, 80)?,
            })
        };
        routes.extend(read());
    }
    for entry in entries(tables, MIB2_IP6, MIB2_IP6_ROUTE, size(tables, MIB2_IP6, 20), 152)? {
        let read = || {
            let kind = i32_at(entry, 136)?;
            let length = u8::try_from(i32_at(entry, 16)?).ok()?;
            (kind & skipped == 0).then_some(Listed {
                destination: IpNet::new(IpAddr::V6(v6_at(entry, 0)?), length).ok()?,
                next_hop: IpAddr::V6(v6_at(entry, 60)?),
                interface: device(entry, 24)?,
                on_link: kind & IRE_INTERFACE != 0,
                flags: i32_at(entry, 148)?,
                mtu: u32_at(entry, 104)?,
            })
        };
        routes.extend(read());
    }
    Ok(routes)
}

/// The socket of a connection or an endpoint, as far as the tables tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Socket {
    /// The process that made the socket or was the last to connect it; 0 for a socket the
    /// system made itself.
    pub process: u32,
    /// The number of the socket's node, which the files of a process that holds it have too.
    pub node: Option<u64>,
}

/// One entry of a table of connections or endpoints.
struct Entry {
    local: SocketAddr,
    /// The other end, or none for an endpoint without a peer.
    remote: Option<SocketAddr>,
    /// The entry has an address to be found by, which an endpoint that was not bound has not.
    bound: bool,
    process: u32,
}

fn port(entry: &[u8], at: usize) -> Option<u16> {
    u16::try_from(i32_at(entry, at)?).ok()
}

/// The entries of the tables of one protocol and one family, in the order the tables have
/// them, which is the order the table of sockets counts in.
fn listed(tables: &[Table], protocol: Protocol, v6: bool) -> io::Result<Vec<Entry>> {
    let peer = |state: i32, remote: SocketAddr| (state == MIB2_UDP_CONNECTED).then_some(remote);
    let bound = |state: i32| matches!(state, MIB2_UDP_IDLE | MIB2_UDP_CONNECTED);
    let (level, name, size_at, known): (u32, u32, usize, usize) = match (protocol, v6) {
        (Protocol::Tcp, false) => (MIB2_TCP, MIB2_TCP_CONN, 48, 164),
        (Protocol::Tcp, true) => (MIB2_TCP6, MIB2_TCP6_CONN, 208, 192),
        (Protocol::Udp, false) => (MIB2_UDP, MIB2_UDP_ENTRY, 12, 28),
        (Protocol::Udp, true) => (MIB2_UDP6, MIB2_UDP6_ENTRY, 16, 56),
    };
    // The sizes of the entries of both families are in the first table of the IPv4 group.
    let first = if protocol == Protocol::Tcp { MIB2_TCP } else { MIB2_UDP };
    let mut found = Vec::new();
    for entry in entries(tables, level, name, size(tables, first, size_at), known)? {
        let read = || {
            Some(match (protocol, v6) {
                (Protocol::Tcp, false) => Entry {
                    local: SocketAddr::new(IpAddr::V4(v4_at(entry, 4)?), port(entry, 8)?),
                    remote: Some(SocketAddr::new(IpAddr::V4(v4_at(entry, 12)?), port(entry, 16)?)),
                    bound: true,
                    process: u32_at(entry, 160)?,
                },
                (Protocol::Tcp, true) => Entry {
                    local: SocketAddr::new(IpAddr::V6(v6_at(entry, 0)?), port(entry, 16)?),
                    remote: Some(SocketAddr::new(IpAddr::V6(v6_at(entry, 20)?), port(entry, 36)?)),
                    bound: true,
                    process: u32_at(entry, 188)?,
                },
                (Protocol::Udp, false) => Entry {
                    local: SocketAddr::new(IpAddr::V4(v4_at(entry, 0)?), port(entry, 4)?),
                    remote: peer(i32_at(entry, 8)?, SocketAddr::new(IpAddr::V4(v4_at(entry, 12)?), port(entry, 16)?)),
                    bound: bound(i32_at(entry, 8)?),
                    process: u32_at(entry, 24)?,
                },
                (Protocol::Udp, true) => Entry {
                    local: SocketAddr::new(IpAddr::V6(v6_at(entry, 0)?), port(entry, 16)?),
                    remote: peer(i32_at(entry, 24)?, SocketAddr::new(IpAddr::V6(v6_at(entry, 28)?), port(entry, 44)?)),
                    bound: bound(i32_at(entry, 24)?),
                    process: u32_at(entry, 52)?,
                },
            })
        };
        found.push(read().ok_or_else(|| malformed("an entry that is cut short"))?);
    }
    Ok(found)
}

/// The socket among the tables of `protocol` that has the address `local` and talks to
/// `remote`: one with exactly these ends; else, for UDP, one with this address and no peer;
/// else one on this port that takes every address of the host. A socket of IPv6 that carries
/// IPv4 is in the tables of IPv4 with its IPv4 addresses.
pub(crate) fn socket(tables: &[Table], protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> io::Result<Option<Socket>> {
    let v6 = local.is_ipv6();
    let listed = listed(tables, protocol, v6)?;
    let exact = listed.iter().position(|entry| entry.bound && entry.local == local && entry.remote == Some(remote));
    let loose = |any: bool| {
        listed.iter().position(|entry| {
            let at = if any { entry.local.ip().is_unspecified() } else { entry.local.ip() == local.ip() };
            entry.bound && entry.remote.is_none() && entry.local.port() == local.port() && at
        })
    };
    let found = match protocol {
        Protocol::Tcp => exact,
        Protocol::Udp => exact.or_else(|| loose(false)).or_else(|| loose(true)),
    };
    let Some(index) = found else {
        return Ok(None);
    };
    let level = match (protocol, v6) {
        (Protocol::Tcp, false) => MIB2_TCP,
        (Protocol::Tcp, true) => MIB2_TCP6,
        (Protocol::Udp, false) => MIB2_UDP,
        (Protocol::Udp, true) => MIB2_UDP6,
    };
    // Each entry of the table of sockets names the entry it belongs to by its place, and
    // then the node of the socket.
    let node = table(tables, level, EXPER_SOCK_INFO)
        .flat_map(|table| table.data.as_chunks::<32>().0)
        .find(|entry| u64_at(&entry[..], 0) == Some(index as u64))
        .and_then(|entry| u64_at(&entry[..], 8));
    Ok(Some(Socket { process: listed[index].process, node }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
        bytes[at..at + value.len()].copy_from_slice(value);
    }

    fn sizes(level: u32, at: usize, size: u32, more: Option<(usize, u32)>) -> Table {
        let mut data = vec![0u8; 256];
        put(&mut data, at, &size.to_ne_bytes());
        if let Some((at, size)) = more {
            put(&mut data, at, &size.to_ne_bytes());
        }
        Table { level, name: 0, data }
    }

    fn named(entry: &mut [u8], at: usize, name: &str) {
        put(entry, at, &(name.len() as i32).to_ne_bytes());
        put(entry, at + 4, name.as_bytes());
    }

    fn route_v4(destination: [u8; 4], mask: [u8; 4], next_hop: [u8; 4], interface: &str, kind: i32, flags: i32, size: usize) -> Vec<u8> {
        let mut entry = vec![0u8; size];
        put(&mut entry, 0, &destination);
        named(&mut entry, 4, interface);
        put(&mut entry, 56, &next_hop);
        put(&mut entry, 72, &mask);
        put(&mut entry, 80, &1500u32.to_ne_bytes());
        put(&mut entry, 100, &kind.to_ne_bytes());
        put(&mut entry, 112, &flags.to_ne_bytes());
        entry
    }

    fn route_v6(destination: &str, length: i32, next_hop: &str, interface: &str, kind: i32, flags: i32) -> Vec<u8> {
        let mut entry = vec![0u8; 152];
        put(&mut entry, 0, &destination.parse::<Ipv6Addr>().unwrap().octets());
        put(&mut entry, 16, &length.to_ne_bytes());
        named(&mut entry, 24, interface);
        put(&mut entry, 60, &next_hop.parse::<Ipv6Addr>().unwrap().octets());
        put(&mut entry, 104, &1500u32.to_ne_bytes());
        put(&mut entry, 136, &kind.to_ne_bytes());
        put(&mut entry, 148, &flags.to_ne_bytes());
        entry
    }

    #[test]
    fn a_request_is_what_netstat_sends() {
        let bytes = request(MIB2_IP);
        let fields: Vec<i32> = bytes.as_chunks::<4>().0.iter().map(|field| i32::from_ne_bytes(*field)).collect();
        assert_eq!(fields, [9, 12, 16, 0x80, 260, 0, 1]);
    }

    #[test]
    fn the_control_part_of_an_answer_is_read() {
        let answer = |fields: &[i32]| fields.iter().flat_map(|field| field.to_ne_bytes()).collect::<Vec<u8>>();
        assert_eq!(part(&answer(&[22, 12, 16, 0x20, 260, 21, 312])).unwrap(), Part { level: 260, name: 21, length: 312 });
        assert_eq!(part(&answer(&[22, 12, 16, 0x20, 0, 0, 0])).unwrap(), Part { level: 0, name: 0, length: 0 });
        assert_eq!(part(&answer(&[18, 9, 8, 13])).unwrap_err().raw_os_error(), Some(13));
        assert!(part(&answer(&[18, 9, 3, 0])).unwrap_err().raw_os_error().is_some());
        for broken in [&[22, 12, 16, 0][..], &[22, 12, 16, 0x20, 260], &[7, 0, 0, 0], &[22]] {
            assert_eq!(part(&answer(broken)).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
        assert!(part(&[]).is_err());
    }

    #[test]
    fn the_routes_of_the_host_are_read_and_the_others_left_out() {
        // The entries are larger than what is understood of them, as a newer system's are.
        let size = 160;
        let v4 = [
            route_v4([0, 0, 0, 0], [0, 0, 0, 0], [10, 0, 2, 2], "", 0x2, 0x803, size),
            route_v4([10, 0, 2, 0], [255, 255, 255, 0], [10, 0, 2, 15], "vioif0", 0x80, 0x1, size),
            route_v4([10, 0, 2, 15], [255, 255, 255, 255], [10, 0, 2, 15], "vioif0", 0x4, 0x5, size),
            route_v4([127, 0, 0, 1], [255, 255, 255, 255], [127, 0, 0, 1], "lo0", 0x8, 0x5, size),
            route_v4([198, 51, 100, 0], [255, 0, 255, 0], [10, 0, 2, 2], "", 0x10, 0x3, size),
        ];
        let v6 = [route_v6("2001:db8::", 32, "fe80::1", "vioif0", 0x10, 0x1803), route_v6("ff02::", 16, "::", "vioif0", 0x800, 0x1)];
        let mut stats = vec![0u8; 64];
        put(&mut stats, 20, &152u32.to_ne_bytes());
        let tables = [
            sizes(MIB2_IP, 80, size as u32, None),
            Table { level: MIB2_IP6, name: 0, data: stats },
            Table { level: MIB2_IP, name: MIB2_IP_ROUTE, data: v4[..3].concat() },
            Table { level: MIB2_IP, name: MIB2_IP_ROUTE, data: v4[3..].concat() },
            Table { level: MIB2_IP6, name: MIB2_IP6_ROUTE, data: v6.concat() },
            Table { level: MIB2_TCP, name: MIB2_TCP_CONN, data: vec![1; 40] },
        ];
        let listed = routes(&tables).unwrap();
        let told: Vec<(String, String, &str, bool, i32)> =
            listed.iter().map(|route| (route.destination.to_string(), route.next_hop.to_string(), route.interface.as_str(), route.on_link, route.flags)).collect();
        assert_eq!(
            told,
            [
                ("0.0.0.0/0".to_owned(), "10.0.2.2".to_owned(), "", false, 0x803),
                ("10.0.2.0/24".to_owned(), "10.0.2.15".to_owned(), "vioif0", true, 0x1),
                ("2001:db8::/32".to_owned(), "fe80::1".to_owned(), "vioif0", false, 0x1803),
            ]
        );
        assert!(listed.iter().all(|route| route.mtu == 1500));
    }

    #[test]
    fn tables_that_do_not_hold_together_are_refused() {
        let entry = route_v4([0, 0, 0, 0], [0, 0, 0, 0], [10, 0, 2, 2], "", 0x2, 0x803, 156);
        let routes_only = [Table { level: MIB2_IP, name: MIB2_IP_ROUTE, data: entry.clone() }];
        assert!(routes(&routes_only).is_err());
        let small = [sizes(MIB2_IP, 80, 40, None), Table { level: MIB2_IP, name: MIB2_IP_ROUTE, data: entry.clone() }];
        assert!(routes(&small).is_err());
        // What is left over behind the last whole entry is not read.
        let cut = [sizes(MIB2_IP, 80, 156, None), Table { level: MIB2_IP, name: MIB2_IP_ROUTE, data: entry[..100].to_vec() }];
        assert_eq!(routes(&cut).unwrap(), []);
        assert_eq!(routes(&[]).unwrap(), []);
    }

    fn tcp_v4(local: [u8; 4], local_port: i32, remote: [u8; 4], remote_port: i32, process: u32) -> Vec<u8> {
        let mut entry = vec![0u8; 172];
        put(&mut entry, 4, &local);
        put(&mut entry, 8, &local_port.to_ne_bytes());
        put(&mut entry, 12, &remote);
        put(&mut entry, 16, &remote_port.to_ne_bytes());
        put(&mut entry, 160, &process.to_ne_bytes());
        entry
    }

    fn udp_v6(local: &str, port: i32, state: i32, remote: &str, remote_port: i32, process: u32) -> Vec<u8> {
        let mut entry = vec![0u8; 64];
        put(&mut entry, 0, &local.parse::<Ipv6Addr>().unwrap().octets());
        put(&mut entry, 16, &port.to_ne_bytes());
        put(&mut entry, 24, &state.to_ne_bytes());
        put(&mut entry, 28, &remote.parse::<Ipv6Addr>().unwrap().octets());
        put(&mut entry, 44, &remote_port.to_ne_bytes());
        put(&mut entry, 52, &process.to_ne_bytes());
        entry
    }

    fn sockets(level: u32, nodes: &[(u64, u64)]) -> Table {
        let data = nodes.iter().flat_map(|(index, node)| [*index, *node, 0, 0]).flat_map(u64::to_ne_bytes).collect();
        Table { level, name: EXPER_SOCK_INFO, data }
    }

    #[test]
    fn a_connection_is_found_by_both_its_ends() {
        let tables = [
            sizes(MIB2_TCP, 48, 172, Some((208, 200))),
            Table { level: MIB2_TCP, name: MIB2_TCP_CONN, data: [tcp_v4([0, 0, 0, 0], 22, [0, 0, 0, 0], 0, 0), tcp_v4([10, 0, 2, 15], 22, [10, 0, 2, 2], 50_000, 0)].concat() },
            Table { level: MIB2_TCP, name: MIB2_TCP_CONN, data: tcp_v4([127, 0, 0, 1], 40_000, [127, 0, 0, 1], 80, 731) },
            sockets(MIB2_TCP, &[(0, 11), (2, 13)]),
            sockets(MIB2_TCP6, &[(2, 99)]),
        ];
        let ask = |local: &str, remote: &str| socket(&tables, Protocol::Tcp, local.parse().unwrap(), remote.parse().unwrap()).unwrap();
        assert_eq!(ask("127.0.0.1:40000", "127.0.0.1:80"), Some(Socket { process: 731, node: Some(13) }));
        assert_eq!(ask("10.0.2.15:22", "10.0.2.2:50000"), Some(Socket { process: 0, node: None }));
        // A socket that listens is no connection from its port.
        assert_eq!(ask("10.0.2.15:22", "10.0.2.2:50001"), None);
        assert_eq!(ask("[::1]:40000", "[::1]:80"), None);
    }

    #[test]
    fn an_endpoint_without_a_peer_is_found_by_its_own_address() {
        let tables = [
            sizes(MIB2_UDP, 12, 36, Some((16, 64))),
            Table {
                level: MIB2_UDP6,
                name: MIB2_UDP6_ENTRY,
                data: [udp_v6("::", 5353, 2, "::", 0, 40), udp_v6("::1", 5353, 2, "::", 0, 41), udp_v6("::1", 5353, 3, "::1", 9, 42), udp_v6("::1", 7, 1, "::", 0, 43)].concat(),
            },
            sockets(MIB2_UDP6, &[(0, 20), (1, 21), (2, 22)]),
        ];
        let ask = |local: &str, remote: &str| socket(&tables, Protocol::Udp, local.parse().unwrap(), remote.parse().unwrap()).unwrap();
        assert_eq!(ask("[::1]:5353", "[::1]:9"), Some(Socket { process: 42, node: Some(22) }));
        assert_eq!(ask("[::1]:5353", "[::1]:10"), Some(Socket { process: 41, node: Some(21) }));
        assert_eq!(ask("[2001:db8::1]:5353", "[::1]:10"), Some(Socket { process: 40, node: Some(20) }));
        // An endpoint that was not bound has no address to be found by.
        assert_eq!(ask("[::1]:7", "[::1]:9"), None);
        assert_eq!(ask("127.0.0.1:5353", "127.0.0.1:9"), None);
    }

    #[test]
    fn connections_without_their_sizes_are_refused() {
        let tables = [Table { level: MIB2_TCP, name: MIB2_TCP_CONN, data: tcp_v4([127, 0, 0, 1], 1, [127, 0, 0, 1], 2, 3) }];
        assert!(socket(&tables, Protocol::Tcp, "127.0.0.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap()).is_err());
    }
}
