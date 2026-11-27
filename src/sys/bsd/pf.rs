//! Where a connection was going before the packet filter of macOS, FreeBSD and OpenBSD
//! redirected it to this host. The filter keeps what it did to each connection, and tells of
//! one connection when it is asked through its device, with the two ends the connection has
//! on this host: the answer holds the two ends the connection has on the wire.
//!
//! The three systems ask with the same request and differ in where the fields of what is
//! asked lie; the request is written as bytes at the places each system has them.

// A system asks in its own layout; the others are there to be tested on it.
#![allow(dead_code)]

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The device the packet filter is asked through.
const DEVICE: &str = "/dev/pf";

/// Each of the four addresses of what is asked has room for an address of IPv6.
const ADDRESS: usize = 16;
/// The address the connection comes from and the one it has on this host; the fourth, which
/// the filter fills in, is the one it was going to.
const SOURCE: usize = 0;
const DESTINATION: usize = ADDRESS;
const ORIGINAL: usize = 3 * ADDRESS;

/// TCP, as IP numbers it.
const TCP: u8 = 6;
/// The direction that has the filter take the two ends as those of the connection on this
/// host, and answer with those on the wire.
const PF_OUT: u8 = 2;

/// Where a system has the fields behind the four addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Layout {
    /// The size of what is asked, which is part of the number of the request.
    pub size: usize,
    /// The ports of the first, the second and the fourth address, in network order.
    pub source_port: usize,
    pub destination_port: usize,
    pub original_port: usize,
    pub family: usize,
    pub protocol: usize,
    pub direction: usize,
    /// The routing domain of the connection, where the filter tells domains apart.
    pub domain: Option<usize>,
}

/// macOS keeps four bytes for each port, of which a port takes the first two.
pub(crate) const DARWIN: Layout =
    Layout { size: 84, source_port: 64, destination_port: 68, original_port: 76, family: 80, protocol: 81, direction: 83, domain: None };
pub(crate) const FREEBSD: Layout =
    Layout { size: 76, source_port: 64, destination_port: 66, original_port: 70, family: 72, protocol: 73, direction: 74, domain: None };
/// OpenBSD has the routing domains of both sides ahead of the ports.
pub(crate) const OPENBSD: Layout =
    Layout { size: 80, source_port: 68, destination_port: 70, original_port: 74, family: 76, protocol: 77, direction: 78, domain: Some(64) };

#[cfg(target_vendor = "apple")]
const HERE: Layout = DARWIN;
#[cfg(target_os = "freebsd")]
const HERE: Layout = FREEBSD;
#[cfg(target_os = "openbsd")]
const HERE: Layout = OPENBSD;

impl Layout {
    /// The number of the request that looks a connection up: `_IOWR('D', 23, struct pfioc_natlook)`.
    pub(crate) const fn request(&self) -> u64 {
        const IOC_INOUT: u64 = 0xc000_0000;
        IOC_INOUT | ((self.size as u64 & 0x1fff) << 16) | ((b'D' as u64) << 8) | 23
    }

    /// What is asked about the TCP connection that came from `peer` and has the address
    /// `local` on this host, which are of one family. `family` is the number the system has
    /// for that family, and `domain` the routing domain of the connection.
    pub(crate) fn question(&self, peer: SocketAddr, local: SocketAddr, family: u8, domain: u16) -> Vec<u8> {
        let mut bytes = vec![0u8; self.size];
        let mut put = |at: usize, value: &[u8]| bytes[at..at + value.len()].copy_from_slice(value);
        for (address, port, end) in [(SOURCE, self.source_port, peer), (DESTINATION, self.destination_port, local)] {
            match end.ip() {
                IpAddr::V4(ip) => put(address, &ip.octets()),
                IpAddr::V6(ip) => put(address, &ip.octets()),
            }
            put(port, &end.port().to_be_bytes());
        }
        put(self.family, &[family]);
        put(self.protocol, &[TCP]);
        put(self.direction, &[PF_OUT]);
        if let Some(at) = self.domain {
            put(at, &domain.to_ne_bytes());
        }
        bytes
    }

    /// Where the connection was going, in what the filter answered; `v6` says of which
    /// family the connection is.
    pub(crate) fn answer(&self, bytes: &[u8], v6: bool) -> Option<SocketAddr> {
        let port = u16::from_be_bytes(*bytes.get(self.original_port..self.original_port + 2)?.first_chunk::<2>()?);
        let address = bytes.get(ORIGINAL..ORIGINAL + ADDRESS)?;
        let ip = match v6 {
            true => IpAddr::V6(Ipv6Addr::from(*address.first_chunk::<16>()?)),
            false => IpAddr::V4(Ipv4Addr::from(*address.first_chunk::<4>()?)),
        };
        Some(SocketAddr::new(ip, port))
    }
}

/// What OpenBSD lists of each connection its filter knows: the two ends as the wire has
/// them, then the two ends as this host has them. Each pair is two addresses, two ports in
/// network order, the routing domain and the family; the protocol follows far behind.
pub(crate) mod listed {
    use super::{ADDRESS, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TCP};

    /// The size of what is listed of one connection.
    pub(crate) const RECORD: usize = 264;
    const WIRE: usize = 24;
    const STACK: usize = 64;
    const PORTS: usize = 2 * ADDRESS;
    const FAMILY: usize = PORTS + 6;
    const PROTOCOL: usize = 251;

    /// One end of a pair that begins at `pair`: the first or the second.
    fn end(record: &[u8], pair: usize, second: bool, v6: bool) -> Option<SocketAddr> {
        let address = record.get(pair + usize::from(second) * ADDRESS..)?;
        let ip = match v6 {
            true => IpAddr::V6(Ipv6Addr::from(*address.first_chunk::<16>()?)),
            false => IpAddr::V4(Ipv4Addr::from(*address.first_chunk::<4>()?)),
        };
        let port = record.get(pair + PORTS + usize::from(second) * 2..)?.first_chunk::<2>()?;
        Some(SocketAddr::new(ip, u16::from_be_bytes(*port)))
    }

    /// Where the TCP connection that came from `peer` and has the address `local` on this
    /// host was going, if it is among the connections listed in `bytes` and the filter
    /// changed where it goes. `family` is the system's number for the family of the two.
    pub(crate) fn was_going(bytes: &[u8], peer: SocketAddr, local: SocketAddr, family: u8) -> Option<SocketAddr> {
        let v6 = peer.is_ipv6();
        bytes.as_chunks::<RECORD>().0.iter().find_map(|record| {
            let of_family = |pair: usize| record.get(pair + FAMILY) == Some(&family);
            let found = record.get(PROTOCOL) == Some(&TCP)
                && of_family(STACK)
                && of_family(WIRE)
                && end(record, STACK, false, v6) == Some(peer)
                && end(record, STACK, true, v6) == Some(local);
            let wire = end(record, WIRE, true, v6).filter(|_| found)?;
            // A connection the filter let through as it was has the same ends on both sides.
            (wire != local).then_some(wire)
        })
    }
}

/// Every connection the filter of OpenBSD knows, as the filter lists them.
#[cfg(target_os = "openbsd")]
fn states(device: &std::fs::File) -> io::Result<Vec<u8>> {
    use std::os::fd::AsRawFd;

    /// `_IOWR('D', 25, struct pfioc_states)`: the room for the list, and where it is.
    const DIOCGETSTATES: libc::c_ulong = 0xc010_4419;
    let ask = |bytes: &mut Vec<u8>| -> io::Result<usize> {
        let mut request = [0u8; 16];
        request[..8].copy_from_slice(&bytes.len().to_ne_bytes());
        request[8..].copy_from_slice(&(bytes.as_mut_ptr() as usize).to_ne_bytes());
        // SAFETY: the request names a buffer that is writable for the length it names.
        if unsafe { libc::ioctl(device.as_raw_fd(), DIOCGETSTATES, request.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(usize::from_ne_bytes(*request.first_chunk::<8>().expect("eight bytes")))
    };
    // Asked without room, the filter says how much the list takes; connections that come
    // meanwhile find room to spare.
    let needed = ask(&mut Vec::new())?;
    let mut bytes = vec![0u8; needed + needed / 8 + 64 * listed::RECORD];
    let filled = ask(&mut bytes)?;
    bytes.truncate(filled);
    Ok(bytes)
}

/// The address with an IPv4 address that was mapped into IPv6 as the IPv4 address it is: a
/// socket of IPv6 that carries IPv4 names its ends so, and the filter knows them as IPv4.
fn plain(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), address.port()),
            None => address,
        },
        IpAddr::V4(_) => address,
    }
}

/// The routing domain of the routing table a socket of OpenBSD uses.
#[cfg(target_os = "openbsd")]
fn domain(socket: &impl std::os::fd::AsFd) -> io::Result<u16> {
    const NET_RT_TABLE: libc::c_int = 5;
    let table = super::socket::table(socket)?;
    let mut name = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, NET_RT_TABLE, table as libc::c_int];
    // The table's number and that of the routing domain it belongs to.
    let mut told = [0u32; 2];
    let mut length = size_of_val(&told);
    // SAFETY: `told` is writable for `length` bytes.
    if unsafe { libc::sysctl(name.as_mut_ptr(), name.len() as libc::c_uint, told.as_mut_ptr().cast(), &mut length, std::ptr::null_mut(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(told[1] as u16)
}

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
pub(crate) fn original_destination(socket: &impl std::os::fd::AsFd) -> io::Result<SocketAddr> {
    use std::os::fd::AsRawFd;

    let ends = socket2::SockRef::from(socket);
    let end = |address: socket2::SockAddr| address.as_socket().map(plain).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a socket of neither IPv4 nor IPv6"));
    let (peer, local) = (end(ends.peer_addr()?)?, end(ends.local_addr()?)?);
    let family = if peer.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET } as u8;
    #[cfg(target_os = "openbsd")]
    let domain = domain(socket)?;
    #[cfg(not(target_os = "openbsd"))]
    let domain = 0;
    let mut bytes = HERE.question(peer, local, family, domain);
    let device = std::fs::File::open(DEVICE).map_err(|error| io::Error::new(error.kind(), format!("opening {DEVICE}, through which the packet filter is asked: {error}")))?;
    // SAFETY: the request reads and writes as many bytes as its number says, which `bytes`
    // has.
    if unsafe { libc::ioctl(device.as_raw_fd(), HERE.request() as _, bytes.as_mut_ptr()) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOENT) {
            return Err(error);
        }
        // The kernels of OpenBSD that keep a hash with each connection look for the hash
        // first and leave it out of what this request looks for: they find nothing, and the
        // connection is looked for in the list of all of them.
        #[cfg(target_os = "openbsd")]
        if let Some(found) = listed::was_going(&states(&device)?, peer, local, family) {
            return Ok(found);
        }
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("the packet filter redirected no connection from {peer} to {local}")));
    }
    HERE.answer(&bytes, peer.is_ipv6()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "an answer of the packet filter that is cut short"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn end(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_request_has_the_number_each_system_gives_it() {
        assert_eq!(DARWIN.request(), 0xc054_4417);
        assert_eq!(FREEBSD.request(), 0xc04c_4417);
        assert_eq!(OPENBSD.request(), 0xc050_4417);
    }

    #[test]
    fn what_is_asked_names_both_ends_where_the_system_has_them() {
        let bytes = FREEBSD.question(end("10.97.50.2:40000"), end("10.97.50.1:7890"), 2, 0);
        assert_eq!(bytes.len(), 76);
        assert_eq!((&bytes[0..4], &bytes[16..20]), (&[10, 97, 50, 2][..], &[10, 97, 50, 1][..]));
        assert_eq!((&bytes[64..66], &bytes[66..68]), (&40000u16.to_be_bytes()[..], &7890u16.to_be_bytes()[..]));
        assert_eq!(&bytes[72..75], [2, 6, 2]);

        let bytes = OPENBSD.question(end("[fd97:50::2]:40000"), end("[fd97:50::1]:7890"), 24, 3);
        assert_eq!(bytes.len(), 80);
        assert_eq!(bytes[0..16], "fd97:50::2".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(bytes[16..32], "fd97:50::1".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!((&bytes[64..66], &bytes[68..70], &bytes[70..72]), (&3u16.to_ne_bytes()[..], &40000u16.to_be_bytes()[..], &7890u16.to_be_bytes()[..]));
        assert_eq!(&bytes[76..79], [24, 6, 2]);

        let bytes = DARWIN.question(end("10.97.50.2:40000"), end("10.97.50.1:7890"), 2, 0);
        assert_eq!(bytes.len(), 84);
        assert_eq!((&bytes[64..68], &bytes[68..72]), (&[0x9c, 0x40, 0, 0][..], &[0x1e, 0xd2, 0, 0][..]));
        assert_eq!(&bytes[80..84], [2, 6, 0, 2]);
    }

    #[test]
    fn the_answer_is_read_where_the_system_wrote_it() {
        for layout in [DARWIN, FREEBSD, OPENBSD] {
            let mut bytes = layout.question(end("10.97.50.2:40000"), end("10.97.50.1:7890"), 2, 0);
            bytes[ORIGINAL..ORIGINAL + 4].copy_from_slice(&[203, 0, 113, 9]);
            bytes[layout.original_port..layout.original_port + 2].copy_from_slice(&8080u16.to_be_bytes());
            assert_eq!(layout.answer(&bytes, false), Some(end("203.0.113.9:8080")));
            bytes[ORIGINAL..ORIGINAL + 16].copy_from_slice(&"2001:db8:113::9".parse::<Ipv6Addr>().unwrap().octets());
            assert_eq!(layout.answer(&bytes, true), Some(end("[2001:db8:113::9]:8080")));
            assert_eq!(layout.answer(&bytes[..layout.original_port], true), None);
        }
    }

    /// What OpenBSD lists of a TCP connection with these ends on the wire and on the host.
    fn record(wire: [&str; 2], stack: [&str; 2], family: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; listed::RECORD];
        for (pair, ends) in [(24, wire), (64, stack)] {
            for (place, text) in ends.into_iter().enumerate() {
                let end = end(text);
                match end.ip() {
                    IpAddr::V4(ip) => bytes[pair + place * 16..][..4].copy_from_slice(&ip.octets()),
                    IpAddr::V6(ip) => bytes[pair + place * 16..][..16].copy_from_slice(&ip.octets()),
                }
                bytes[pair + 32 + place * 2..][..2].copy_from_slice(&end.port().to_be_bytes());
            }
            bytes[pair + 38] = family;
        }
        bytes[251] = TCP;
        bytes
    }

    #[test]
    fn a_connection_is_found_among_those_the_filter_lists() {
        let redirected = record(["10.97.52.2:40000", "203.0.113.9:8080"], ["10.97.52.2:40000", "10.97.52.1:7890"], 2);
        let untouched = record(["10.0.2.2:52099", "10.0.2.15:22"], ["10.0.2.2:52099", "10.0.2.15:22"], 2);
        let of_ipv6 = record(["[fd97:52::2]:40001", "[2001:db8:113::9]:8080"], ["[fd97:52::2]:40001", "[fd97:52::1]:7891"], 24);
        let mut bytes = [untouched, redirected, of_ipv6].concat();
        let asked = |bytes: &[u8], peer: &str, local: &str, family: u8| listed::was_going(bytes, end(peer), end(local), family);
        assert_eq!(asked(&bytes, "10.97.52.2:40000", "10.97.52.1:7890", 2), Some(end("203.0.113.9:8080")));
        assert_eq!(asked(&bytes, "[fd97:52::2]:40001", "[fd97:52::1]:7891", 24), Some(end("[2001:db8:113::9]:8080")));
        // A connection the filter left as it was, one it does not list, and another protocol.
        assert_eq!(asked(&bytes, "10.0.2.2:52099", "10.0.2.15:22", 2), None);
        assert_eq!(asked(&bytes, "10.97.52.2:40002", "10.97.52.1:7890", 2), None);
        bytes[listed::RECORD + 251] = 17;
        assert_eq!(asked(&bytes, "10.97.52.2:40000", "10.97.52.1:7890", 2), None);
        // A list that is cut short holds what is whole.
        assert_eq!(asked(&bytes[..3 * listed::RECORD - 1], "[fd97:52::2]:40001", "[fd97:52::1]:7891", 24), None);
        assert_eq!(asked(&[], "10.97.52.2:40000", "10.97.52.1:7890", 2), None);
    }

    #[test]
    fn an_address_of_ipv4_in_the_form_of_ipv6_is_asked_about_as_ipv4() {
        assert_eq!(plain(end("[::ffff:10.97.50.2]:40000")), end("10.97.50.2:40000"));
        assert_eq!(plain(end("[fd97:50::2]:40000")), end("[fd97:50::2]:40000"));
    }
}
