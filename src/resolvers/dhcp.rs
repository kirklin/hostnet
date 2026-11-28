//! Asking a DHCP server which resolvers it hands out: the question a client opens with is
//! sent to everyone on the network of an interface, and the first offer that answers it is
//! read and left unanswered.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(not(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd")))]
use std::net::{SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use dhcproto::v4::{DhcpOption, Flags, Message, MessageType, Opcode, OptionCode};
use dhcproto::{Decodable, Decoder, Encodable, Encoder};
#[cfg(not(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd")))]
use socket2::{Domain, Protocol, Socket, Type};

use super::Resolvers;
use crate::links::Link;

/// The ports of DHCP: a client's and a server's.
const CLIENT: u16 = 68;
const SERVER: u16 = 67;

/// How long an answer is waited for before the question is sent again.
const AGAIN: Duration = Duration::from_secs(1);

/// The question of a client that looks for servers, from the interface with this hardware
/// address. Servers answer it to everyone, so that a client without an address hears them.
fn question(hardware_address: &[u8]) -> Message {
    let nowhere = Ipv4Addr::UNSPECIFIED;
    let mut message = Message::new(nowhere, nowhere, nowhere, nowhere, hardware_address);
    message.set_flags(Flags::default().set_broadcast());
    message.opts_mut().insert(DhcpOption::MessageType(MessageType::Discover));
    message.opts_mut().insert(DhcpOption::ParameterRequestList(vec![
        OptionCode::SubnetMask,
        OptionCode::Router,
        OptionCode::DomainNameServer,
        OptionCode::DomainName,
        OptionCode::DomainSearch,
    ]));
    message
}

/// The resolvers in `datagram`, if it is a server's offer in answer to the question with
/// the number `asked`.
fn offered(datagram: &[u8], asked: u32, link: u32) -> Option<Resolvers> {
    let message = Message::decode(&mut Decoder::new(datagram)).ok()?;
    if message.opcode() != Opcode::BootReply || message.xid() != asked || !message.opts().has_msg_type(MessageType::Offer) {
        return None;
    }
    Some(handed(&message, link))
}

/// The resolvers and the domains a message of a server hands out.
fn handed(message: &Message, link: u32) -> Resolvers {
    let servers = match message.opts().get(OptionCode::DomainNameServer) {
        Some(DhcpOption::DomainNameServer(servers)) => servers.iter().copied().map(IpAddr::V4).collect(),
        _ => Vec::new(),
    };
    // The domains to search come as a list, or as the one domain of the network.
    let search = match (message.opts().get(OptionCode::DomainSearch), message.opts().get(OptionCode::DomainName)) {
        (Some(DhcpOption::DomainSearch(names)), _) => names.iter().map(|name| name.to_string().trim_end_matches('.').to_owned()).collect(),
        (_, Some(DhcpOption::DomainName(name))) => vec![name.trim_end_matches('.').to_owned()],
        _ => Vec::new(),
    };
    Resolvers { link: Some(link), servers, search: search.into_iter().filter(|domain| !domain.is_empty()).collect(), domains: Vec::new() }
}

/// Where the question is sent so that it leaves through `link`: to everyone, from a socket
/// bound to the interface.
#[cfg(not(any(target_os = "freebsd", target_os = "macos", target_os = "netbsd", target_os = "openbsd")))]
fn everyone(socket: &Socket, link: &Link) -> io::Result<Ipv4Addr> {
    crate::socket::bind_link(socket, link.index)?;
    Ok(Ipv4Addr::BROADCAST)
}

/// The first IPv4 network of an interface, which names the interface where no socket is
/// bound to one.
#[cfg(target_os = "freebsd")]
fn network(link: &Link) -> io::Result<(ipnet::Ipv4Net, Option<Ipv4Addr>)> {
    link.addresses
        .iter()
        .find_map(|address| match address.net {
            ipnet::IpNet::V4(net) if net.prefix_len() < 31 => Some((net, address.broadcast)),
            _ => None,
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "the interface has no IPv4 network whose hosts could all be asked"))
}

/// Where the question is sent so that it leaves through `link`. FreeBSD binds no socket to
/// an interface; it sends to everyone, in the place of the address that stands for all hosts
/// of one network, what a socket that asks for this sends to that address.
#[cfg(target_os = "freebsd")]
fn everyone(socket: &Socket, link: &Link) -> io::Result<Ipv4Addr> {
    use std::os::fd::AsRawFd;
    /// The option that has a datagram for all hosts of a network go to everyone.
    const IP_ONESBCAST: libc::c_int = 23;
    let (net, told) = network(link)?;
    let on: libc::c_int = 1;
    // SAFETY: the value is readable for its size.
    if unsafe { libc::setsockopt(socket.as_raw_fd(), libc::IPPROTO_IP, IP_ONESBCAST, (&raw const on).cast(), size_of::<libc::c_int>() as libc::socklen_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(told.unwrap_or(net.broadcast()))
}

/// What the question leaves through and the offers come back through: a socket on the port
/// of DHCP clients.
#[cfg(not(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd")))]
struct Port {
    socket: UdpSocket,
    server: SocketAddrV4,
}

#[cfg(not(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd")))]
impl Port {
    fn open(link: &Link) -> io::Result<Port> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        // The client of the system itself may hold the port.
        socket.set_reuse_address(true)?;
        #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
        socket.set_reuse_port(true)?;
        socket.set_broadcast(true)?;
        socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, CLIENT).into())?;
        let server = SocketAddrV4::new(everyone(&socket, link)?, SERVER);
        Ok(Port { socket: UdpSocket::from(socket), server })
    }

    fn send(&mut self, question: &[u8]) -> io::Result<()> {
        self.socket.send_to(question, self.server).map(drop)
    }

    /// Waits up to `wait` for a datagram and returns what `read` makes of it.
    fn receive(&mut self, wait: Duration, read: &dyn Fn(&[u8]) -> Option<Resolvers>) -> io::Result<Option<Resolvers>> {
        let mut datagram = [0u8; 2048];
        self.socket.set_read_timeout(Some(wait))?;
        match self.socket.recv_from(&mut datagram) {
            Ok((length, _)) => Ok(read(&datagram[..length])),
            // Nothing came in time; and Windows tells here of a datagram that somebody
            // turned down.
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionReset) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// The frame that carries `datagram` from the port of DHCP clients to the servers of
/// everyone on the link, from the interface with this hardware address and this address.
#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd", test))]
fn frame(hardware_address: [u8; 6], own: Ipv4Addr, datagram: &[u8]) -> io::Result<Vec<u8>> {
    let builder = etherparse::PacketBuilder::ethernet2(hardware_address, [0xff; 6]).ipv4(own.octets(), Ipv4Addr::BROADCAST.octets(), 64).udp(CLIENT, SERVER);
    let mut frame = Vec::with_capacity(builder.size(datagram.len()));
    builder.write(&mut frame, datagram).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    Ok(frame)
}

/// How a system's packet filter device lays out what it hands out in one read: each frame
/// comes behind a header that tells, after the time of capture, how much of the frame was
/// captured, how long the frame was on the link, and how long the header itself is; the
/// next header begins at a multiple of some number of bytes.
#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd", test))]
#[derive(Clone, Copy)]
struct Records {
    /// Where a header tells the captured length, which the time of capture comes before.
    captured: usize,
    alignment: usize,
}

/// macOS and OpenBSD tell the time in two numbers of 32 bits, and begin a header at a
/// multiple of four bytes.
#[cfg(any(target_os = "macos", target_os = "openbsd", test))]
const THIRTY_TWO: Records = Records { captured: 8, alignment: 4 };
/// NetBSD tells the time in two numbers as long as the machine's words.
#[cfg(any(target_os = "netbsd", test))]
const NETBSD: Records = Records { captured: 2 * size_of::<usize>(), alignment: size_of::<usize>() };

#[cfg(any(target_os = "macos", target_os = "openbsd"))]
const RECORDS: Records = THIRTY_TWO;
#[cfg(target_os = "netbsd")]
const RECORDS: Records = NETBSD;

/// The datagrams for the port of DHCP clients among the frames a packet filter device
/// handed out in one read.
#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd", test))]
fn datagrams(layout: Records, mut records: &[u8]) -> Vec<&[u8]> {
    let mut found = Vec::new();
    let (captured, header) = (layout.captured, layout.captured + 8);
    while let (Some(captured), Some(header)) = (records.get(captured..captured + 4), records.get(header..header + 2)) {
        let captured = u32::from_ne_bytes(captured.try_into().expect("four bytes")) as usize;
        let header = usize::from(u16::from_ne_bytes(header.try_into().expect("two bytes")));
        let Some(captured_frame) = records.get(header..header + captured).filter(|_| header > 0) else {
            break;
        };
        if let Ok(sliced) = etherparse::SlicedPacket::from_ethernet(captured_frame)
            && let Some(etherparse::TransportSlice::Udp(datagram)) = sliced.transport
            && datagram.destination_port() == CLIENT
        {
            found.push(datagram.payload());
        }
        let Some(rest) = records.get((header + captured).next_multiple_of(layout.alignment)..) else {
            break;
        };
        records = rest;
    }
    found
}

/// What the question leaves through and the offers come back through on macOS, OpenBSD and
/// NetBSD: the packet filter device of the interface, which sends and hands out whole frames.
/// OpenBSD takes a datagram to everyone from a frame to everyone alone, where servers may
/// send it in a frame to the one interface, and its own DHCP client has the port on the
/// interface's address. NetBSD sends what a socket addresses to everyone to all hosts of the
/// interface's network instead, which not every server answers, and its DHCP client shares
/// the port of DHCP clients with nobody; neither does the one of macOS, which may hold the
/// port for as long as it runs.
#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd"))]
struct Port {
    device: std::os::fd::OwnedFd,
    hardware_address: [u8; 6],
    own: Ipv4Addr,
    /// As much room as the device hands out at once.
    records: Vec<u8>,
}

/// A packet filter device of its own. OpenBSD and NetBSD hand out a new one at each opening of
/// the same name; macOS has one name for each, which one process opens at a time: the names
/// are tried in their order while each is taken.
#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd"))]
fn device() -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};

    let open = |path: &std::ffi::CStr| {
        // SAFETY: the path ends with a NUL; the descriptor is owned right away.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        // SAFETY: `fd` is new and owned by nobody else.
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(unsafe { OwnedFd::from_raw_fd(fd) }) }
    };
    #[cfg(target_os = "macos")]
    for number in 0.. {
        let path = std::ffi::CString::new(format!("/dev/bpf{number}")).expect("a path without a NUL");
        match open(&path) {
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => {}
            opened => return opened,
        }
    }
    open(c"/dev/bpf")
}

#[cfg(any(target_os = "macos", target_os = "openbsd", target_os = "netbsd"))]
impl Port {
    fn open(link: &Link) -> io::Result<Port> {
        use std::os::fd::AsRawFd;

        /// The requests of the device: how much it hands out at once, the interface it is
        /// for, and that it hands out a frame as soon as it has one. The request that names
        /// the interface is as long as what names an interface, which NetBSD gives room for
        /// any address.
        const BIOCGBLEN: libc::c_ulong = 0x4004_4266;
        #[cfg(any(target_os = "macos", target_os = "openbsd"))]
        const BIOCSETIF: libc::c_ulong = 0x8020_426c;
        #[cfg(target_os = "netbsd")]
        const BIOCSETIF: libc::c_ulong = 0x8090_426c;
        const BIOCIMMEDIATE: libc::c_ulong = 0x8004_4270;

        let hardware_address: [u8; 6] =
            link.hardware_address.as_slice().try_into().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the interface has no Ethernet address to send frames from"))?;
        let device = device()?;
        // The request that names the interface takes the name in its first 16 bytes.
        let mut named = [0u8; 144];
        let name = link.name.as_bytes();
        if name.len() >= 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the name of the interface is too long"));
        }
        named[..name.len()].copy_from_slice(name);
        let mut length: libc::c_uint = 0;
        let immediately: libc::c_uint = 1;
        // SAFETY: each request reads or writes a value of the size it was given.
        let set = unsafe {
            libc::ioctl(device.as_raw_fd(), BIOCGBLEN, &raw mut length) == 0
                && libc::ioctl(device.as_raw_fd(), BIOCSETIF, named.as_ptr()) == 0
                && libc::ioctl(device.as_raw_fd(), BIOCIMMEDIATE, &raw const immediately) == 0
        };
        if !set {
            return Err(io::Error::last_os_error());
        }
        // A client that has no address yet asks from none.
        let own = link.addresses.iter().find_map(|address| match address.net.addr() {
            IpAddr::V4(own) => Some(own),
            IpAddr::V6(_) => None,
        });
        Ok(Port { device, hardware_address, own: own.unwrap_or(Ipv4Addr::UNSPECIFIED), records: vec![0u8; length as usize] })
    }

    fn send(&mut self, question: &[u8]) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let frame = frame(self.hardware_address, self.own, question)?;
        // SAFETY: `frame` is readable for its length.
        match unsafe { libc::write(self.device.as_raw_fd(), frame.as_ptr().cast(), frame.len()) } {
            written if written < 0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    }

    /// Waits up to `wait` for frames and returns what `read` makes of the first datagram
    /// among them that it makes something of.
    fn receive(&mut self, wait: Duration, read: &dyn Fn(&[u8]) -> Option<Resolvers>) -> io::Result<Option<Resolvers>> {
        use std::os::fd::AsRawFd;
        let mut ready = libc::pollfd { fd: self.device.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one descriptor is waited on, as the call is told.
        match unsafe { libc::poll(&raw mut ready, 1, wait.as_millis().min(i32::MAX as u128) as libc::c_int) } {
            0 => return Ok(None),
            waited if waited < 0 => {
                let error = io::Error::last_os_error();
                return if error.kind() == io::ErrorKind::Interrupted { Ok(None) } else { Err(error) };
            }
            _ => {}
        }
        // SAFETY: the buffer is writable for its length, which is what the device asks for.
        let length = unsafe { libc::read(self.device.as_raw_fd(), self.records.as_mut_ptr().cast(), self.records.len()) };
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(datagrams(RECORDS, &self.records[..length as usize]).into_iter().find_map(read))
    }
}

pub(super) fn ask(link: u32, timeout: Duration) -> io::Result<Resolvers> {
    let link = crate::links::get(link)?;
    if link.hardware_address.is_empty() || link.hardware_address.len() > 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the interface has no hardware address for a DHCP server to know it by"));
    }
    let mut port = Port::open(&link)?;
    let question = question(&link.hardware_address);
    let mut bytes = Vec::new();
    question.encode(&mut Encoder::new(&mut bytes)).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let end = Instant::now() + timeout;
    let mut next = Instant::now();
    loop {
        let now = Instant::now();
        if now >= end {
            return Err(io::Error::new(io::ErrorKind::TimedOut, format!("no DHCP server answered through {} in {timeout:?}", link.name)));
        }
        if now >= next {
            port.send(&bytes)?;
            next = now + AGAIN;
        }
        let wait = next.min(end).saturating_duration_since(now).max(Duration::from_millis(1));
        if let Some(resolvers) = port.receive(wait, &|datagram| offered(datagram, question.xid(), link.index))? {
            return Ok(resolvers);
        }
    }
}

#[cfg(test)]
mod tests {
    use dhcproto::Name;

    use super::*;

    /// What a server answers `question` with, as bytes.
    fn answer(question: &Message, kind: MessageType, options: Vec<DhcpOption>) -> Vec<u8> {
        let mut message = Message::new_with_id(question.xid(), Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(192, 0, 2, 77), Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::UNSPECIFIED, question.chaddr());
        message.set_opcode(Opcode::BootReply);
        message.opts_mut().insert(DhcpOption::MessageType(kind));
        for option in options {
            message.opts_mut().insert(option);
        }
        let mut bytes = Vec::new();
        message.encode(&mut Encoder::new(&mut bytes)).unwrap();
        bytes
    }

    #[test]
    fn the_question_is_one_a_server_reads() {
        let asked = question(&[0x02, 0, 0, 0x12, 0x34, 0x56]);
        let mut bytes = Vec::new();
        asked.encode(&mut Encoder::new(&mut bytes)).unwrap();
        let read = Message::decode(&mut Decoder::new(&bytes)).unwrap();
        assert_eq!((read.opcode(), read.xid(), read.chaddr()), (Opcode::BootRequest, asked.xid(), &[0x02, 0, 0, 0x12, 0x34, 0x56][..]));
        assert!(read.flags().broadcast() && read.opts().has_msg_type(MessageType::Discover));
        let Some(DhcpOption::ParameterRequestList(wanted)) = read.opts().get(OptionCode::ParameterRequestList) else {
            panic!("a question that asks for nothing");
        };
        assert!(wanted.contains(&OptionCode::DomainNameServer) && wanted.contains(&OptionCode::DomainSearch));
    }

    #[test]
    fn an_offer_tells_the_resolvers_and_the_domains() {
        let asked = question(&[0x02, 0, 0, 0x12, 0x34, 0x56]);
        let servers = vec![Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(198, 51, 100, 53)];
        let listed = answer(
            &asked,
            MessageType::Offer,
            vec![
                DhcpOption::DomainNameServer(servers.clone()),
                DhcpOption::DomainName("one.example".to_owned()),
                DhcpOption::DomainSearch(vec!["two.example.".parse::<Name>().unwrap(), "three.example.".parse::<Name>().unwrap()]),
            ],
        );
        let expected = |search: &[&str]| Resolvers { link: Some(7), servers: servers.iter().copied().map(IpAddr::V4).collect(), search: search.iter().map(|domain| (*domain).to_owned()).collect(), domains: Vec::new() };
        assert_eq!(offered(&listed, asked.xid(), 7), Some(expected(&["two.example", "three.example"])));
        let named = answer(&asked, MessageType::Offer, vec![DhcpOption::DomainNameServer(servers.clone()), DhcpOption::DomainName("one.example".to_owned())]);
        assert_eq!(offered(&named, asked.xid(), 7), Some(expected(&["one.example"])));
        // A server that hands out no resolvers says so.
        assert_eq!(offered(&answer(&asked, MessageType::Offer, Vec::new()), asked.xid(), 7), Some(Resolvers { link: Some(7), servers: Vec::new(), search: Vec::new(), domains: Vec::new() }));
    }

    /// What a packet filter device hands out for `frames`: each behind a header that tells
    /// its length, with some room behind what the library reads of it, and filled up to
    /// where the next header begins.
    fn records(layout: Records, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut records = Vec::new();
        for frame in frames {
            let mut header = vec![0u8; (layout.captured + 16).next_multiple_of(layout.alignment)];
            let length = header.len() as u16;
            header[layout.captured..layout.captured + 4].copy_from_slice(&(frame.len() as u32).to_ne_bytes());
            header[layout.captured + 4..layout.captured + 8].copy_from_slice(&(frame.len() as u32).to_ne_bytes());
            header[layout.captured + 8..layout.captured + 10].copy_from_slice(&length.to_ne_bytes());
            records.extend_from_slice(&header);
            records.extend_from_slice(frame);
            records.resize(records.len().next_multiple_of(layout.alignment), 0);
        }
        records
    }

    #[test]
    fn datagrams_are_sent_and_found_in_frames() {
        let own = [0x02, 0, 0, 0x12, 0x34, 0x56];
        for layout in [THIRTY_TWO, NETBSD] {
            let asked = frame(own, Ipv4Addr::new(192, 0, 2, 7), b"a question").unwrap();
            // The question itself goes to the port of servers, and is none for a client.
            assert_eq!(asked[..6], [0xff; 6]);
            assert_eq!(datagrams(layout, &records(layout, std::slice::from_ref(&asked))), Vec::<&[u8]>::new());

            let answer = |payload: &[u8], port: u16| {
                let builder = etherparse::PacketBuilder::ethernet2([0x02, 0, 0, 0, 0, 1], own).ipv4([192, 0, 2, 1], [255; 4], 64).udp(SERVER, port);
                let mut frame = Vec::new();
                builder.write(&mut frame, payload).unwrap();
                frame
            };
            let handed = records(layout, &[asked, answer(b"odd", CLIENT), answer(b"elsewhere", 4000), vec![0xab; 9], answer(b"an offer", CLIENT)]);
            assert_eq!(datagrams(layout, &handed), [&b"odd"[..], &b"an offer"[..]]);
            // What is cut off in the middle of a frame ends the reading without a fault.
            assert_eq!(datagrams(layout, &handed[..handed.len() - 9]), [&b"odd"[..]]);
            assert_eq!(datagrams(layout, &handed[..10]), Vec::<&[u8]>::new());
            assert_eq!(datagrams(layout, &[0u8; 64]), Vec::<&[u8]>::new());
        }
    }

    #[test]
    fn what_is_no_answer_to_the_question_is_passed_over() {
        let asked = question(&[0x02, 0, 0, 0x12, 0x34, 0x56]);
        let servers = DhcpOption::DomainNameServer(vec![Ipv4Addr::new(192, 0, 2, 53)]);
        let offer = answer(&asked, MessageType::Offer, vec![servers.clone()]);
        assert_eq!(offered(&offer, asked.xid().wrapping_add(1), 7), None);
        assert_eq!(offered(&answer(&asked, MessageType::Nak, vec![servers]), asked.xid(), 7), None);
        // The question itself, which a socket on the port hears too.
        let mut own = Vec::new();
        asked.encode(&mut Encoder::new(&mut own)).unwrap();
        assert_eq!(offered(&own, asked.xid(), 7), None);
        assert_eq!(offered(&offer[..40], asked.xid(), 7), None);
        assert_eq!(offered(&[], asked.xid(), 7), None);
    }
}
