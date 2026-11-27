//! rtnetlink: requests with their replies, and the groups through which the kernel tells what
//! changes.

use std::io;
use std::os::fd::{AsRawFd, RawFd};

use netlink_packet_core::{NLM_F_ACK, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_sys::protocols::NETLINK_ROUTE;
use netlink_sys::{Socket, SocketAddr};

/// Links that appear, go and change.
pub(crate) const RTNLGRP_LINK: u32 = 1;
pub(crate) const RTNLGRP_IPV4_IFADDR: u32 = 5;
pub(crate) const RTNLGRP_IPV4_ROUTE: u32 = 7;
pub(crate) const RTNLGRP_IPV4_RULE: u32 = 8;
pub(crate) const RTNLGRP_IPV6_IFADDR: u32 = 9;
pub(crate) const RTNLGRP_IPV6_ROUTE: u32 = 11;
pub(crate) const RTNLGRP_IPV6_RULE: u32 = 19;

/// What the kernel may have queued for a socket that listens to groups before it drops
/// messages and reports the loss.
const EVENT_BUFFER: usize = 4 * 1024 * 1024;

/// A socket for requests.
pub(crate) struct Netlink {
    socket: Socket,
    sequence: u32,
    buffer: Vec<u8>,
}

impl Netlink {
    pub fn new() -> io::Result<Netlink> {
        // The socket is given no address here: the kernel gives it one with its first
        // request, also where a program may not ask for one, as an application of Android
        // may not.
        let socket = Socket::new(NETLINK_ROUTE)?;
        socket.connect(&SocketAddr::new(0, 0))?;
        Ok(Netlink { socket, sequence: 0, buffer: vec![0; 64 * 1024] })
    }

    /// Sends one request that changes or asks for one thing, and returns what the kernel
    /// answers before it acknowledges the request.
    pub fn request(&mut self, message: RouteNetlinkMessage, flags: u16) -> io::Result<Vec<RouteNetlinkMessage>> {
        self.exchange(message, flags).map(|(replies, _)| replies)
    }

    /// Asks for everything of a kind. A dump during which the kernel's tables changed may
    /// miss entries or have them twice, and the kernel says so: it is asked again.
    pub fn dump(&mut self, message: RouteNetlinkMessage) -> io::Result<Vec<RouteNetlinkMessage>> {
        loop {
            let (replies, interrupted) = self.exchange(message.clone(), NLM_F_DUMP)?;
            if !interrupted {
                return Ok(replies);
            }
        }
    }

    /// Sends one request and collects the replies until the kernel acknowledges it, reports an
    /// error, or ends a dump. Tells besides whether the kernel marked a dump as interrupted.
    fn exchange(&mut self, message: RouteNetlinkMessage, flags: u16) -> io::Result<(Vec<RouteNetlinkMessage>, bool)> {
        self.sequence = self.sequence.wrapping_add(1);
        let sequence = self.sequence;
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | NLM_F_ACK | flags;
        header.sequence_number = sequence;
        let mut request = NetlinkMessage::new(header, NetlinkPayload::from(message));
        request.finalize();
        let mut bytes = vec![0; request.buffer_len()];
        request.serialize(&mut bytes);
        self.socket.send(&bytes, 0)?;

        let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
        let mut replies = Vec::new();
        let mut interrupted = false;
        loop {
            let size = self.socket.recv(&mut &mut self.buffer[..], 0)?;
            for reply in Messages::new(&self.buffer[..size]) {
                let reply = reply?;
                if reply.header.sequence_number != sequence {
                    continue;
                }
                interrupted |= reply.header.flags & NLM_F_DUMP_INTR != 0;
                match reply.payload {
                    NetlinkPayload::Error(error) => match error.code {
                        // An acknowledgement. One that comes amid a dump is not its end.
                        None if dump => {}
                        None => return Ok((replies, interrupted)),
                        Some(_) => return Err(error.to_io()),
                    },
                    NetlinkPayload::Done(_) => return Ok((replies, interrupted)),
                    NetlinkPayload::InnerMessage(message) => replies.push(message),
                    _ => {}
                }
            }
        }
    }
}

/// The messages in what one read of a netlink socket returned.
struct Messages<'a> {
    bytes: &'a [u8],
}

impl<'a> Messages<'a> {
    fn new(bytes: &'a [u8]) -> Messages<'a> {
        Messages { bytes }
    }
}

impl Iterator for Messages<'_> {
    type Item = io::Result<NetlinkMessage<RouteNetlinkMessage>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.is_empty() {
            return None;
        }
        // Every message begins with its own length, header included.
        let length = self.bytes.first_chunk::<4>().map(|length| u32::from_ne_bytes(*length) as usize);
        let Some(message) = length.filter(|length| *length >= HEADER).and_then(|length| self.bytes.get(..length)) else {
            self.bytes = &[];
            return Some(Err(io::Error::new(io::ErrorKind::InvalidData, "a netlink message that is cut short")));
        };
        self.bytes = self.bytes.get(message.len().next_multiple_of(4)..).unwrap_or(&[]);
        Some(NetlinkMessage::<RouteNetlinkMessage>::deserialize(message).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string())))
    }
}

/// The length of the header in front of every netlink message.
const HEADER: usize = 16;

/// A socket that listens to groups.
pub(crate) struct Events {
    socket: Socket,
    buffer: Vec<u8>,
}

impl Events {
    pub fn new(groups: &[u32]) -> io::Result<Events> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        for group in groups {
            socket.add_membership(*group)?;
        }
        socket.set_non_blocking(true)?;
        // More than the system allows is cut down to what it allows.
        socket.set_rx_buf_sz(EVENT_BUFFER as libc::c_int)?;
        Ok(Events { socket, buffer: vec![0; 64 * 1024] })
    }

    pub fn fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }

    /// Hands every message that has arrived to `visit`, with the flags of its header. Returns
    /// whether the kernel dropped messages because the socket's queue was full: what was
    /// listened for has to be read as a whole again.
    pub fn drain(&mut self, mut visit: impl FnMut(u16, RouteNetlinkMessage)) -> io::Result<bool> {
        let mut lost = false;
        loop {
            let size = match self.socket.recv(&mut &mut self.buffer[..], 0) {
                Ok(size) => size,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(lost),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                    lost = true;
                    continue;
                }
                Err(error) => return Err(error),
            };
            for message in Messages::new(&self.buffer[..size]) {
                match message {
                    Ok(message) => {
                        if let NetlinkPayload::InnerMessage(inner) = message.payload {
                            visit(message.header.flags, inner);
                        }
                    }
                    // A message that cannot be read is a change that is not known.
                    Err(_) => lost = true,
                }
            }
        }
    }
}
