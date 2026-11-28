//! Socket options on Linux and Android.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd};
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};

use crate::Family;

fn set<T>(socket: &impl AsFd, level: libc::c_int, option: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` is readable for its own size.
    let set = unsafe { libc::setsockopt(socket.as_fd().as_raw_fd(), level, option, (value as *const T).cast(), size_of::<T>() as libc::socklen_t) };
    if set == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Reads an option into `value` and returns how many bytes the system wrote.
fn get<T>(socket: &impl AsFd, level: libc::c_int, option: libc::c_int, value: &mut T) -> io::Result<usize> {
    let mut length = size_of::<T>() as libc::socklen_t;
    // SAFETY: `value` is writable for its own size, which `length` says.
    let got = unsafe { libc::getsockopt(socket.as_fd().as_raw_fd(), level, option, (value as *mut T).cast(), &mut length) };
    if got == 0 { Ok(length as usize) } else { Err(io::Error::last_os_error()) }
}

pub(crate) fn family(socket: &impl AsFd) -> io::Result<Family> {
    match SockRef::from(socket).domain()? {
        Domain::IPV4 => Ok(Family::V4),
        Domain::IPV6 => Ok(Family::V6),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "a socket of neither IPv4 nor IPv6")),
    }
}

pub(crate) fn bind_link(socket: &impl AsFd, index: u32) -> io::Result<()> {
    let index = libc::c_int::try_from(index).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "no interface has such an index"))?;
    match set(socket, libc::SOL_SOCKET, libc::SO_BINDTOIFINDEX, &index) {
        // A kernel before 5.0 binds by name alone.
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOPROTOOPT | libc::EINVAL)) => {}
        result => return result,
    }
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `name` holds the longest name and its NUL.
    if index != 0 && unsafe { libc::if_indextoname(index as u32, name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    // With the index 0 the name is empty, which frees the socket.
    let length = name.iter().position(|byte| *byte == 0).unwrap_or(name.len());
    // SAFETY: `name` is readable for `length` bytes.
    let set = unsafe { libc::setsockopt(socket.as_fd().as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, name.as_ptr().cast(), length as libc::socklen_t) };
    if set == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

pub(crate) fn bound_link(socket: &impl AsFd) -> io::Result<u32> {
    let mut index: libc::c_int = 0;
    match get(socket, libc::SOL_SOCKET, libc::SO_BINDTOIFINDEX, &mut index) {
        // A kernel before 5.0 tells the name alone.
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOPROTOOPT | libc::EINVAL)) => {}
        result => return result.map(|_| index as u32),
    }
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    if get(socket, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, &mut name)? == 0 || name[0] == 0 {
        return Ok(0);
    }
    name[libc::IF_NAMESIZE - 1] = 0;
    // SAFETY: `name` ends with a NUL.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

pub(crate) fn keepalive(idle: Duration, interval: Duration, count: u32) -> TcpKeepalive {
    TcpKeepalive::new().with_time(idle).with_interval(interval).with_retries(count)
}

pub(crate) fn set_fast_open(socket: &impl AsFd, queue: u32) -> io::Result<()> {
    set(socket, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, &(queue.min(libc::c_int::MAX as u32) as libc::c_int))
}

pub(crate) fn set_fast_open_connect(socket: &impl AsFd, on: bool) -> io::Result<()> {
    set(socket, libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT, &libc::c_int::from(on))
}

pub(crate) fn connect_fast_open(socket: &impl AsFd, to: SocketAddr) -> io::Result<()> {
    set_fast_open_connect(socket, true)?;
    SockRef::from(socket).connect(&to.into())
}

/// The options by which a socket is told to keep where its datagrams were going, which are
/// also the kinds of what it keeps.
const IP_ORIGDSTADDR: libc::c_int = 20;
const IPV6_ORIGDSTADDR: libc::c_int = 74;

pub(crate) fn set_recv_destination(socket: &impl AsFd, on: bool) -> io::Result<()> {
    let on = libc::c_int::from(on);
    match family(socket)? {
        Family::V4 => set(socket, libc::SOL_IP, IP_ORIGDSTADDR, &on),
        Family::V6 => {
            set(socket, libc::SOL_IPV6, IPV6_ORIGDSTADDR, &on)?;
            // A socket of IPv6 that carries IPv4 too is told of those datagrams by the other
            // option.
            if !SockRef::from(socket).only_v6()? {
                set(socket, libc::SOL_IP, IP_ORIGDSTADDR, &on)?;
            }
            Ok(())
        }
    }
}

pub(crate) fn recv_from_to(socket: &impl AsFd, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    // SAFETY: plain old data, filled in by the call.
    let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut data = libc::iovec { iov_base: buffer.as_mut_ptr().cast(), iov_len: buffer.len() };
    // Room for an address of either family behind its header, and for what else the socket
    // may have been told to keep, aligned as the headers are.
    let mut control = [0u64; 64];
    // SAFETY: plain old data.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = (&raw mut name).cast();
    message.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    message.msg_iov = &raw mut data;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control) as _;
    // SAFETY: every buffer the message names is writable for the length it is given with.
    let size = unsafe { libc::recvmsg(socket.as_fd().as_raw_fd(), &raw mut message, 0) };
    if size < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel wrote an address of `msg_namelen` bytes.
    let from = unsafe { socket2::SockAddr::new(std::mem::transmute::<libc::sockaddr_storage, socket2::SockAddrStorage>(name), message.msg_namelen) };
    let from = from.as_socket().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a datagram from neither IPv4 nor IPv6"))?;
    let mut to = None;
    // SAFETY: the headers are walked as the kernel wrote them, within `msg_controllen`.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
    while !header.is_null() {
        // SAFETY: `header` is one of the headers of the message, and its data is read only
        // where the header says it is as long as the address. The kernel cuts short what
        // does not fit, and says so in the header's length.
        unsafe {
            let holds = |size: usize| (*header).cmsg_len as usize >= libc::CMSG_LEN(size as libc::c_uint) as usize;
            match ((*header).cmsg_level, (*header).cmsg_type) {
                (libc::SOL_IP, IP_ORIGDSTADDR) if holds(size_of::<libc::sockaddr_in>()) => {
                    let address: libc::sockaddr_in = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast());
                    to = Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()), u16::from_be(address.sin_port))));
                }
                (libc::SOL_IPV6, IPV6_ORIGDSTADDR) if holds(size_of::<libc::sockaddr_in6>()) => {
                    let address: libc::sockaddr_in6 = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast());
                    to = Some(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(address.sin6_addr.s6_addr), u16::from_be(address.sin6_port), 0, address.sin6_scope_id)));
                }
                _ => {}
            }
            header = libc::CMSG_NXTHDR(&raw const message, header);
        }
    }
    let to = to.ok_or_else(|| match message.msg_flags & libc::MSG_CTRUNC {
        0 => io::Error::new(io::ErrorKind::InvalidInput, "the socket was not told to keep where its datagrams were going"),
        _ => io::Error::new(io::ErrorKind::InvalidData, "the socket keeps more about a datagram than there is room for, and where it was going was cut short"),
    })?;
    Ok((size as usize, from, to))
}

pub(crate) fn multipath(family: Family) -> io::Result<Socket> {
    let domain = match family {
        Family::V4 => Domain::IPV4,
        Family::V6 => Domain::IPV6,
    };
    match Socket::new(domain, Type::STREAM, Some(Protocol::from(IPPROTO_MPTCP))) {
        // A kernel before 5.6, one built without the protocol, and one with it turned off.
        Err(error) if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EPROTONOSUPPORT | libc::ENOPROTOOPT)) => {
            Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        }
        result => result,
    }
}

/// The number of multipath TCP among the protocols of a socket.
const IPPROTO_MPTCP: libc::c_int = 262;
/// The level of the options of the protocol itself.
const SOL_MPTCP: libc::c_int = 284;
/// What the protocol knows about a connection.
const MPTCP_INFO: libc::c_int = 1;

pub(crate) fn is_multipath(socket: &impl AsFd) -> io::Result<bool> {
    if SockRef::from(socket).protocol()? != Some(Protocol::from(IPPROTO_MPTCP)) {
        return Ok(false);
    }
    // A connection that fell back has nothing to tell: the kernel answers that the option
    // is not there, in the way of the socket's family.
    let mut info = [0u8; 256];
    match get(socket, SOL_MPTCP, MPTCP_INFO, &mut info) {
        Ok(_) => Ok(true),
        Err(error) if matches!(error.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOPROTOOPT)) => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn set_transparent(socket: &impl AsFd, on: bool) -> io::Result<()> {
    let on = libc::c_int::from(on);
    match family(socket)? {
        Family::V4 => set(socket, libc::SOL_IP, libc::IP_TRANSPARENT, &on),
        Family::V6 => {
            set(socket, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, &on)?;
            // A socket of IPv6 that carries IPv4 too takes those packets by the other option.
            if !SockRef::from(socket).only_v6()? {
                set(socket, libc::SOL_IP, libc::IP_TRANSPARENT, &on)?;
            }
            Ok(())
        }
    }
}

/// The packet filter keeps where a connection was going under the family the connection has
/// on the wire: an IPv4 connection of an IPv6 socket is asked for as IPv4.
pub(crate) fn original_destination(socket: &impl AsFd) -> io::Result<SocketAddr> {
    let peer = SockRef::from(socket).peer_addr()?.as_socket().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a socket of neither IPv4 nor IPv6"))?;
    let v4 = match peer {
        SocketAddr::V4(_) => true,
        SocketAddr::V6(peer) => peer.ip().to_ipv4_mapped().is_some(),
    };
    if v4 {
        // SAFETY: plain old data.
        let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        get(socket, libc::SOL_IP, libc::SO_ORIGINAL_DST, &mut address)?;
        Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()), u16::from_be(address.sin_port))))
    } else {
        // SAFETY: plain old data.
        let mut address: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        get(socket, libc::SOL_IPV6, libc::IP6T_SO_ORIGINAL_DST, &mut address)?;
        Ok(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(address.sin6_addr.s6_addr), u16::from_be(address.sin6_port), 0, address.sin6_scope_id)))
    }
}
