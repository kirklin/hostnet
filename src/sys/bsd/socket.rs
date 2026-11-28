//! Socket options on the systems descended from BSD.

use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::time::Duration;

#[cfg(target_vendor = "apple")]
use socket2::SockRef;
use socket2::TcpKeepalive;

use crate::Family;

#[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
fn set<T>(socket: &impl AsFd, level: libc::c_int, option: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` is readable for its own size.
    let set = unsafe { libc::setsockopt(socket.as_fd().as_raw_fd(), level, option, (value as *const T).cast(), size_of::<T>() as libc::socklen_t) };
    if set == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
pub(crate) use super::pf::original_destination;

/// The family is that of the address the socket has, which a socket that was not bound has
/// too: an address of all zeros.
pub(crate) fn family(socket: &impl AsFd) -> io::Result<Family> {
    // SAFETY: plain old data, filled in by the call.
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut length = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `address` is writable for `length` bytes.
    if unsafe { libc::getsockname(socket.as_fd().as_raw_fd(), (&raw mut address).cast(), &mut length) } < 0 {
        return Err(io::Error::last_os_error());
    }
    match libc::c_int::from(address.ss_family) {
        libc::AF_INET => Ok(Family::V4),
        libc::AF_INET6 => Ok(Family::V6),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "a socket of neither IPv4 nor IPv6")),
    }
}

/// The Apple systems bind a socket to an interface by an option of each IP version.
#[cfg(target_vendor = "apple")]
pub(crate) fn bind_link(socket: &impl AsFd, index: u32) -> io::Result<()> {
    let options = SockRef::from(socket);
    let index = std::num::NonZeroU32::new(index);
    match family(socket)? {
        Family::V4 => options.bind_device_by_index_v4(index),
        // The socket has one interface for whatever it sends: the option of IPv6 binds the
        // IPv4 packets of a socket that carries both, and the option of IPv4 is refused
        // on a socket of IPv6.
        Family::V6 => options.bind_device_by_index_v6(index),
    }
}

#[cfg(target_vendor = "apple")]
pub(crate) fn bound_link(socket: &impl AsFd) -> io::Result<u32> {
    let options = SockRef::from(socket);
    let index = match family(socket)? {
        Family::V4 => options.device_index_v4()?,
        Family::V6 => options.device_index_v6()?,
    };
    Ok(index.map_or(0, std::num::NonZeroU32::get))
}

/// The Apple systems connect a socket with a call of their own, which may leave the
/// connection to be opened by the first data that is written.
#[cfg(target_vendor = "apple")]
pub(crate) fn connect_fast_open(socket: &impl AsFd, to: std::net::SocketAddr) -> io::Result<()> {
    let address = socket2::SockAddr::from(to);
    // SAFETY: plain old data.
    let mut endpoints: libc::sa_endpoints_t = unsafe { std::mem::zeroed() };
    endpoints.sae_dstaddr = address.as_ptr().cast();
    endpoints.sae_dstaddrlen = address.len();
    let flags = libc::CONNECT_RESUME_ON_READ_WRITE | libc::CONNECT_DATA_IDEMPOTENT;
    // SAFETY: the endpoints name an address that is readable for its length, and nothing
    // else is handed over.
    let connected = unsafe { libc::connectx(socket.as_fd().as_raw_fd(), &endpoints, libc::SAE_ASSOCID_ANY, flags, std::ptr::null(), 0, std::ptr::null_mut(), std::ptr::null_mut()) };
    if connected == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// FreeBSD, NetBSD and OpenBSD have no option that binds a socket to an interface.
#[cfg(not(target_vendor = "apple"))]
pub(crate) fn bind_link(socket: &impl AsFd, index: u32) -> io::Result<()> {
    let _ = (socket, index);
    Err(io::Error::new(io::ErrorKind::Unsupported, "this system binds no socket to an interface"))
}

#[cfg(not(target_vendor = "apple"))]
pub(crate) fn bound_link(socket: &impl AsFd) -> io::Result<u32> {
    let _ = socket;
    Err(io::Error::new(io::ErrorKind::Unsupported, "this system binds no socket to an interface"))
}

/// The routing table a socket of FreeBSD or OpenBSD uses.
#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
pub(crate) fn table(socket: &impl AsFd) -> io::Result<u32> {
    #[cfg(target_os = "freebsd")]
    const OPTION: libc::c_int = libc::SO_SETFIB;
    #[cfg(target_os = "openbsd")]
    const OPTION: libc::c_int = libc::SO_RTABLE;
    let mut table: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `table` is writable for `length` bytes.
    if unsafe { libc::getsockopt(socket.as_fd().as_raw_fd(), libc::SOL_SOCKET, OPTION, (&raw mut table).cast(), &mut length) } != 0 {
        let error = io::Error::last_os_error();
        // FreeBSD before 14.3 sets the table of a socket and does not tell it.
        #[cfg(target_os = "freebsd")]
        if error.raw_os_error() == Some(libc::ENOPROTOOPT) {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "FreeBSD before 14.3 does not tell the routing table of a socket"));
        }
        return Err(error);
    }
    Ok(table as u32)
}

/// FreeBSD and OpenBSD look the packets of a socket up in the routing table it names.
#[cfg(target_os = "freebsd")]
pub(crate) fn set_table(socket: &impl AsFd, table: u32) -> io::Result<()> {
    super::set_fib(socket.as_fd().as_raw_fd(), table)
}

#[cfg(target_os = "openbsd")]
pub(crate) fn set_table(socket: &impl AsFd, table: u32) -> io::Result<()> {
    let table = table as libc::c_uint;
    // SAFETY: the value is readable for its size.
    match unsafe { libc::setsockopt(socket.as_fd().as_raw_fd(), libc::SOL_SOCKET, libc::SO_RTABLE, (&raw const table).cast(), size_of::<libc::c_uint>() as libc::socklen_t) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// OpenBSD probes as the whole system is set to, and a socket only turns the probes on.
pub(crate) fn keepalive(idle: Duration, interval: Duration, count: u32) -> TcpKeepalive {
    #[cfg(not(target_os = "openbsd"))]
    return TcpKeepalive::new().with_time(idle).with_interval(interval).with_retries(count);
    #[cfg(target_os = "openbsd")]
    {
        let _ = (interval, count);
        TcpKeepalive::new().with_time(idle)
    }
}

/// The Apple systems have the option on or off; FreeBSD takes the length of the queue.
#[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
pub(crate) fn set_fast_open(socket: &impl AsFd, queue: u32) -> io::Result<()> {
    let value = if cfg!(target_vendor = "apple") { libc::c_int::from(queue > 0) } else { queue.min(libc::c_int::MAX as u32) as libc::c_int };
    set(socket, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, &value)
}

/// NetBSD and OpenBSD open no connection with data in its first packet.
#[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
pub(crate) fn set_fast_open(socket: &impl AsFd, queue: u32) -> io::Result<()> {
    let _ = (socket, queue);
    Err(io::Error::new(io::ErrorKind::Unsupported, "this system opens no connection with data in its first packet"))
}
