//! Socket options on illumos.

use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::time::Duration;

use socket2::TcpKeepalive;

use crate::Family;

fn set<T>(socket: &impl AsFd, level: libc::c_int, option: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` is readable for its own size.
    let set = unsafe { libc::setsockopt(socket.as_fd().as_raw_fd(), level, option, std::ptr::from_ref(value).cast(), size_of::<T>() as libc::socklen_t) };
    if set == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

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

/// A socket is bound to an interface by an option of its own family: the system looks for
/// its routes among those that are bound to the interface, and takes for it only what the
/// interface brings.
pub(crate) fn bind_link(socket: &impl AsFd, index: u32) -> io::Result<()> {
    let index = libc::c_int::try_from(index).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "no interface has such an index"))?;
    match family(socket)? {
        Family::V4 => set(socket, libc::IPPROTO_IP, libc::IP_BOUND_IF, &index),
        Family::V6 => set(socket, libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF, &index),
    }
}

pub(crate) fn bound_link(socket: &impl AsFd) -> io::Result<u32> {
    let (level, option) = match family(socket)? {
        Family::V4 => (libc::IPPROTO_IP, libc::IP_BOUND_IF),
        Family::V6 => (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF),
    };
    let mut index: libc::c_int = 0;
    let mut length = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `index` is writable for `length` bytes.
    match unsafe { libc::getsockopt(socket.as_fd().as_raw_fd(), level, option, (&raw mut index).cast(), &mut length) } {
        0 => Ok(index as u32),
        _ => Err(io::Error::last_os_error()),
    }
}

pub(crate) fn keepalive(idle: Duration, interval: Duration, count: u32) -> TcpKeepalive {
    TcpKeepalive::new().with_time(idle).with_interval(interval).with_retries(count)
}

/// illumos opens no connection with data in its first packet.
pub(crate) fn set_fast_open(socket: &impl AsFd, queue: u32) -> io::Result<()> {
    let _ = (socket, queue);
    Err(io::Error::new(io::ErrorKind::Unsupported, "this system opens no connection with data in its first packet"))
}
