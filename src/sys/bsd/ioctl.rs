//! The interface ioctls of the systems descended from BSD. The systems share the requests and
//! differ in their numbers and in the sizes of what they take; the requests are written as
//! bytes at the places every one of these systems has them.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use ipnet::IpNet;

const IOC_OUT: libc::c_ulong = 0x4000_0000;
const IOC_IN: libc::c_ulong = 0x8000_0000;

/// The number of a request of the interface group, as `_IOC` of `sys/ioccom.h` makes it.
const fn request(direction: libc::c_ulong, number: u8, size: usize) -> libc::c_ulong {
    direction | ((size as libc::c_ulong & 0x1fff) << 16) | ((b'i' as libc::c_ulong) << 8) | number as libc::c_ulong
}

/// What a system numbers and sizes its own way.
struct Numbers {
    /// The size of the request that names an interface and holds one value.
    named: usize,
    get_mtu: u8,
    set_mtu: u8,
    /// The request that adds an IPv4 address: its number and its size.
    add_v4: (u8, usize),
    /// The request that adds an IPv6 address.
    add_v6: (u8, usize),
}

#[cfg(target_vendor = "apple")]
const NUMBERS: Numbers = Numbers { named: 32, get_mtu: 51, set_mtu: 52, add_v4: (26, 64), add_v6: (26, 128) };
/// FreeBSD's requests to add an address end with a number for a redundancy protocol.
#[cfg(target_os = "freebsd")]
const NUMBERS: Numbers = Numbers { named: 32, get_mtu: 51, set_mtu: 52, add_v4: (43, 68), add_v6: (27, 136) };
/// NetBSD's request that names an interface has room for any socket address.
#[cfg(target_os = "netbsd")]
const NUMBERS: Numbers = Numbers { named: 144, get_mtu: 126, set_mtu: 127, add_v4: (26, 64), add_v6: (107, 128) };
#[cfg(target_os = "openbsd")]
const NUMBERS: Numbers = Numbers { named: 32, get_mtu: 126, set_mtu: 127, add_v4: (26, 64), add_v6: (26, 128) };

/// The size of the request that names an interface and holds something of IPv6.
const NAMED_V6: usize = 288;
/// Where the value of a request begins, behind the name of the interface.
const VALUE: usize = libc::IFNAMSIZ;

const GET_FLAGS: u8 = 17;
const SET_FLAGS: u8 = 16;
const REMOVE_ADDRESS: u8 = 25;
const ADDRESS_FLAGS_V6: u8 = 73;

/// The states of an IPv6 address, which every one of these systems numbers the same.
pub(super) const IN6_IFF_TENTATIVE: i32 = 0x02;
pub(super) const IN6_IFF_DUPLICATED: i32 = 0x04;
pub(super) const IN6_IFF_DEPRECATED: i32 = 0x10;
pub(super) const IN6_IFF_TEMPORARY: i32 = 0x80;

/// A lifetime that does not end.
const FOREVER: u32 = u32::MAX;

fn name_of(index: u32) -> io::Result<[u8; libc::IFNAMSIZ]> {
    let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
    // SAFETY: `name` holds the longest name and its NUL.
    if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("the host has no interface with the index {index}")));
    }
    Ok(name.map(|byte| byte as u8))
}

/// A request of `size` bytes that names the interface.
fn named(index: u32, size: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0u8; size];
    bytes[..libc::IFNAMSIZ].copy_from_slice(&name_of(index)?);
    Ok(bytes)
}

fn call(family: libc::c_int, request: libc::c_ulong, bytes: &mut [u8]) -> io::Result<()> {
    // SAFETY: plain socket creation; the descriptor is owned right away.
    let fd = unsafe { libc::socket(family, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is new and owned by nobody else.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: the number of a request holds the size of what it reads and writes, which
    // `bytes` has.
    if unsafe { libc::ioctl(socket.as_raw_fd(), request as _, bytes.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Writes the socket address of an IPv4 address at `at`.
fn put_v4(bytes: &mut [u8], at: usize, ip: Ipv4Addr) {
    bytes[at] = 16;
    bytes[at + 1] = libc::AF_INET as u8;
    bytes[at + 4..at + 8].copy_from_slice(&ip.octets());
}

/// Writes the socket address of an IPv6 address at `at`.
fn put_v6(bytes: &mut [u8], at: usize, ip: Ipv6Addr) {
    bytes[at] = 28;
    bytes[at + 1] = libc::AF_INET6 as u8;
    bytes[at + 8..at + 24].copy_from_slice(&ip.octets());
}

pub(super) fn set_up(index: u32, up: bool) -> io::Result<()> {
    let mut bytes = named(index, NUMBERS.named)?;
    call(libc::AF_INET, request(IOC_IN | IOC_OUT, GET_FLAGS, NUMBERS.named), &mut bytes)?;
    // The low half of the flags is all the request to set them takes; the rest stays as it
    // was read.
    let mut flags = i16::from_ne_bytes([bytes[VALUE], bytes[VALUE + 1]]);
    if up {
        flags |= libc::IFF_UP as i16;
    } else {
        flags &= !(libc::IFF_UP as i16);
    }
    bytes[VALUE..VALUE + 2].copy_from_slice(&flags.to_ne_bytes());
    call(libc::AF_INET, request(IOC_IN, SET_FLAGS, NUMBERS.named), &mut bytes)
}

pub(super) fn set_mtu(index: u32, mtu: u32) -> io::Result<()> {
    let mtu = libc::c_int::try_from(mtu).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the MTU is too large"))?;
    let mut bytes = named(index, NUMBERS.named)?;
    bytes[VALUE..VALUE + 4].copy_from_slice(&mtu.to_ne_bytes());
    call(libc::AF_INET, request(IOC_IN, NUMBERS.set_mtu, NUMBERS.named), &mut bytes)
}

#[allow(dead_code)]
pub(super) fn mtu(index: u32) -> io::Result<u32> {
    let mut bytes = named(index, NUMBERS.named)?;
    call(libc::AF_INET, request(IOC_IN | IOC_OUT, NUMBERS.get_mtu, NUMBERS.named), &mut bytes)?;
    Ok(i32::from_ne_bytes(bytes[VALUE..VALUE + 4].try_into().expect("four bytes")) as u32)
}

/// Adds an address. `other` is the far end of a point-to-point interface or the broadcast
/// address of another, which an IPv4 address has to have.
pub(super) fn add_address(index: u32, net: IpNet, other: Option<IpAddr>) -> io::Result<()> {
    match net {
        IpNet::V4(v4) => {
            let (number, size) = NUMBERS.add_v4;
            let mut bytes = named(index, size)?;
            put_v4(&mut bytes, VALUE, v4.addr());
            put_v4(&mut bytes, VALUE + 16, match other {
                Some(IpAddr::V4(other)) => other,
                _ => v4.addr(),
            });
            put_v4(&mut bytes, VALUE + 32, v4.netmask());
            call(libc::AF_INET, request(IOC_IN, number, size), &mut bytes)
        }
        IpNet::V6(v6) => {
            let (number, size) = NUMBERS.add_v6;
            let mut bytes = named(index, size)?;
            put_v6(&mut bytes, VALUE, v6.addr());
            if let Some(IpAddr::V6(other)) = other {
                put_v6(&mut bytes, VALUE + 28, other);
            }
            put_v6(&mut bytes, VALUE + 56, v6.netmask());
            // Behind the flags, which stay zero, come two times and the two lifetimes.
            for lifetime in [VALUE + 104, VALUE + 108] {
                bytes[lifetime..lifetime + 4].copy_from_slice(&FOREVER.to_ne_bytes());
            }
            call(libc::AF_INET6, request(IOC_IN, number, size), &mut bytes)
        }
    }
}

pub(super) fn remove_address(index: u32, ip: IpAddr) -> io::Result<()> {
    match ip {
        IpAddr::V4(ip) => {
            let mut bytes = named(index, NUMBERS.named)?;
            put_v4(&mut bytes, VALUE, ip);
            call(libc::AF_INET, request(IOC_IN, REMOVE_ADDRESS, NUMBERS.named), &mut bytes)
        }
        IpAddr::V6(ip) => {
            let mut bytes = named(index, NAMED_V6)?;
            put_v6(&mut bytes, VALUE, ip);
            call(libc::AF_INET6, request(IOC_IN, REMOVE_ADDRESS, NAMED_V6), &mut bytes)
        }
    }
}

/// The states of an IPv6 address of an interface, or nothing if the interface has no such
/// address any more.
pub(super) fn flags_v6(index: u32, ip: Ipv6Addr) -> io::Result<Option<i32>> {
    let mut bytes = match named(index, NAMED_V6) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    put_v6(&mut bytes, VALUE, ip);
    // The systems that write the index of an interface into a link-local address take the
    // address that way.
    if ip.is_unicast_link_local() && super::LAYOUT.embedded_scope {
        bytes[VALUE + 10..VALUE + 12].copy_from_slice(&(index as u16).to_be_bytes());
    }
    match call(libc::AF_INET6, request(IOC_IN | IOC_OUT, ADDRESS_FLAGS_V6, NAMED_V6), &mut bytes) {
        Ok(()) => Ok(Some(i32::from_ne_bytes(bytes[VALUE..VALUE + 4].try_into().expect("four bytes")))),
        Err(error) if matches!(error.raw_os_error(), Some(libc::EADDRNOTAVAIL | libc::ENXIO)) => Ok(None),
        Err(error) => Err(error),
    }
}
