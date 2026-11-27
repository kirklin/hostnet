//! The owner of a socket on the systems descended from BSD: the system lists its connections
//! through `sysctl`, each with the process or the socket it belongs to.

// A system reads its own list; the others' are read where they are tested.
#![allow(dead_code)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::owner::{Owner, Protocol};

/// A socket of the system's list, as far as the search looks at it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Listed {
    pub local: SocketAddr,
    /// The other end, with the port 0 for a socket that has none.
    pub remote: SocketAddr,
    pub pid: u32,
    pub uid: u32,
}

/// The socket among `listed` that has the address `local` and talks to `remote`: one with
/// exactly these ends; else, for UDP, one with this address and no peer; else one on this
/// port that takes every address of the host.
pub(crate) fn choose(listed: &[Listed], protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> Option<Listed> {
    let same = |one: IpAddr, other: IpAddr| plain(one) == plain(other);
    let exact = listed.iter().find(|socket| {
        socket.local.port() == local.port() && socket.remote.port() == remote.port() && same(socket.local.ip(), local.ip()) && same(socket.remote.ip(), remote.ip())
    });
    if exact.is_some() || protocol == Protocol::Tcp {
        return exact.copied();
    }
    let loose = |socket: &&Listed| socket.local.port() == local.port() && socket.remote.port() == 0;
    listed
        .iter()
        .filter(loose)
        .find(|socket| same(socket.local.ip(), local.ip()))
        .or_else(|| listed.iter().filter(loose).find(|socket| plain(socket.local.ip()).is_unspecified() || socket.local.ip().is_unspecified()))
        .copied()
}

/// An IPv4 address that was mapped into IPv6 as the IPv4 address it is.
fn plain(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// The list of the Apple systems: after a header, each socket is several records, each with
/// its own length and kind in front, of which one holds the addresses and one the socket.
pub(crate) fn darwin(bytes: &[u8]) -> Vec<Listed> {
    /// The kinds of the records that are looked at.
    const SOCKET: u32 = 0x001;
    const ADDRESSES: u32 = 0x010;
    /// The bit that says the addresses are IPv4 addresses.
    const IPV4: u8 = 0x1;

    let u32_at = |record: &[u8], at: usize| record.get(at..at + 4).and_then(|bytes| bytes.first_chunk::<4>()).map(|bytes| u32::from_ne_bytes(*bytes));
    let port_at = |record: &[u8], at: usize| record.get(at..at + 2).and_then(|bytes| bytes.first_chunk::<2>()).map(|bytes| u16::from_be_bytes(*bytes));
    let Some(header) = u32_at(bytes, 0).map(|length| length as usize) else {
        return Vec::new();
    };
    let mut listed = Vec::new();
    let mut rest = bytes.get(header..).unwrap_or(&[]);
    let mut ends: Option<(SocketAddr, SocketAddr)> = None;
    // The list ends with another header.
    while rest.len() > header {
        let (Some(length), Some(kind)) = (u32_at(rest, 0).map(|length| length as usize), u32_at(rest, 4)) else {
            break;
        };
        if length < 8 || length > rest.len() {
            break;
        }
        let record = &rest[..length];
        rest = rest.get(length.next_multiple_of(8)..).unwrap_or(&[]);
        if kind == ADDRESSES {
            ends = (|| {
                let (remote_port, local_port) = (port_at(record, 16)?, port_at(record, 18)?);
                let v4 = *record.get(44)? & IPV4 != 0;
                let address = |at: usize| -> Option<IpAddr> {
                    let bytes = record.get(at..at + 16)?.first_chunk::<16>()?;
                    // An IPv4 address is in the last four of the sixteen bytes.
                    Some(if v4 { IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15])) } else { IpAddr::V6(Ipv6Addr::from(*bytes)) })
                };
                Some((SocketAddr::new(address(64)?, local_port), SocketAddr::new(address(48)?, remote_port)))
            })();
        } else if kind == SOCKET
            && let Some((local, remote)) = ends.take()
            && let (Some(uid), Some(last), Some(effective)) = (u32_at(record, 64), u32_at(record, 68), u32_at(record, 72))
        {
            // A socket that a process of the system made for a program names the program.
            listed.push(Listed { local, remote, pid: if effective != 0 { effective } else { last }, uid });
        }
    }
    listed
}

/// An application of iOS is told who a connection belongs to by the system's frameworks
/// alone.
#[cfg(all(target_vendor = "apple", not(target_os = "macos")))]
pub(crate) fn owner(protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> io::Result<Option<Owner>> {
    let _ = (protocol, local, remote);
    Err(io::Error::new(io::ErrorKind::Unsupported, "this system tells an application the owner of a socket through its frameworks alone"))
}

#[cfg(target_os = "macos")]
pub(crate) fn owner(protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> io::Result<Option<Owner>> {
    use std::os::unix::ffi::OsStringExt;

    let name = match protocol {
        Protocol::Tcp => c"net.inet.tcp.pcblist_n",
        Protocol::Udp => c"net.inet.udp.pcblist_n",
    };
    let bytes = filled(&[protocol as libc::c_int], |bytes, length| {
        // SAFETY: `bytes` is writable for `length` bytes.
        unsafe { libc::sysctlbyname(name.as_ptr(), bytes.cast(), length, std::ptr::null_mut(), 0) }
    })?;
    let Some(found) = choose(&darwin(&bytes), protocol, local, remote) else {
        return Ok(None);
    };
    let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `path` is writable for its length.
    let length = unsafe { libc::proc_pidpath(found.pid as libc::c_int, path.as_mut_ptr().cast(), path.len() as u32) };
    path.truncate(length.max(0) as usize);
    let path = Some(path).filter(|path| !path.is_empty()).map(|path| std::ffi::OsString::from_vec(path).into());
    Ok(Some(Owner { pid: Some(found.pid), uid: Some(found.uid), path }))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..at + 4).and_then(|bytes| bytes.first_chunk::<4>()).map(|bytes| u32::from_ne_bytes(*bytes))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    bytes.get(at..at + 8).and_then(|bytes| bytes.first_chunk::<8>()).map(|bytes| u64::from_ne_bytes(*bytes))
}

/// A port as it lies in memory in network order.
fn port_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..at + 2).and_then(|bytes| bytes.first_chunk::<2>()).map(|bytes| u16::from_be_bytes(*bytes))
}

/// The address in sixteen bytes that hold an IPv6 address, or an IPv4 address in the four
/// bytes at `v4` of them.
fn address_at(bytes: &[u8], at: usize, v4: Option<usize>) -> Option<IpAddr> {
    let bytes = bytes.get(at..at + 16)?.first_chunk::<16>()?;
    Some(match v4 {
        Some(at) => IpAddr::V4(Ipv4Addr::new(bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3])),
        None => IpAddr::V6(Ipv6Addr::from(*bytes)),
    })
}

/// The list of FreeBSD: after a header, one record for each socket, each with its length in
/// front. A record of TCP has eight bytes before what a record of UDP is. The socket is named
/// by its address in the kernel, which the list of open files names too. `pid` is that
/// address here, to be exchanged for the process.
pub(crate) fn freebsd(bytes: &[u8], tcp: bool) -> Vec<(Listed, u64)> {
    /// The bit that says the addresses are IPv4 addresses.
    const IPV4: u8 = 0x1;
    let Some(header) = u64_at(bytes, 0).map(|length| length as usize) else {
        return Vec::new();
    };
    let mut listed = Vec::new();
    let mut rest = bytes.get(header..).unwrap_or(&[]);
    // The list ends with another header.
    while rest.len() > header {
        let Some(length) = u64_at(rest, 0).map(|length| length as usize).filter(|length| *length >= 8 && *length <= rest.len()) else {
            break;
        };
        let record = rest[..length].get(if tcp { 8 } else { 0 }..).unwrap_or(&[]);
        rest = &rest[length..];
        let socket = (|| {
            let v4 = (*record.get(392)? & IPV4 != 0).then_some(12);
            let local = SocketAddr::new(address_at(record, 272, v4)?, port_at(record, 254)?);
            let remote = SocketAddr::new(address_at(record, 256, v4)?, port_at(record, 252)?);
            Some((Listed { local, remote, pid: 0, uid: u32_at(record, 128)? }, u64_at(record, 16)?))
        })();
        listed.extend(socket);
    }
    listed
}

/// The process that has the socket at this address of the kernel open, in FreeBSD's list of
/// open files: records of one size, which each begins with.
pub(crate) fn freebsd_process(files: &[u8], socket: u64) -> Option<u32> {
    let size = u64_at(files, 0).map(|size| size as usize).filter(|size| *size >= 64)?;
    files.chunks_exact(size).find(|file| u64_at(file, 56) == Some(socket)).and_then(|file| u32_at(file, 8))
}

/// The list of NetBSD: records of 640 bytes, each with the socket's address in the kernel
/// and its two ends as socket addresses.
pub(crate) fn netbsd(bytes: &[u8]) -> Vec<(Listed, u64)> {
    /// The family of IPv4 addresses, and NetBSD's number for IPv6.
    const INET: u8 = 2;
    const INET6: u8 = 24;
    let end = |record: &[u8], at: usize| -> Option<SocketAddr> {
        let address = record.get(at..at + 28)?;
        match address[1] {
            INET => Some(SocketAddr::new(address_at(address, 0, Some(4))?, port_at(address, 2)?)),
            INET6 => Some(SocketAddr::new(address_at(address, 8, None)?, port_at(address, 2)?)),
            _ => None,
        }
    };
    bytes
        .as_chunks::<640>()
        .0
        .iter()
        .filter_map(|record| {
            let local = end(record, 72)?;
            // A socket without a peer has no address in the peer's place.
            let nobody = SocketAddr::new(if local.is_ipv4() { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { IpAddr::V6(Ipv6Addr::UNSPECIFIED) }, 0);
            Some((Listed { local, remote: end(record, 336).unwrap_or(nobody), pid: 0, uid: 0 }, u64_at(record, 16)?))
        })
        .collect()
}

/// The process and the user that have the socket at this address of the kernel open, in
/// NetBSD's list of open files: records of 120 bytes.
pub(crate) fn netbsd_process(files: &[u8], socket: u64) -> Option<(u32, u32)> {
    /// The type of a file that is a socket.
    const SOCKET: u32 = 2;
    let file = files.as_chunks::<120>().0.iter().find(|file| u32_at(*file, 16) == Some(SOCKET) && u64_at(*file, 64) == Some(socket))?;
    Some((u32_at(file, 104)?, u32_at(file, 40)?))
}

/// The list of OpenBSD: the open files of every process in records of `size` bytes, each
/// with the ends of a socket and the process that has it.
pub(crate) fn openbsd(bytes: &[u8], size: usize, protocol: Protocol) -> Vec<Listed> {
    /// The type of a file that is a socket, and the families and protocols of sockets.
    const SOCKET: u32 = 2;
    const INET: u32 = 2;
    const INET6: u32 = 24;
    let wanted = match protocol {
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
    };
    if size < 400 {
        return Vec::new();
    }
    bytes
        .chunks_exact(size)
        .filter_map(|file| {
            // What a process has open besides its descriptors has a number below zero.
            if u32_at(file, 16)? != SOCKET || u32_at(file, 288)? != wanted || (u32_at(file, 380)? as i32) < 0 {
                return None;
            }
            let v4 = match u32_at(file, 292)? {
                INET => Some(0),
                INET6 => None,
                _ => return None,
            };
            let local = SocketAddr::new(address_at(file, 308, v4)?, port_at(file, 304)?);
            let remote = SocketAddr::new(address_at(file, 328, v4)?, port_at(file, 324)?);
            Some(Listed { local, remote, pid: u32_at(file, 376)?, uid: u32_at(file, 388)? })
        })
        .collect()
}

/// A list of the system, read by `call` into as much room as it needs. The room a list needs
/// is not always told, and a list may grow between two calls: the room doubles until the list
/// fits. `list` names the list; the next reading of it begins with the room this one took, as
/// a host has about as many sockets from one lookup to the next.
#[cfg(not(all(target_vendor = "apple", not(target_os = "macos"))))]
fn filled(list: &[libc::c_int], mut call: impl FnMut(*mut u8, &mut usize) -> libc::c_int) -> io::Result<Vec<u8>> {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    static ROOMS: Mutex<BTreeMap<Vec<libc::c_int>, usize>> = Mutex::new(BTreeMap::new());
    const LEAST: usize = 64 * 1024;

    let known = ROOMS.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).get(list).copied();
    let mut room = known.unwrap_or(LEAST);
    loop {
        let mut bytes: Vec<u8> = Vec::with_capacity(room);
        let mut length = room;
        if call(bytes.as_mut_ptr(), &mut length) < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOMEM) && room < 1 << 30 {
                room *= 2;
                continue;
            }
            return Err(error);
        }
        // SAFETY: the system wrote `length` bytes, which are no more than the room.
        unsafe { bytes.set_len(length.min(room)) };
        ROOMS.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(list.to_vec(), (length + length / 4).max(LEAST));
        return Ok(bytes);
    }
}

/// What `sysctl` holds under `name`.
#[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
fn read(name: &mut [libc::c_int]) -> io::Result<Vec<u8>> {
    let list = name.to_vec();
    filled(&list, |bytes, length| {
        // SAFETY: `bytes` is writable for `length` bytes.
        unsafe { libc::sysctl(name.as_mut_ptr(), name.len() as libc::c_uint, bytes.cast(), length, std::ptr::null_mut(), 0) }
    })
}

/// The numbers `sysctl` knows a name by.
#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
fn numbers(name: &std::ffi::CStr) -> io::Result<Vec<libc::c_int>> {
    let mut numbers = [0 as libc::c_int; 12];
    let mut count = numbers.len();
    // SAFETY: `numbers` is writable for `count` numbers.
    if unsafe { libc::sysctlnametomib(name.as_ptr(), numbers.as_mut_ptr(), &mut count) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(numbers[..count].to_vec())
}

/// The path in a value of `sysctl` that is a string.
#[cfg(any(target_os = "freebsd", target_os = "netbsd"))]
fn path(name: &mut [libc::c_int]) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut bytes = read(name).ok()?;
    bytes.truncate(bytes.iter().position(|byte| *byte == 0).unwrap_or(bytes.len()));
    Some(bytes).filter(|bytes| !bytes.is_empty()).map(|bytes| std::ffi::OsString::from_vec(bytes).into())
}

#[cfg(target_os = "freebsd")]
pub(crate) fn owner(protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> io::Result<Option<Owner>> {
    let name = match protocol {
        Protocol::Tcp => c"net.inet.tcp.pcblist",
        Protocol::Udp => c"net.inet.udp.pcblist",
    };
    let listed = freebsd(&read(&mut numbers(name)?)?, protocol == Protocol::Tcp);
    let sockets: Vec<Listed> = listed.iter().map(|(socket, _)| *socket).collect();
    let Some(found) = choose(&sockets, protocol, local, remote) else {
        return Ok(None);
    };
    let socket = listed.iter().find(|(socket, _)| *socket == found).map_or(0, |(_, address)| *address);
    let pid = freebsd_process(&read(&mut numbers(c"kern.file")?)?, socket);
    let path = pid.and_then(|pid| path(&mut [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PATHNAME, pid as libc::c_int]));
    Ok(Some(Owner { pid, uid: Some(found.uid), path }))
}

#[cfg(target_os = "netbsd")]
pub(crate) fn owner(protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> io::Result<Option<Owner>> {
    /// The list of open files of every process, and the path of a process's program.
    const KERN_FILE2: libc::c_int = 77;
    const KERN_FILE_BYPID: libc::c_int = 2;
    const KERN_PROC_ARGS: libc::c_int = 48;
    const KERN_PROC_PATHNAME: libc::c_int = 5;
    // Each family has a list of its own; an IPv4 connection of an IPv6 socket is in the
    // list of IPv6.
    let names: &[&std::ffi::CStr] = match (protocol, local.is_ipv4()) {
        (Protocol::Tcp, true) => &[c"net.inet.tcp.pcblist", c"net.inet6.tcp6.pcblist"],
        (Protocol::Tcp, false) => &[c"net.inet6.tcp6.pcblist"],
        (Protocol::Udp, true) => &[c"net.inet.udp.pcblist", c"net.inet6.udp6.pcblist"],
        (Protocol::Udp, false) => &[c"net.inet6.udp6.pcblist"],
    };
    let mut listed = Vec::new();
    for name in names {
        let mut name = numbers(name)?;
        // Every socket, in records of this size, as many as there are.
        name.extend([0, 0, 640, libc::c_int::MAX]);
        listed.extend(netbsd(&read(&mut name)?));
    }
    let sockets: Vec<Listed> = listed.iter().map(|(socket, _)| *socket).collect();
    let Some(found) = choose(&sockets, protocol, local, remote) else {
        return Ok(None);
    };
    let socket = listed.iter().find(|(socket, _)| *socket == found).map_or(0, |(_, address)| *address);
    let files = read(&mut [libc::CTL_KERN, KERN_FILE2, KERN_FILE_BYPID, 0, 120, libc::c_int::MAX])?;
    let process = netbsd_process(&files, socket);
    let path = process.and_then(|(pid, _)| path(&mut [libc::CTL_KERN, KERN_PROC_ARGS, pid as libc::c_int, KERN_PROC_PATHNAME]));
    Ok(Some(Owner { pid: process.map(|(pid, _)| pid), uid: process.map(|(_, uid)| uid), path }))
}

/// OpenBSD tells which program a process runs to nobody.
#[cfg(target_os = "openbsd")]
pub(crate) fn owner(protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> io::Result<Option<Owner>> {
    /// The list of open files, asked for by process: of every process.
    const KERN_FILE: libc::c_int = 73;
    const KERN_FILE_BYPID: libc::c_int = 2;
    let size = size_of::<libc::kinfo_file>();
    let files = read(&mut [libc::CTL_KERN, KERN_FILE, KERN_FILE_BYPID, -1, size as libc::c_int, libc::c_int::MAX])?;
    Ok(choose(&openbsd(&files, size, protocol), protocol, local, remote).map(|found| Owner { pid: Some(found.pid), uid: Some(found.uid), path: None }))
}
