//! What the calls of the IP Helper API share: results, addresses, the tables the system hands
//! out, and interfaces by their LUID.

use std::io::{Error, ErrorKind, Result};
use std::mem::zeroed;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, WIN32_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{ConvertInterfaceIndexToLuid, FreeMibTable};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};

/// The result of a call that reports a Windows error code. The codes the IP Helper API has
/// for a thing that is missing and for one that is there already become the kinds of error
/// every system reports for them.
pub(super) fn check(code: WIN32_ERROR) -> Result<()> {
    match code {
        0 => Ok(()),
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Err(Error::new(ErrorKind::NotFound, Error::from_raw_os_error(code as i32))),
        ERROR_OBJECT_ALREADY_EXISTS => Err(Error::new(ErrorKind::AlreadyExists, Error::from_raw_os_error(code as i32))),
        ERROR_ACCESS_DENIED => Err(Error::new(ErrorKind::PermissionDenied, Error::from_raw_os_error(code as i32))),
        _ => Err(Error::from_raw_os_error(code as i32)),
    }
}

pub(super) fn to_sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    // SAFETY: plain old data.
    let mut address: SOCKADDR_INET = unsafe { zeroed() };
    match ip {
        IpAddr::V4(ip) => {
            address.Ipv4.sin_family = AF_INET;
            address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            address.Ipv6.sin6_family = AF_INET6;
            address.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    address
}

pub(super) fn from_sockaddr(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: the family says which member is set.
    unsafe {
        match address.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

/// The address of all zeros of the family of `ip`.
pub(super) fn unspecified(ip: &IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

/// The rows of a table the system allocated, copied out; the table is freed.
///
/// # Safety
///
/// `table` came from a call that hands out a MIB table, `rows` points to its first row and
/// `count` is how many it has.
pub(super) unsafe fn rows<T: Copy>(table: *const core::ffi::c_void, rows: *const T, count: u32) -> Vec<T> {
    // SAFETY: the caller says the table holds `count` rows.
    let copied = unsafe { std::slice::from_raw_parts(rows, count as usize) }.to_vec();
    // SAFETY: the table came from the IP Helper API and is not used again.
    unsafe { FreeMibTable(table) };
    copied
}

/// The LUID of the interface with this index.
pub(super) fn luid(index: u32) -> Result<NET_LUID_LH> {
    // SAFETY: plain old data.
    let mut luid: NET_LUID_LH = unsafe { zeroed() };
    // SAFETY: `luid` is writable.
    check(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) })
        .map_err(|error| Error::new(ErrorKind::NotFound, format!("the host has no interface with the index {index}: {error}")))?;
    Ok(luid)
}

/// A string as Windows takes it: UTF-16 with a NUL at its end.
pub(super) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The text in a buffer of UTF-16 up to its NUL.
pub(super) fn text(units: &[u16]) -> String {
    let length = units.iter().position(|unit| *unit == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..length])
}
