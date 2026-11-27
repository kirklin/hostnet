//! The owner of a socket: the tables of connections and of UDP endpoints name the process,
//! and the process tells its program and its user.

use std::ffi::c_void;
use std::io::{Error, ErrorKind, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, LocalFree};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};

use super::ip::check;
use crate::owner::{Owner, Protocol};

pub(crate) fn owner(protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> Result<Option<Owner>> {
    if local.is_ipv4() != remote.is_ipv4() {
        return Err(Error::new(ErrorKind::InvalidInput, "the two addresses of a socket are of one family"));
    }
    let pid = match protocol {
        Protocol::Tcp => connection(local, remote)?,
        Protocol::Udp => endpoint(local)?,
    };
    Ok(pid.map(process))
}

/// A table of the IP Helper API as the words it is made of: the number of its rows, then the
/// rows.
fn table(read: impl Fn(*mut c_void, *mut u32) -> u32) -> Result<Vec<u32>> {
    let mut words: Vec<u32> = vec![0; 4096];
    loop {
        let mut size = (words.len() * 4) as u32;
        // The table grows between two calls when sockets are opened: the call says how much
        // room it needs now, and is made again.
        match read(words.as_mut_ptr().cast(), &mut size) {
            0 => return Ok(words),
            ERROR_INSUFFICIENT_BUFFER => words.resize((size as usize).div_ceil(4) + 1024, 0),
            code => return check(code).map(|()| Vec::new()),
        }
    }
}

/// The rows of a table read by [`table`].
///
/// # Safety
///
/// `T` is the row type of the table that `words` holds.
unsafe fn rows_of<T>(words: &[u32]) -> &[T] {
    let count = (words[0] as usize).min((words.len() - 1) * 4 / size_of::<T>());
    // SAFETY: the rows follow the count, each made of words, and `count` of them fit.
    unsafe { std::slice::from_raw_parts(words.as_ptr().add(1).cast(), count) }
}

/// The port in a field that holds it in network order in its low half.
fn port(field: u32) -> u16 {
    u16::from_be(field as u16)
}

/// The process of the connection between `local` and `remote`, open or being opened.
fn connection(local: SocketAddr, remote: SocketAddr) -> Result<Option<u32>> {
    let live = |state: u32| state == MIB_TCP_STATE_ESTAB as u32 || state == MIB_TCP_STATE_SYN_SENT as u32;
    match (local.ip(), remote.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            // SAFETY: the buffer is writable for the size the call is given.
            let words = table(|buffer, size| unsafe { GetExtendedTcpTable(buffer, size, 0, u32::from(AF_INET), TCP_TABLE_OWNER_PID_CONNECTIONS, 0) })?;
            // SAFETY: the table of this class and family has rows of this type.
            let rows = unsafe { rows_of::<MIB_TCPROW_OWNER_PID>(&words) };
            Ok(rows
                .iter()
                .find(|row| {
                    live(row.dwState)
                        && Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()) == from
                        && Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()) == to
                        && port(row.dwLocalPort) == local.port()
                        && port(row.dwRemotePort) == remote.port()
                })
                .map(|row| row.dwOwningPid))
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            // SAFETY: as above.
            let words = table(|buffer, size| unsafe { GetExtendedTcpTable(buffer, size, 0, u32::from(AF_INET6), TCP_TABLE_OWNER_PID_CONNECTIONS, 0) })?;
            // SAFETY: as above.
            let rows = unsafe { rows_of::<MIB_TCP6ROW_OWNER_PID>(&words) };
            Ok(rows
                .iter()
                .find(|row| {
                    live(row.dwState)
                        && Ipv6Addr::from(row.ucLocalAddr) == from
                        && Ipv6Addr::from(row.ucRemoteAddr) == to
                        && port(row.dwLocalPort) == local.port()
                        && port(row.dwRemotePort) == remote.port()
                })
                .map(|row| row.dwOwningPid))
        }
        _ => unreachable!("both addresses are of one family"),
    }
}

/// The process of the UDP socket with the address `local`. The table names no peers. A socket
/// that was not bound to an address has the address of all zeros, and an IPv6 socket that
/// carries IPv4 too is in the IPv6 table alone.
fn endpoint(local: SocketAddr) -> Result<Option<u32>> {
    let v6 = || -> Result<Vec<u32>> {
        // SAFETY: the buffer is writable for the size the call is given.
        table(|buffer, size| unsafe { GetExtendedUdpTable(buffer, size, 0, u32::from(AF_INET6), UDP_TABLE_OWNER_PID, 0) })
    };
    match local.ip() {
        IpAddr::V4(ip) => {
            // SAFETY: as above.
            let words = table(|buffer, size| unsafe { GetExtendedUdpTable(buffer, size, 0, u32::from(AF_INET), UDP_TABLE_OWNER_PID, 0) })?;
            // SAFETY: the table of this class and family has rows of this type.
            let rows = unsafe { rows_of::<MIB_UDPROW_OWNER_PID>(&words) };
            let of = |wanted: Ipv4Addr| rows.iter().find(|row| port(row.dwLocalPort) == local.port() && Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()) == wanted);
            if let Some(row) = of(ip).or_else(|| of(Ipv4Addr::UNSPECIFIED)) {
                return Ok(Some(row.dwOwningPid));
            }
            let words = v6()?;
            // SAFETY: as above.
            let shared = unsafe { rows_of::<MIB_UDP6ROW_OWNER_PID>(&words) };
            Ok(shared.iter().find(|row| port(row.dwLocalPort) == local.port() && row.ucLocalAddr == [0; 16]).map(|row| row.dwOwningPid))
        }
        IpAddr::V6(ip) => {
            let words = v6()?;
            // SAFETY: as above.
            let rows = unsafe { rows_of::<MIB_UDP6ROW_OWNER_PID>(&words) };
            let of = |wanted: Ipv6Addr| rows.iter().find(|row| port(row.dwLocalPort) == local.port() && Ipv6Addr::from(row.ucLocalAddr) == wanted);
            Ok(of(ip).or_else(|| of(Ipv6Addr::UNSPECIFIED)).map(|row| row.dwOwningPid))
        }
    }
}

/// A handle that is closed when it goes.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// What the process tells about itself. The system's own processes and those of other users
/// tell nothing to a caller without the privilege to ask.
fn process(pid: u32) -> Owner {
    let mut owner = Owner { pid: Some(pid), sid: None, path: None };
    // SAFETY: plain call; the handle is owned right away.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return owner;
    }
    let process = Handle(process);
    let mut path = vec![0u16; 32_768];
    let mut length = path.len() as u32;
    // SAFETY: `path` is writable for `length` units.
    if unsafe { QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut length) } != 0 {
        owner.path = Some(PathBuf::from(String::from_utf16_lossy(&path[..length as usize])));
    }
    owner.sid = user(&process);
    owner
}

/// The user of a process, as the text of its security identifier.
fn user(process: &Handle) -> Option<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `token` is writable.
    if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let token = Handle(token);
    let mut needed = 0u32;
    // SAFETY: a call without a buffer, which says how large one has to be.
    unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    // The buffer holds a structure with pointers in it, and is aligned for them.
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    // SAFETY: the buffer is writable for `needed` bytes.
    if unsafe { GetTokenInformation(token.0, TokenUser, buffer.as_mut_ptr().cast(), needed, &mut needed) } == 0 {
        return None;
    }
    // SAFETY: the call filled the buffer with a `TOKEN_USER`.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` points into the buffer, and `text` is writable.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return None;
    }
    // SAFETY: the call made a NUL-terminated string, which is freed below.
    let length = (0..).take_while(|at| unsafe { *text.add(*at) } != 0).count();
    // SAFETY: the string holds `length` units.
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    // SAFETY: the string was allocated by the call above.
    unsafe { LocalFree(text.cast()) };
    Some(sid)
}
