//! Socket options on Windows.

use std::io;
use std::mem::zeroed;
use std::os::windows::io::{AsRawSocket, AsSocket};
use std::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP, IPV6_UNICAST_IF, SO_PROTOCOL_INFOW, SOCKET, SOL_SOCKET, TCP_FASTOPEN,
    WSAPROTOCOL_INFOW, getsockopt, setsockopt,
};

use crate::Family;

fn raw(socket: &impl AsSocket) -> SOCKET {
    socket.as_socket().as_raw_socket() as SOCKET
}

fn set(socket: &impl AsSocket, level: i32, option: i32, value: u32) -> io::Result<()> {
    // SAFETY: the value is readable for its four bytes.
    let set = unsafe { setsockopt(raw(socket), level, option, (&raw const value).cast(), 4) };
    if set == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

pub(crate) fn family(socket: &impl AsSocket) -> io::Result<Family> {
    // SAFETY: plain old data, filled in by the call.
    let mut info: WSAPROTOCOL_INFOW = unsafe { zeroed() };
    let mut length = size_of::<WSAPROTOCOL_INFOW>() as i32;
    // SAFETY: `info` is writable for `length` bytes.
    if unsafe { getsockopt(raw(socket), SOL_SOCKET, SO_PROTOCOL_INFOW, (&raw mut info).cast(), &mut length) } != 0 {
        return Err(io::Error::last_os_error());
    }
    match info.iAddressFamily as u16 {
        AF_INET => Ok(Family::V4),
        AF_INET6 => Ok(Family::V6),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "a socket of neither IPv4 nor IPv6")),
    }
}

/// The option of IPv4 takes the index as an address would be written, in network order; the
/// option of IPv6 takes it as a number.
pub(crate) fn bind_link(socket: &impl AsSocket, index: u32) -> io::Result<()> {
    match family(socket)? {
        Family::V4 => set(socket, IPPROTO_IP, IP_UNICAST_IF, index.to_be()),
        Family::V6 => {
            set(socket, IPPROTO_IPV6, IPV6_UNICAST_IF, index)?;
            // A socket of IPv6 that carries IPv4 too sends those packets by the other option.
            if !SockRef::from(socket).only_v6()? {
                set(socket, IPPROTO_IP, IP_UNICAST_IF, index.to_be())?;
            }
            Ok(())
        }
    }
}

pub(crate) fn bound_link(socket: &impl AsSocket) -> io::Result<u32> {
    let (level, option) = match family(socket)? {
        Family::V4 => (IPPROTO_IP, IP_UNICAST_IF),
        Family::V6 => (IPPROTO_IPV6, IPV6_UNICAST_IF),
    };
    let mut index = 0u32;
    let mut length = 4i32;
    // SAFETY: `index` is writable for `length` bytes.
    if unsafe { getsockopt(raw(socket), level, option, (&raw mut index).cast(), &mut length) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // The option of IPv4 too gives the index back as a number.
    Ok(index)
}

/// Windows marks the packets of a flow. A socket joins a flow of its own, and the flows are
/// kept with one handle for the whole program, which goes with the program; a flow goes with
/// its socket.
pub(crate) fn set_dscp(socket: &impl AsSocket, dscp: u8) -> io::Result<()> {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, OnceLock};

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::QoS::{
        QOS_NON_ADAPTIVE_FLOW, QOS_VERSION, QOSAddSocketToFlow, QOSCreateHandle, QOSSetFlow, QOSSetOutgoingDSCPValue, QOSTrafficTypeBestEffort,
    };

    static FLOWS: OnceLock<usize> = OnceLock::new();
    /// The flow each socket joined, by the number of the socket.
    static JOINED: Mutex<BTreeMap<usize, u32>> = Mutex::new(BTreeMap::new());

    // A flow marks the packets of IPv4 alone. Those of IPv6 are marked by an option of the
    // socket for their field, which the flows leave as it is, and which a Windows before
    // Windows 11 25H2 does not have, as Windows Server 2022 and 2025 do not.
    if family(socket)? == Family::V6 {
        match set(socket, IPPROTO_IPV6, windows_sys::Win32::Networking::WinSock::IPV6_TCLASS, u32::from(dscp) << 2) {
            Err(error) if matches!(error.raw_os_error(), Some(10042 | 10022)) => {
                return Err(io::Error::new(io::ErrorKind::Unsupported, "this Windows marks no packets of IPv6"));
            }
            Err(error) => return Err(error),
            Ok(()) => {}
        }
    }

    let flows = match FLOWS.get() {
        Some(flows) => *flows,
        None => {
            let version = QOS_VERSION { MajorVersion: 1, MinorVersion: 0 };
            let mut handle: HANDLE = std::ptr::null_mut();
            // SAFETY: the version is readable and the handle writable.
            if unsafe { QOSCreateHandle(&version, &mut handle) } == 0 {
                return Err(io::Error::last_os_error());
            }
            *FLOWS.get_or_init(|| handle as usize)
        }
    } as HANDLE;
    let value = u32::from(dscp);
    // SAFETY: the value is readable for its four bytes, and the call does not outlast it.
    let mark = |flow: u32| unsafe { QOSSetFlow(flows, flow, QOSSetOutgoingDSCPValue, 4, (&raw const value).cast(), 0, std::ptr::null_mut()) } != 0;
    let mut joined = JOINED.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let number = raw(socket) as usize;
    if joined.get(&number).is_some_and(|flow| mark(*flow)) {
        return Ok(());
    }
    // The socket has joined no flow, or its number was that of a socket that is closed, whose
    // flow went with it.
    let mut flow = 0u32;
    // SAFETY: the number of the flow is writable; the socket names its own peer.
    if unsafe { QOSAddSocketToFlow(flows, raw(socket), std::ptr::null(), QOSTrafficTypeBestEffort, QOS_NON_ADAPTIVE_FLOW, &mut flow) } == 0 {
        return Err(io::Error::last_os_error());
    }
    joined.insert(number, flow);
    if mark(flow) { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Windows takes the first data of a connection with the call that connects, which is one
/// of the calls that complete later: this one waits until it has.
pub(crate) fn connect_with(socket: &impl AsSocket, to: std::net::SocketAddr, first: &[u8]) -> io::Result<usize> {
    use windows_sys::Win32::Networking::WinSock::{
        LPFN_CONNECTEX, SIO_GET_EXTENSION_FUNCTION_POINTER, SO_UPDATE_CONNECT_CONTEXT, WSA_IO_PENDING, WSACloseEvent, WSACreateEvent, WSAGetLastError,
        WSAGetOverlappedResult, WSAID_CONNECTEX, WSAIoctl,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    /// What Windows says of a socket that has an address already.
    const WSAEINVAL: i32 = 10022;

    let options = SockRef::from(socket);
    // The call connects only a socket that has an address; one that has none yet gets
    // whichever the system picks.
    let any: std::net::SocketAddr = if to.is_ipv4() { (std::net::Ipv4Addr::UNSPECIFIED, 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
    match options.bind(&any.into()) {
        Err(error) if error.raw_os_error() != Some(WSAEINVAL) => return Err(error),
        _ => {}
    }
    set(socket, IPPROTO_TCP, TCP_FASTOPEN, 1)?;

    // The call is not one of the library of sockets itself: the system hands it out by name.
    let name = WSAID_CONNECTEX;
    let mut connect: LPFN_CONNECTEX = None;
    let mut returned = 0u32;
    // SAFETY: the name is readable and the place for the call writable, each for the size
    // that is given with it.
    let asked = unsafe {
        WSAIoctl(
            raw(socket),
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const name).cast(),
            size_of_val(&name) as u32,
            (&raw mut connect).cast(),
            size_of::<LPFN_CONNECTEX>() as u32,
            &mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    let Some(connect) = connect.filter(|_| asked == 0) else {
        return Err(io::Error::last_os_error());
    };

    // SAFETY: plain creation of an event, which is closed below.
    let event = unsafe { WSACreateEvent() };
    if event == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: plain old data.
    let mut pending: OVERLAPPED = unsafe { zeroed() };
    // The lowest bit of the event keeps the end of the call from whoever else waits for what
    // completes on the socket, as a runtime does.
    pending.hEvent = (event as usize | 1) as _;
    let address = socket2::SockAddr::from(to);
    let mut sent = 0u32;
    // SAFETY: the address and the data are readable for the lengths given, and what the
    // call writes to lives until it has completed, which is waited for below.
    let done = unsafe { connect(raw(socket), address.as_ptr().cast(), address.len(), first.as_ptr().cast(), first.len() as u32, &mut sent, &mut pending) };
    let result = if done != 0 {
        Ok(())
    // SAFETY: the error is the thread's own.
    } else if unsafe { WSAGetLastError() } == WSA_IO_PENDING {
        let mut flags = 0u32;
        // SAFETY: the call waits until the one above has completed, and writes how much
        // was sent.
        match unsafe { WSAGetOverlappedResult(raw(socket), &pending, &mut sent, 1, &mut flags) } {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    } else {
        Err(io::Error::last_os_error())
    };
    // SAFETY: the event is this function's, and nothing waits on it any more.
    unsafe { WSACloseEvent(event) };
    result?;
    // The socket is told that it is connected, as its other calls expect of one.
    // SAFETY: the option takes no value.
    if unsafe { setsockopt(raw(socket), SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, std::ptr::null(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sent as usize)
}

pub(crate) fn keepalive(idle: Duration, interval: Duration, count: u32) -> TcpKeepalive {
    TcpKeepalive::new().with_time(idle).with_interval(interval).with_retries(count)
}

/// Windows has the option on or off, and keeps the queue to itself.
pub(crate) fn set_fast_open(socket: &impl AsSocket, queue: u32) -> io::Result<()> {
    set(socket, IPPROTO_TCP, TCP_FASTOPEN, u32::from(queue > 0))
}
