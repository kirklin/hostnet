//! The owner of a socket: the kernel's socket diagnostics name the socket's user and inode,
//! and `/proc` tells which process has a descriptor for that inode.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Mutex;

use netlink_packet_core::{NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload};
use netlink_packet_sock_diag::inet::{ExtensionFlags, InetRequest, SocketId, StateFlags};
use netlink_packet_sock_diag::{AF_INET, AF_INET6, IPPROTO_TCP, IPPROTO_UDP, SockDiagMessage};
use netlink_sys::protocols::NETLINK_SOCK_DIAG;
use netlink_sys::{Socket, SocketAddr as NetlinkAddr};

use crate::owner::{Owner, Protocol};

/// The cookie of a request that names a socket by its addresses alone.
const NO_COOKIE: [u8; 8] = [0xff; 8];

/// The socket the questions go through, kept between questions.
static DIAGNOSTICS: Mutex<Option<Socket>> = Mutex::new(None);

pub(crate) fn owner(protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> io::Result<Option<Owner>> {
    let Some((uid, inode)) = socket(protocol, local, remote)? else {
        return Ok(None);
    };
    let pid = process(uid, inode);
    let path = pid.and_then(|pid| fs::read_link(format!("/proc/{pid}/exe")).ok());
    Ok(Some(Owner { pid, uid: Some(uid), path }))
}

/// The user and the inode of the socket, if the kernel has it.
fn socket(protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> io::Result<Option<(u32, u32)>> {
    if local.is_ipv4() != remote.is_ipv4() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the two addresses of a socket are of one family"));
    }
    // The kernel finds a TCP socket as the socket itself sees its ends, and a UDP socket as
    // the socket that would receive a datagram from the source to the destination.
    let (source, destination) = match protocol {
        Protocol::Tcp => (local, remote),
        Protocol::Udp => (remote, local),
    };
    let request = InetRequest {
        family: if local.is_ipv4() { AF_INET } else { AF_INET6 },
        protocol: match protocol {
            Protocol::Tcp => IPPROTO_TCP,
            Protocol::Udp => IPPROTO_UDP,
        },
        extensions: ExtensionFlags::empty(),
        states: StateFlags::all(),
        socket_id: SocketId {
            source_port: source.port(),
            destination_port: destination.port(),
            source_address: source.ip(),
            destination_address: destination.ip(),
            interface_id: scope(local).max(scope(remote)),
            cookie: NO_COOKIE,
        },
    };
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST;
    let mut message = NetlinkMessage::new(header, NetlinkPayload::from(SockDiagMessage::InetRequest(request)));
    message.finalize();
    let mut bytes = vec![0; message.buffer_len()];
    message.serialize(&mut bytes);

    let mut kept = DIAGNOSTICS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let diagnostics = match kept.take() {
        Some(diagnostics) => diagnostics,
        None => {
            let mut diagnostics = Socket::new(NETLINK_SOCK_DIAG)?;
            diagnostics.bind_auto()?;
            diagnostics.connect(&NetlinkAddr::new(0, 0))?;
            diagnostics
        }
    };
    diagnostics.send(&bytes, 0)?;
    let mut buffer = vec![0u8; 8 * 1024];
    let size = diagnostics.recv(&mut &mut buffer[..], 0)?;
    // The socket is kept only after an exchange that left nothing behind in it.
    *kept = Some(diagnostics);
    let reply = NetlinkMessage::<SockDiagMessage>::deserialize(&buffer[..size]).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    match reply.payload {
        // Where no connection has these two ends, the kernel answers with the socket that
        // listens on the local port, which has no peer.
        NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(response))
            if protocol == Protocol::Tcp && response.header.socket_id.destination_port != remote.port() =>
        {
            Ok(None)
        }
        // A connection that was closed and waits out its time, and one that has not been
        // accepted yet, are no socket of any process: the kernel names the inode 0 for them,
        // and the user 0.
        NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(response)) if response.header.inode == 0 => Ok(None),
        NetlinkPayload::InnerMessage(SockDiagMessage::InetResponse(response)) => Ok(Some((response.header.uid, response.header.inode))),
        NetlinkPayload::Error(error) => match error.to_io() {
            // What the kernel answers when it has no such socket.
            missing if missing.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            other => Err(other),
        },
        _ => Err(io::Error::other("the kernel answered a question about a socket with something else")),
    }
}

/// The interface a link-local IPv6 address is on, or 0.
fn scope(address: SocketAddr) -> u32 {
    match address {
        SocketAddr::V6(address) => address.scope_id(),
        SocketAddr::V4(_) => 0,
    }
}

/// A process that has a descriptor for the socket with this inode. The socket is of the user
/// that made it, and most often the process that has it runs as that user: those processes
/// are looked at first. A process that made it and became another user since, or that was
/// handed it by a process of another user, runs as someone else.
fn process(uid: u32, inode: u32) -> Option<u32> {
    let socket = PathBuf::from(format!("socket:[{inode}]"));
    // A process that ended meanwhile, or one whose descriptors this one may not see, has
    // nothing to read.
    let has = |pid: u32| {
        fs::read_dir(format!("/proc/{pid}/fd")).is_ok_and(|descriptors| descriptors.flatten().any(|descriptor| fs::read_link(descriptor.path()).is_ok_and(|target| target == socket)))
    };
    let mut others = Vec::new();
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        if !entry.metadata().is_ok_and(|metadata| metadata.uid() == uid) {
            others.push(pid);
        } else if has(pid) {
            return Some(pid);
        }
    }
    others.into_iter().find(|pid| has(*pid))
}
