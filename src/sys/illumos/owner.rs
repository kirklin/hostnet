//! The owner of a socket: the tables of TCP and UDP name the process that made a socket or
//! was the last to connect it, and the node of the socket, which the files under `/proc`
//! tell for every socket a process has open.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use super::{mib, procfs, stream};
use crate::owner::{Owner, Protocol};

/// Whether the process has the socket with this node open.
fn holds(process: u32, node: u64, local: SocketAddr) -> bool {
    // A process that ended, or one of another user that this one may not look into.
    let Ok(files) = fs::read_dir(format!("/proc/{process}/fd")) else {
        return false;
    };
    files.filter_map(Result::ok).any(|file| {
        let told = file.file_name().to_str().and_then(|number| fs::read(format!("/proc/{process}/fdinfo/{number}")).ok());
        // The node tells the socket; its address, where the system tells it, is checked too.
        told.and_then(|told| procfs::socket(&told)).is_some_and(|open| open.node == node && open.local.is_none_or(|address| address.port() == local.port()))
    })
}

/// The process that holds the socket: the one the tables name, unless the socket was handed
/// on to another since, which every process is then looked into for.
fn holder(socket: &mib::Socket, local: SocketAddr) -> io::Result<Option<u32>> {
    let named = Some(socket.process).filter(|process| *process != 0);
    let Some(node) = socket.node else {
        return Ok(named);
    };
    if let Some(process) = named
        && holds(process, node, local)
    {
        return Ok(named);
    }
    for entry in fs::read_dir("/proc")? {
        if let Some(process) = entry?.file_name().to_str().and_then(|name| name.parse::<u32>().ok())
            && Some(process) != named
            && holds(process, node, local)
        {
            return Ok(Some(process));
        }
    }
    Ok(None)
}

pub(crate) fn owner(protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> io::Result<Option<Owner>> {
    let level = match protocol {
        Protocol::Tcp => mib::MIB2_TCP,
        Protocol::Udp => mib::MIB2_UDP,
    };
    let Some(socket) = mib::socket(&stream::tables(level)?, protocol, local, remote)? else {
        return Ok(None);
    };
    let pid = holder(&socket, local)?;
    let uid = pid.and_then(|pid| fs::read(format!("/proc/{pid}/psinfo")).ok()).and_then(|told| procfs::user(&told));
    let path: Option<PathBuf> = pid.and_then(|pid| fs::read_link(format!("/proc/{pid}/path/a.out")).ok());
    Ok(Some(Owner { pid, uid, path }))
}
