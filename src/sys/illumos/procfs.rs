//! What illumos tells of a process in the files under `/proc`: who it is, and what each of
//! its open files is. Everything here reads bytes that were read elsewhere.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The part of a file's mode that says what the file is, and what it is for a socket.
const S_IFMT: u32 = 0xf000;
const S_IFSOCK: u32 = 0xc000;

/// Where the records begin that follow the fixed part of what is told of an open file, and
/// the kind of the record that holds the address of a socket.
const MISC: usize = 196;
const PR_SOCKETNAME: u32 = 1;

/// The families of socket addresses.
const AF_INET: u16 = 2;
const AF_INET6: u16 = 26;

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..at + 4).and_then(|bytes| bytes.first_chunk::<4>()).map(|bytes| u32::from_ne_bytes(*bytes))
}

/// An open file of a process that is a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OpenSocket {
    /// The number of the socket's node, which the system's tables of connections have too.
    pub node: u64,
    /// The address the socket has, if it is one of IPv4 or IPv6.
    pub local: Option<SocketAddr>,
}

/// What a file of `/proc/<pid>/fdinfo` tells, if the open file it is about is a socket.
pub(crate) fn socket(bytes: &[u8]) -> Option<OpenSocket> {
    if u32_at(bytes, 4)? & S_IFMT != S_IFSOCK {
        return None;
    }
    let node = bytes.get(8..16).and_then(|bytes| bytes.first_chunk::<8>()).map(|bytes| u64::from_ne_bytes(*bytes))?;
    // Each record says how long it is, itself included, and of which kind; one of no length
    // ends them.
    let mut local = None;
    let mut at = MISC;
    while let (Some(size), Some(kind)) = (u32_at(bytes, at), u32_at(bytes, at + 4)) {
        let size = size as usize;
        if size < 8 {
            break;
        }
        if kind == PR_SOCKETNAME {
            local = bytes.get(at + 8..at + size).and_then(address);
        }
        at += size;
    }
    Some(OpenSocket { node, local })
}

/// The address in a socket address of IPv4 or IPv6.
fn address(bytes: &[u8]) -> Option<SocketAddr> {
    let family = bytes.first_chunk::<2>().map(|family| u16::from_ne_bytes(*family))?;
    let port = bytes.get(2..4).and_then(|port| port.first_chunk::<2>()).map(|port| u16::from_be_bytes(*port))?;
    match family {
        AF_INET => Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*bytes.get(4..8)?.first_chunk::<4>()?)), port)),
        AF_INET6 => Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(*bytes.get(8..24)?.first_chunk::<16>()?)), port)),
        _ => None,
    }
}

/// The user a process runs as, from its file `/proc/<pid>/psinfo`.
pub(crate) fn user(bytes: &[u8]) -> Option<u32> {
    u32_at(bytes, 28)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u32, data: &[u8]) -> Vec<u8> {
        let size = (8 + data.len()).next_multiple_of(4);
        let mut bytes = vec![0u8; size];
        bytes[..4].copy_from_slice(&(size as u32).to_ne_bytes());
        bytes[4..8].copy_from_slice(&kind.to_ne_bytes());
        bytes[8..8 + data.len()].copy_from_slice(data);
        bytes
    }

    fn file(mode: u32, node: u64, records: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0u8; MISC];
        bytes[4..8].copy_from_slice(&mode.to_ne_bytes());
        bytes[8..16].copy_from_slice(&node.to_ne_bytes());
        bytes.extend(records.concat());
        bytes.extend([0u8; 8]);
        bytes
    }

    #[test]
    fn a_socket_is_told_with_its_node_and_its_address() {
        let mut v4 = vec![0u8; 16];
        v4[..2].copy_from_slice(&AF_INET.to_ne_bytes());
        v4[2..4].copy_from_slice(&8080u16.to_be_bytes());
        v4[4..8].copy_from_slice(&[192, 0, 2, 7]);
        let mut v6 = vec![0u8; 32];
        v6[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        v6[2..4].copy_from_slice(&53u16.to_be_bytes());
        v6[23] = 1;
        for (name, told) in [(v4, "192.0.2.7:8080"), (v6, "[::1]:53")] {
            let bytes = file(S_IFSOCK | 0o666, 4711, &[record(0, b"/dev/null\0"), record(PR_SOCKETNAME, &name), record(9, &[2, 0, 0, 0])]);
            assert_eq!(socket(&bytes), Some(OpenSocket { node: 4711, local: Some(told.parse().unwrap()) }));
        }
        // A socket of another family, and one the system tells no address of.
        let unix = file(S_IFSOCK, 12, &[record(PR_SOCKETNAME, &[1, 0, b'/', b'x', 0])]);
        assert_eq!(socket(&unix), Some(OpenSocket { node: 12, local: None }));
        assert_eq!(socket(&file(S_IFSOCK, 13, &[])), Some(OpenSocket { node: 13, local: None }));
    }

    #[test]
    fn a_file_that_is_no_socket_is_none() {
        assert_eq!(socket(&file(0x8000 | 0o644, 5, &[record(0, b"/etc/passwd\0")])), None);
        assert_eq!(socket(&[]), None);
        assert_eq!(socket(&[0; 7]), None);
    }

    #[test]
    fn records_that_do_not_hold_together_end_the_reading() {
        let mut bytes = file(S_IFSOCK, 9, &[]);
        // A record that says it is shorter than its own beginning, and one cut short.
        bytes.truncate(MISC);
        bytes.extend([4, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(socket(&bytes), Some(OpenSocket { node: 9, local: None }));
        bytes.truncate(MISC);
        bytes.extend(64u32.to_ne_bytes());
        bytes.extend(PR_SOCKETNAME.to_ne_bytes());
        bytes.extend([2, 0]);
        assert_eq!(socket(&bytes), Some(OpenSocket { node: 9, local: None }));
    }

    #[test]
    fn the_user_of_a_process_is_read() {
        let mut bytes = vec![0u8; 416];
        bytes[24..28].copy_from_slice(&1000u32.to_ne_bytes());
        bytes[28..32].copy_from_slice(&0u32.to_ne_bytes());
        assert_eq!(user(&bytes), Some(0));
        assert_eq!(user(&bytes[..30]), None);
    }
}
