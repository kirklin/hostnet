//! The process that owns a socket.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use crate::sys;

/// A transport protocol whose sockets have ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// Who a socket belongs to, as far as the system tells.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Owner {
    /// The process that holds the socket; one of them if several do.
    pub pid: Option<u32>,
    /// The user the socket was made by.
    #[cfg(unix)]
    pub uid: Option<u32>,
    /// The user the process runs as, as the text of its security identifier.
    #[cfg(windows)]
    pub sid: Option<String>,
    /// The program the process runs.
    pub path: Option<PathBuf>,
}

/// The owner of the socket of this host that has the address `local` and talks to `remote`,
/// or nothing if the host has no such socket.
///
/// For a connection or a datagram the host itself sends, `local` is where it comes from and
/// `remote` where it goes. A UDP socket that is not connected is found by `local` alone. An
/// IPv4 address may be given as such or mapped into IPv6.
///
/// An application of iOS, and one of Android that is not root, is told nothing by the system
/// itself, and asks the frameworks: see [`set_owner_finder`].
pub fn owner(protocol: Protocol, local: SocketAddr, remote: SocketAddr) -> io::Result<Option<Owner>> {
    let (local, remote) = (plain(local), plain(remote));
    let finder = FINDER.read().unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
    found(sys::owner::owner(protocol, local, remote), || finder.map(|finder| finder(protocol, local, remote)))
}

/// What finds the owner of a socket where the system does not.
type Finder = dyn Fn(Protocol, SocketAddr, SocketAddr) -> io::Result<Option<Owner>> + Send + Sync;

static FINDER: RwLock<Option<Arc<Finder>>> = RwLock::new(None);

/// Gives [`owner`] a way to find the owner of a socket where the system tells a program
/// nothing of the sockets of others, or only through its frameworks: an application of
/// Android asks `ConnectivityManager.getConnectionOwnerUid`, a packet tunnel provider of iOS
/// reads the metadata of the flows it is handed. `finder` is asked whenever the system
/// refuses the question or has no way to answer it; with `None`, nothing is asked again.
pub fn set_owner_finder(finder: Option<impl Fn(Protocol, SocketAddr, SocketAddr) -> io::Result<Option<Owner>> + Send + Sync + 'static>) {
    let finder = finder.map(|finder| Arc::new(finder) as Arc<Finder>);
    *FINDER.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = finder;
}

impl Owner {
    /// An owner of which nothing is known yet, to be filled in by what finds owners in the
    /// system's place.
    pub fn unknown() -> Owner {
        Owner {
            pid: None,
            #[cfg(unix)]
            uid: None,
            #[cfg(windows)]
            sid: None,
            path: None,
        }
    }
}

/// What the system answered, or what `asked` answers in its place where the system refused
/// the question or has no way to answer it.
fn found(told: io::Result<Option<Owner>>, asked: impl FnOnce() -> Option<io::Result<Option<Owner>>>) -> io::Result<Option<Owner>> {
    match told {
        Err(error) if matches!(error.kind(), io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied) => asked().unwrap_or(Err(error)),
        told => told,
    }
}

/// The address with an IPv4 address that was mapped into IPv6 as the IPv4 address it is.
fn plain(address: SocketAddr) -> SocketAddr {
    match address.ip() {
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), address.port()),
            None => address,
        },
        IpAddr::V4(_) => address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(pid: u32) -> Owner {
        let mut owner = Owner::unknown();
        owner.pid = Some(pid);
        owner
    }

    #[test]
    fn what_the_system_tells_stands() {
        let asked = || -> Option<io::Result<Option<Owner>>> { panic!("the system had an answer") };
        assert_eq!(found(Ok(Some(of(7))), asked).unwrap(), Some(of(7)));
        assert_eq!(found(Ok(None), asked).unwrap(), None);
        assert_eq!(found(Err(io::ErrorKind::InvalidData.into()), asked).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn where_the_system_does_not_tell_the_finder_is_asked() {
        for refusal in [io::ErrorKind::Unsupported, io::ErrorKind::PermissionDenied] {
            assert_eq!(found(Err(refusal.into()), || Some(Ok(Some(of(9))))).unwrap(), Some(of(9)));
            assert_eq!(found(Err(refusal.into()), || Some(Ok(None))).unwrap(), None);
            // Without a finder the refusal is the answer.
            assert_eq!(found(Err(refusal.into()), || None).unwrap_err().kind(), refusal);
        }
    }
}
