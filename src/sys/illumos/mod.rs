//! illumos. Its interfaces are listed and changed through requests about logical interfaces,
//! its routes are changed and told of through a routing socket and listed, with its
//! connections, through a stream to the IP driver.

pub(crate) mod logical;
pub(crate) mod mib;
pub(crate) mod procfs;

#[cfg(target_os = "illumos")]
pub(crate) mod bound;
#[cfg(target_os = "illumos")]
pub(crate) mod links;
#[cfg(target_os = "illumos")]
pub(crate) mod owner;
#[cfg(target_os = "illumos")]
pub(crate) mod resolvers;
#[cfg(target_os = "illumos")]
pub(crate) mod routes;
#[cfg(target_os = "illumos")]
pub(crate) mod socket;
#[cfg(target_os = "illumos")]
mod stream;
#[cfg(target_os = "illumos")]
mod sys;

#[cfg(target_os = "illumos")]
pub(crate) use here::*;

#[cfg(target_os = "illumos")]
mod here {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::atomic::{AtomicI32, Ordering};

    use crate::sys::rtsock::layout::{ILLUMOS, Layout};

    /// The layout of the messages of the routing socket.
    pub(crate) const LAYOUT: Layout = ILLUMOS;

    /// The messages about addresses that the layout has no place for: an address that was
    /// taken off an interface.
    const RTM_FREEADDR: u8 = 0x10;
    /// The messages about routes: one that was added, removed or changed through the routing
    /// socket or in the older way, and one a router redirected.
    const ROUTES: [u8; 6] = [0x1, 0x2, 0x3, 0x6, 0x9, 0xa];
    /// The messages about interfaces and their addresses.
    const LINKS: [u8; 5] = [0xc, 0xd, 0xe, 0xf, RTM_FREEADDR];

    /// A socket of `family` that no `exec` inherits.
    pub(crate) fn socket(family: libc::c_int, kind: libc::c_int) -> io::Result<OwnedFd> {
        // SAFETY: plain socket creation; the descriptor is owned right away.
        let fd = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is new and owned by nobody else.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// A routing socket.
    pub(crate) fn routing_socket() -> io::Result<OwnedFd> {
        socket(libc::AF_ROUTE, libc::SOCK_RAW)
    }

    /// The numbers that tell the answers to this process's questions apart.
    static SEQUENCE: AtomicI32 = AtomicI32::new(1);

    pub(crate) fn sequence() -> i32 {
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    }

    /// A routing socket that waits for nothing, to learn that something changed.
    pub(crate) struct Events {
        socket: OwnedFd,
    }

    impl Events {
        pub fn new() -> io::Result<Events> {
            let socket = routing_socket()?;
            // SAFETY: plain flag change on an open descriptor.
            if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Events { socket })
        }

        pub fn fd(&self) -> RawFd {
            self.socket.as_raw_fd()
        }

        /// Reads every message that has arrived and tells whether one was about an interface,
        /// an address or a route. Each read takes one message. What a message says is not
        /// read: one about a route is what a program asked for, written as the program wrote
        /// it, and the system removes the routes of an interface that goes without a
        /// message for each.
        pub fn drain(&mut self) -> io::Result<bool> {
            let mut changed = false;
            let mut buffer = [0u8; 2048];
            loop {
                // SAFETY: `buffer` is writable for its length.
                let size = unsafe { libc::read(self.socket.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
                if size < 0 {
                    let error = io::Error::last_os_error();
                    match error.kind() {
                        io::ErrorKind::WouldBlock => return Ok(changed),
                        io::ErrorKind::Interrupted => continue,
                        // The socket's queue was full, and messages were dropped.
                        _ if error.raw_os_error() == Some(libc::ENOBUFS) => {
                            changed = true;
                            continue;
                        }
                        _ => return Err(error),
                    }
                }
                let message = &buffer[..size as usize];
                let (Some(version), Some(kind)) = (message.get(2), message.get(3)) else {
                    continue;
                };
                // A message about a route that carries an error is a request that failed.
                let failed = ROUTES.contains(kind) && message.get(LAYOUT.route.errno..LAYOUT.route.errno + 4).is_none_or(|errno| errno != [0; 4]);
                changed |= *version == LAYOUT.version && (LINKS.contains(kind) || (ROUTES.contains(kind) && !failed));
            }
        }
    }
}
