//! The systems descended from BSD: the Apple systems, FreeBSD, NetBSD and OpenBSD. They list
//! their interfaces and routes through `sysctl` and change and report them through the
//! routing socket, in the same messages.

// The Apple systems bind a socket to an interface, and only test what leads around one.
#[cfg_attr(target_vendor = "apple", allow(dead_code, unused_imports))]
#[cfg(any(target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", test))]
pub(crate) mod bypass;
mod ioctl;
pub(crate) mod links;
pub(crate) mod owner;
#[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "openbsd", test, feature = "fuzzing"))]
pub(crate) mod pf;
#[cfg(not(target_vendor = "apple"))]
pub(crate) mod resolvers;
#[cfg(target_os = "macos")]
#[path = "resolvers_darwin.rs"]
pub(crate) mod resolvers;
pub(crate) mod routes;
pub(crate) mod socket;

/// An application of iOS is told its resolvers by the system's frameworks alone.
#[cfg(all(target_vendor = "apple", not(target_os = "macos")))]
pub(crate) mod resolvers {
    use crate::resolvers::Resolvers;
    use crate::watch::Watcher;

    const FRAMEWORKS: &str = "this system tells an application its resolvers through its frameworks alone";

    pub(crate) fn list() -> std::io::Result<Vec<Resolvers>> {
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, FRAMEWORKS))
    }

    pub(crate) fn watch() -> std::io::Result<Watcher<Resolvers>> {
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, FRAMEWORKS))
    }
}

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicI32, Ordering};

use crate::sys::rtsock::layout::{HERE, Layout};
use crate::sys::rtsock::{self, Message};

/// The layout of the messages of this system.
pub(crate) const LAYOUT: Layout = HERE;

/// The listing of interfaces with their addresses: the one of macOS that counts in 64 bits,
/// and the plain one elsewhere.
#[cfg(target_vendor = "apple")]
const NET_RT_IFLIST: libc::c_int = libc::NET_RT_IFLIST2;
#[cfg(not(target_vendor = "apple"))]
const NET_RT_IFLIST: libc::c_int = libc::NET_RT_IFLIST;

/// The routing tables the system has: the FIBs of FreeBSD, the routing tables of OpenBSD, and
/// the one table of the others.
pub(crate) fn tables() -> io::Result<Vec<u32>> {
    #[cfg(target_os = "freebsd")]
    {
        let mut count: libc::c_int = 0;
        let mut length = size_of::<libc::c_int>();
        // SAFETY: the name ends with a NUL, and the value is writable for `length` bytes.
        if unsafe { libc::sysctlbyname(c"net.fibs".as_ptr(), (&raw mut count).cast(), &mut length, std::ptr::null_mut(), 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((0..count.max(1) as u32).collect())
    }
    #[cfg(target_os = "openbsd")]
    {
        /// The listing that tells of one table, and the highest number a table has.
        const NET_RT_TABLE: libc::c_int = 5;
        const LAST: u32 = 255;
        let mut tables = Vec::new();
        for table in 0..=LAST {
            let mut name = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, NET_RT_TABLE, table as libc::c_int];
            // The table's number and that of the group of interfaces it belongs to.
            let mut told = [0u32; 2];
            let mut length = size_of_val(&told);
            // SAFETY: `told` is writable for `length` bytes.
            match unsafe { libc::sysctl(name.as_mut_ptr(), name.len() as libc::c_uint, told.as_mut_ptr().cast(), &mut length, std::ptr::null_mut(), 0) } {
                0 => tables.push(table),
                _ => match io::Error::last_os_error() {
                    // No such table.
                    error if error.raw_os_error() == Some(libc::ENOENT) => {}
                    error => return Err(error),
                },
            }
        }
        Ok(tables)
    }
    #[cfg(not(any(target_os = "freebsd", target_os = "openbsd")))]
    Ok(vec![0])
}

/// What a listing of the routing tables returns: `what` is the kind of listing and `last`
/// what the kind is asked about. Where a system has several tables, `table` is the one whose
/// routes are listed.
fn listing(what: libc::c_int, last: libc::c_int, table: u32) -> io::Result<Vec<u8>> {
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    let mut name = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, what, last, table as libc::c_int];
    #[cfg(not(any(target_os = "freebsd", target_os = "openbsd")))]
    let mut name = {
        let _ = table;
        [libc::CTL_NET, libc::PF_ROUTE, 0, 0, what, last]
    };
    // The listing of interfaces is of no table, and takes no number of one.
    let name = if what == libc::NET_RT_DUMP { &mut name[..] } else { &mut name[..6] };
    let mut spare = 1024;
    loop {
        let mut needed = 0usize;
        // SAFETY: a call without a buffer, which says how much room the listing needs.
        if unsafe { libc::sysctl(name.as_mut_ptr(), name.len() as libc::c_uint, std::ptr::null_mut(), &mut needed, std::ptr::null_mut(), 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // What is listed may grow between the two calls, and the more room is spared the
        // more often it has grown past what was spared.
        let mut bytes = vec![0u8; needed + needed / 4 + spare];
        let mut length = bytes.len();
        // SAFETY: `bytes` is writable for `length` bytes.
        if unsafe { libc::sysctl(name.as_mut_ptr(), name.len() as libc::c_uint, bytes.as_mut_ptr().cast(), &mut length, std::ptr::null_mut(), 0) } < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOMEM) && spare < 1 << 30 {
                spare *= 2;
                continue;
            }
            return Err(error);
        }
        bytes.truncate(length);
        return Ok(bytes);
    }
}

/// Has a socket of FreeBSD use the routing table `table`: for a routing socket, the table
/// its messages are about.
#[cfg(target_os = "freebsd")]
pub(crate) fn set_fib(socket: RawFd, table: u32) -> io::Result<()> {
    let table = table as libc::c_int;
    // SAFETY: the value is readable for its size.
    match unsafe { libc::setsockopt(socket, libc::SOL_SOCKET, libc::SO_SETFIB, (&raw const table).cast(), size_of::<libc::c_int>() as libc::socklen_t) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// A routing socket.
fn routing_socket() -> io::Result<OwnedFd> {
    // SAFETY: plain socket creation; the descriptor is owned right away.
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is new and owned by nobody else.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: plain flag change on an open descriptor.
    if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

/// The numbers that tell the answers to this process's questions apart.
static SEQUENCE: AtomicI32 = AtomicI32::new(1);

fn sequence() -> i32 {
    SEQUENCE.fetch_add(1, Ordering::Relaxed)
}

/// The socket through which the kernel of the Apple systems tells of its interfaces: one that
/// arrived, one that left, a link that came up or went down. The routing socket of these
/// systems tells of an interface only when its flags or its addresses change.
#[cfg(target_vendor = "apple")]
pub(crate) struct KernelEvents {
    socket: OwnedFd,
}

#[cfg(target_vendor = "apple")]
impl KernelEvents {
    pub fn new() -> io::Result<KernelEvents> {
        /// Which events a socket is to receive: by vendor, class and subclass.
        #[repr(C)]
        struct Filter {
            vendor: u32,
            class: u32,
            subclass: u32,
        }
        /// Apple's own events, of the network, about the data link.
        static FILTER: Filter = Filter { vendor: 1, class: 1, subclass: 2 };
        /// The request that sets the filter: `_IOW('e', 2, struct kev_request)`.
        const SIOCSKEVFILT: libc::c_ulong = 0x8000_0000 | (12 << 16) | ((b'e' as libc::c_ulong) << 8) | 2;

        /// The protocol of the system's own sockets that carries the kernel's events.
        const SYSPROTO_EVENT: libc::c_int = 1;

        // SAFETY: plain socket creation; the descriptor is owned right away.
        let fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_RAW, SYSPROTO_EVENT) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is new and owned by nobody else.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: the request reads a filter, which `FILTER` is; the others change flags of
        // an open descriptor.
        let set = unsafe {
            libc::ioctl(socket.as_raw_fd(), SIOCSKEVFILT, &raw const FILTER) == 0
                && libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) == 0
                && libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) == 0
        };
        if !set {
            return Err(io::Error::last_os_error());
        }
        Ok(KernelEvents { socket })
    }

    pub fn fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }

    /// Reads every event that has arrived. What the events say is in the list of interfaces.
    pub fn drain(&mut self) -> io::Result<()> {
        let mut buffer = [0u8; 1024];
        loop {
            // SAFETY: `buffer` is writable for its length.
            if unsafe { libc::read(self.socket.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) } < 0 {
                let error = io::Error::last_os_error();
                return match error.kind() {
                    io::ErrorKind::WouldBlock => Ok(()),
                    io::ErrorKind::Interrupted => continue,
                    _ => Err(error),
                };
            }
        }
    }
}

/// Routing sockets that wait for nothing, to learn that something changed: one socket, but on
/// FreeBSD, where a socket hears of one routing table only, one for each table.
pub(crate) struct Events {
    sockets: Vec<OwnedFd>,
    /// A kernel queue that can be read from when one of the sockets can.
    #[cfg(target_os = "freebsd")]
    queue: OwnedFd,
}

/// A routing socket for events, which hears of the table `table` where a socket hears of one.
fn listening(table: u32) -> io::Result<OwnedFd> {
    let socket = routing_socket()?;
    // SAFETY: plain flag change on an open descriptor.
    if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let size: libc::c_int = 128 * 1024;
    // SAFETY: the value is readable for its size.
    unsafe { libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, (&raw const size).cast(), size_of::<libc::c_int>() as libc::socklen_t) };
    #[cfg(target_os = "freebsd")]
    set_fib(socket.as_raw_fd(), table)?;
    #[cfg(target_os = "openbsd")]
    hear_table(socket.as_raw_fd(), EVERY_TABLE)?;
    let _ = table;
    Ok(socket)
}

/// What stands for every routing table of OpenBSD.
#[cfg(target_os = "openbsd")]
pub(crate) const EVERY_TABLE: u32 = 0xffff_ffff;

/// Has a routing socket of OpenBSD hear the messages about the table `table`, the answers to
/// its own questions among them: unless told, it hears those about the table of its process.
#[cfg(target_os = "openbsd")]
pub(crate) fn hear_table(socket: RawFd, table: u32) -> io::Result<()> {
    const ROUTE_TABLEFILTER: libc::c_int = 2;
    let table = table as libc::c_uint;
    // SAFETY: the value is readable for its size.
    match unsafe { libc::setsockopt(socket, libc::AF_ROUTE, ROUTE_TABLEFILTER, (&raw const table).cast(), size_of::<libc::c_uint>() as libc::socklen_t) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// What the messages that arrived were about.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Seen {
    pub links: bool,
    pub routes: bool,
}

impl Events {
    #[cfg(not(target_os = "freebsd"))]
    pub fn new() -> io::Result<Events> {
        Ok(Events { sockets: vec![listening(0)?] })
    }

    #[cfg(target_os = "freebsd")]
    pub fn new() -> io::Result<Events> {
        // SAFETY: plain creation of a descriptor, which is owned right away.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is new and owned by nobody else.
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: plain flag change on an open descriptor.
        if unsafe { libc::fcntl(queue.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut events = Events { sockets: Vec::new(), queue };
        events.follow_tables()?;
        Ok(events)
    }

    /// Opens a socket for each table that has none yet. The number of tables only grows.
    #[cfg(target_os = "freebsd")]
    fn follow_tables(&mut self) -> io::Result<()> {
        for table in tables()?.into_iter().skip(self.sockets.len()) {
            let socket = listening(table)?;
            // SAFETY: plain old data.
            let mut change: libc::kevent = unsafe { std::mem::zeroed() };
            change.ident = socket.as_raw_fd() as libc::uintptr_t;
            change.filter = libc::EVFILT_READ;
            change.flags = libc::EV_ADD | libc::EV_CLEAR;
            // SAFETY: one change is read from `change`, and no event is asked for.
            if unsafe { libc::kevent(self.queue.as_raw_fd(), &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) } < 0 {
                return Err(io::Error::last_os_error());
            }
            self.sockets.push(socket);
        }
        Ok(())
    }

    #[cfg(not(target_os = "freebsd"))]
    pub fn fd(&self) -> RawFd {
        self.sockets[0].as_raw_fd()
    }

    #[cfg(target_os = "freebsd")]
    pub fn fd(&self) -> RawFd {
        self.queue.as_raw_fd()
    }

    /// Reads every message that has arrived and tells what they were about. Each read takes
    /// one message.
    pub fn drain(&mut self) -> io::Result<Seen> {
        #[cfg(target_os = "freebsd")]
        {
            // The queue is emptied before the sockets are, so that what arrives meanwhile
            // fills it again. A table that came since the last time is listened to from now
            // on: nothing tells of a new table but the next change in an older one.
            // SAFETY: plain old data.
            let mut events: [libc::kevent; 8] = unsafe { std::mem::zeroed() };
            // SAFETY: plain old data.
            let now: libc::timespec = unsafe { std::mem::zeroed() };
            // SAFETY: up to as many events as `events` holds are written, without waiting.
            while unsafe { libc::kevent(self.queue.as_raw_fd(), std::ptr::null(), 0, events.as_mut_ptr(), events.len() as _, &now) } > 0 {}
            self.follow_tables()?;
        }
        let mut seen = Seen::default();
        let mut buffer = [0u8; 4096];
        for socket in &self.sockets {
            loop {
                // SAFETY: `buffer` is writable for its length.
                let size = unsafe { libc::read(socket.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
                if size < 0 {
                    let error = io::Error::last_os_error();
                    match error.kind() {
                        io::ErrorKind::WouldBlock => break,
                        io::ErrorKind::Interrupted => continue,
                        // The socket's queue was full, and messages were dropped.
                        _ if error.raw_os_error() == Some(libc::ENOBUFS) => {
                            seen = Seen { links: true, routes: true };
                            continue;
                        }
                        _ => return Err(error),
                    }
                }
                for message in rtsock::messages(&LAYOUT, &buffer[..size as usize]) {
                    match message {
                        Message::Link(_) | Message::Address(_) | Message::AddressGone | Message::Announce => seen.links = true,
                        // The entries the system makes for its neighbors come and go all the time.
                        Message::Route(route) => seen.routes |= route.flags & LAYOUT.flags.made_in_use == 0,
                        Message::Lost => seen = Seen { links: true, routes: true },
                        Message::Other => {}
                    }
                }
            }
        }
        Ok(seen)
    }
}
