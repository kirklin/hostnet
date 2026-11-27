//! The resolvers of FreeBSD, NetBSD and OpenBSD: the file, and a kernel queue to learn that
//! it changed.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::Arc;

use crate::resolvers::Resolvers;
use crate::sys::unix::poller::{self, Source};
use crate::sys::unix::resolv::{self, FILE};
use crate::watch::{Shared, Watcher};

pub(crate) use resolv::list;
/// FreeBSD and NetBSD keep the resolvers of the host in the file.
#[cfg(not(target_os = "openbsd"))]
pub(crate) use resolv::set;

/// Tells the system the resolvers that are proposed for an interface, of each family; with
/// none, that nothing is proposed any more.
#[cfg(target_os = "openbsd")]
fn propose(link: u16, servers: &[std::net::IpAddr]) -> io::Result<()> {
    /// The message that proposes, as `route nameserver` sends it: its kind, the address it
    /// carries, and whose proposal it is, a setting made by hand.
    const RTM_VERSION: u8 = 5;
    const RTM_PROPOSAL: u8 = 0x13;
    const RTA_DNS: i32 = 0x1000;
    const RTP_PROPOSAL_STATIC: u8 = 57;
    const RTF_UP: i32 = 0x1;
    const HEADER: usize = 96;
    /// How long the address that carries the resolvers may be.
    const LONGEST: usize = 128;

    // SAFETY: plain socket creation; the descriptor is owned right away.
    let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::AF_UNSPEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is new and owned by nobody else.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    for v6 in [false, true] {
        let addresses: Vec<u8> = servers
            .iter()
            .filter(|server| server.is_ipv6() == v6)
            .flat_map(|server| match server {
                std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
                std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
            })
            .collect();
        // The address is its length, its family and the resolvers one after another.
        if 2 + addresses.len() > LONGEST {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "more resolvers than the system takes for an interface"));
        }
        let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let mut named = vec![(2 + addresses.len()) as u8, family as u8];
        named.extend(addresses);
        named.resize(named.len().next_multiple_of(8), 0);
        let mut message = vec![0u8; HEADER];
        message[0..2].copy_from_slice(&((HEADER + named.len()) as u16).to_ne_bytes());
        message[2] = RTM_VERSION;
        message[3] = RTM_PROPOSAL;
        message[4..6].copy_from_slice(&(HEADER as u16).to_ne_bytes());
        message[6..8].copy_from_slice(&link.to_ne_bytes());
        message[10] = RTP_PROPOSAL_STATIC;
        message[12..16].copy_from_slice(&RTA_DNS.to_ne_bytes());
        message[16..20].copy_from_slice(&RTF_UP.to_ne_bytes());
        message[28..32].copy_from_slice(&1i32.to_ne_bytes());
        message.extend(named);
        // SAFETY: `message` is readable for its length.
        if unsafe { libc::write(socket.as_raw_fd(), message.as_ptr().cast(), message.len()) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// OpenBSD keeps its file of resolvers itself: whoever configures an interface proposes
/// resolvers for it, and the system writes those of all interfaces into the file, proposals
/// made by hand before those of DHCP and of routers. A setting is such a proposal, and is
/// taken back by an empty one. A proposal names resolvers and nothing else.
#[cfg(target_os = "openbsd")]
pub(crate) fn set(link: Option<u32>, setting: &crate::resolvers::Setting) -> io::Result<crate::resolvers::Undo> {
    let Some(link) = link else {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "OpenBSD writes the resolvers of the host itself, from those proposed for its interfaces"));
    };
    if !setting.search.is_empty() || !setting.domains.is_empty() {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "OpenBSD takes resolvers for an interface, and no domains with them"));
    }
    let link = u16::try_from(crate::links::get(link)?.index).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "no interface has such an index"))?;
    propose(link, &setting.servers)?;
    Ok(Box::new(move || propose(link, &[])))
}

/// The file and its directory are watched: a file that is written anew is often another file
/// that takes the old one's name, which the directory tells of.
struct FileSource {
    queue: OwnedFd,
    /// Kept open for as long as the queue tells of it.
    _directory: File,
    /// The file as it was last opened, if it was there.
    file: Option<File>,
    shared: Arc<Shared<Resolvers>>,
}

/// Has `queue` tell of what happens to `file`.
fn follow(queue: &OwnedFd, file: &File) -> io::Result<()> {
    // SAFETY: plain old data.
    let mut change: libc::kevent = unsafe { std::mem::zeroed() };
    change.ident = file.as_raw_fd() as _;
    change.filter = libc::EVFILT_VNODE;
    change.flags = libc::EV_ADD | libc::EV_CLEAR;
    change.fflags = libc::NOTE_WRITE | libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_ATTRIB | libc::NOTE_EXTEND;
    // SAFETY: one change is read from `change`, and no event is asked for.
    if unsafe { libc::kevent(queue.as_raw_fd(), &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl FileSource {
    /// Opens the file as it is now and follows it; the queue lets go of the one before when
    /// that is closed.
    fn reopen(&mut self) -> io::Result<()> {
        self.file = match File::open(FILE) {
            Ok(file) => {
                follow(&self.queue, &file)?;
                Some(file)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Ok(())
    }
}

impl Source for FileSource {
    fn fd(&self) -> RawFd {
        self.queue.as_raw_fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        // What the events say is in the file.
        // SAFETY: plain old data.
        let mut events: [libc::kevent; 8] = unsafe { std::mem::zeroed() };
        // SAFETY: plain old data.
        let now: libc::timespec = unsafe { std::mem::zeroed() };
        // SAFETY: up to as many events as `events` holds are written, without waiting.
        while unsafe { libc::kevent(self.queue.as_raw_fd(), std::ptr::null(), 0, events.as_mut_ptr(), events.len() as _, &now) } > 0 {}
        let result = self.reopen().and_then(|()| match list() {
            // A file that is being written may be read half; the next event brings it whole.
            Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(()),
            listed => listed.map(|resolvers| self.shared.replace(resolvers)),
        });
        if let Err(error) = &result {
            self.shared.fail(error);
        }
        result
    }

    fn fail(&mut self, error: &io::Error) {
        self.shared.fail(error);
    }
}

pub(crate) fn watch() -> io::Result<Watcher<Resolvers>> {
    // SAFETY: plain creation of a descriptor, which is owned right away.
    let fd = unsafe { libc::kqueue() };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is new and owned by nobody else.
    let queue = unsafe { OwnedFd::from_raw_fd(fd) };
    let directory = File::open(Path::new(FILE).parent().expect("a file in a directory"))?;
    follow(&queue, &directory)?;
    let shared = Shared::new(list()?);
    let mut source = FileSource { queue, _directory: directory, file: None, shared: shared.clone() };
    source.reopen()?;
    let registration = poller::register(source)?;
    Ok(Watcher::new(shared, registration))
}
