//! The resolvers of Linux: the file, and inotify to learn that it changed.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::Arc;

use crate::resolvers::Resolvers;
use crate::sys::unix::poller::{self, Source};
use crate::sys::unix::resolv::{self, FILE, UPSTREAM};
use crate::watch::{Shared, Watcher};

#[cfg(all(target_os = "linux", feature = "resolved"))]
#[path = "resolvers_resolved.rs"]
mod resolved;

/// The resolvers of the host: on a host that asks systemd-resolved, those it keeps for each
/// interface, which the feature `resolved` has it asked for; what the files name otherwise.
pub(crate) fn list() -> io::Result<Vec<Resolvers>> {
    #[cfg(all(target_os = "linux", feature = "resolved"))]
    if resolv::names_stub()?
        && let Some(kept) = resolved::list()?
    {
        return Ok(kept);
    }
    resolv::list()
}

/// The resolvers of an interface are those systemd-resolved keeps for it; the resolvers of
/// the host are in the file.
#[cfg(target_os = "linux")]
pub(crate) fn set(link: Option<u32>, setting: &crate::resolvers::Setting) -> io::Result<crate::resolvers::Undo> {
    match link {
        #[cfg(feature = "resolved")]
        Some(link) => resolved::set(link, setting),
        _ => resolv::set(link, setting),
    }
}

/// The directories of the files are watched, because a file that is written anew is often
/// another file that takes the old one's name; and the files themselves, because a file that
/// was mounted into its place, as a container's is, changes without its directory telling.
struct FileSource {
    inotify: OwnedFd,
    shared: Arc<Shared<Resolvers>>,
}

/// Has `inotify` tell of what happens to the files and in their directories. A file that
/// took another's name since the last call is followed from now on.
fn follow(inotify: &OwnedFd) -> io::Result<()> {
    let in_directory = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_MOVED_FROM | libc::IN_CREATE | libc::IN_DELETE;
    let of_file = libc::IN_CLOSE_WRITE | libc::IN_MODIFY | libc::IN_ATTRIB | libc::IN_MOVE_SELF | libc::IN_DELETE_SELF;
    for file in [FILE, UPSTREAM] {
        let directory = Path::new(file).parent().expect("a file in a directory");
        for (path, changes) in [(directory, in_directory), (Path::new(file), of_file)] {
            let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("a path without a NUL");
            // What is not there has nothing to watch: the system does not run what keeps
            // its file there, or the file is yet to come, which its directory tells.
            // SAFETY: `path` is NUL-terminated.
            if unsafe { libc::inotify_add_watch(inotify.as_raw_fd(), path.as_ptr(), changes) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::NotFound {
                    return Err(error);
                }
            }
        }
    }
    Ok(())
}

impl Source for FileSource {
    fn fd(&self) -> RawFd {
        self.inotify.as_raw_fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        // What the events say is in the files.
        let mut events = [0u8; 4096];
        // SAFETY: `events` is writable for its length.
        while unsafe { libc::read(self.inotify.as_raw_fd(), events.as_mut_ptr().cast(), events.len()) } > 0 {}
        if let Err(error) = follow(&self.inotify) {
            self.shared.fail(&error);
            return Err(error);
        }
        match list() {
            Ok(resolvers) => {
                self.shared.replace(resolvers);
                Ok(())
            }
            // A file that is being written may be read half; the next event brings it whole.
            Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(()),
            Err(error) => {
                self.shared.fail(&error);
                Err(error)
            }
        }
    }

    fn fail(&mut self, error: &io::Error) {
        self.shared.fail(error);
    }
}

pub(crate) fn watch() -> io::Result<Watcher<Resolvers>> {
    // SAFETY: plain creation of a descriptor, which is owned right away.
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is new and owned by nobody else.
    let inotify = unsafe { OwnedFd::from_raw_fd(fd) };
    follow(&inotify)?;
    let shared = Shared::new(list()?);
    let registration = poller::register(FileSource { inotify, shared: shared.clone() })?;
    Ok(Watcher::new(shared, registration))
}
