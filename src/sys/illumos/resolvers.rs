//! The resolvers of illumos: the file, and an event port to learn that it changed.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::Arc;

use super::sys;
use crate::resolvers::Resolvers;
use crate::sys::unix::poller::{self, Source};
use crate::sys::unix::resolv::{self, FILE};
use crate::watch::{Shared, Watcher};

pub(crate) use resolv::list;

/// A file a port tells of. The port knows the file by the place of what describes it, which
/// therefore stays where it is.
struct Followed {
    object: Box<sys::file_obj>,
    /// The name the object points at.
    _path: CString,
}

// SAFETY: the pointer in the object leads to the name next to it, which nothing else has.
unsafe impl Send for Followed {}

impl Followed {
    fn new(path: &str) -> Followed {
        let path = CString::new(path).expect("a path without a NUL");
        // SAFETY: plain old data.
        let mut object: Box<sys::file_obj> = Box::new(unsafe { std::mem::zeroed() });
        object.fo_name = path.as_ptr().cast_mut();
        Followed { object, _path: path }
    }

    /// Has `port` tell once of what happens to the file from now on; of nothing if the file
    /// is not there. The port tells of a file once and then lets go of it.
    fn follow(&mut self, port: &OwnedFd) -> io::Result<()> {
        let absent = |error: io::Error| if error.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(error) };
        // SAFETY: plain old data, filled in by the call.
        let mut found: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the name is a string with its end, and `found` is writable.
        if unsafe { libc::stat(self.object.fo_name, &mut found) } < 0 {
            return absent(io::Error::last_os_error());
        }
        // The port compares these times with the file's own and tells at once of a file
        // that changed since they were read.
        self.object.fo_atime = libc::timespec { tv_sec: found.st_atime, tv_nsec: found.st_atime_nsec };
        self.object.fo_mtime = libc::timespec { tv_sec: found.st_mtime, tv_nsec: found.st_mtime_nsec };
        self.object.fo_ctime = libc::timespec { tv_sec: found.st_ctime, tv_nsec: found.st_ctime_nsec };
        let object = std::ptr::from_ref::<sys::file_obj>(&self.object) as libc::uintptr_t;
        // SAFETY: the object stays where it is for as long as the port is open.
        if unsafe { libc::port_associate(port.as_raw_fd(), libc::PORT_SOURCE_FILE, object, sys::FILE_MODIFIED | sys::FILE_ATTRIB, std::ptr::null_mut()) } < 0 {
            return absent(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// The file and its directory are followed: a file that is written anew is often another
/// file that takes the old one's name, and a file that was not there appears in the
/// directory.
struct FileSource {
    port: OwnedFd,
    file: Followed,
    directory: Followed,
    shared: Arc<Shared<Resolvers>>,
}

impl FileSource {
    fn follow(&mut self) -> io::Result<()> {
        self.directory.follow(&self.port)?;
        self.file.follow(&self.port)
    }
}

impl Source for FileSource {
    fn fd(&self) -> RawFd {
        self.port.as_raw_fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        // What the events say is in the file. A port that has no event left says so by
        // handing out none, with or without an error.
        loop {
            // SAFETY: plain old data.
            let mut events: [libc::port_event; 8] = unsafe { std::mem::zeroed() };
            let mut taken: libc::c_uint = 1;
            let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            // SAFETY: up to as many events as `events` holds are written, without waiting.
            let failed = unsafe { libc::port_getn(self.port.as_raw_fd(), events.as_mut_ptr(), events.len() as libc::c_uint, &mut taken, &mut now) } < 0;
            if failed || taken == 0 {
                break;
            }
        }
        let result = self.follow().and_then(|()| match list() {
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
    let fd = unsafe { libc::port_create() };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is new and owned by nobody else.
    let port = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: plain flag change on an open descriptor.
    if unsafe { libc::fcntl(port.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let directory = Path::new(FILE).parent().and_then(Path::to_str).expect("a file in a directory");
    let mut source = FileSource { port, file: Followed::new(FILE), directory: Followed::new(directory), shared: Shared::new(Vec::new()) };
    // Following begins before the first reading, so that no change falls between the two.
    source.follow()?;
    source.shared = Shared::new(list()?);
    let shared = source.shared.clone();
    let registration = poller::register(source)?;
    Ok(Watcher::new(shared, registration))
}
