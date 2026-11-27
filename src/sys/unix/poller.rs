//! One thread that waits on the descriptors through which the system tells what changes, for
//! every watcher of the process. It starts with the first watcher and ends with the last.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Mutex, MutexGuard};

/// A descriptor that becomes readable when something changed, and what brings a watched set
/// up to date then.
pub(crate) trait Source: Send + 'static {
    fn fd(&self) -> RawFd;

    /// Reads what the descriptor has and brings the set up to date. An error ends the watch:
    /// the source has told its set already.
    fn ready(&mut self) -> io::Result<()>;

    /// The thread can no longer wait on descriptors.
    fn fail(&mut self, error: &io::Error);
}

struct Poller {
    sources: Vec<(u64, Box<dyn Source>)>,
    next: u64,
    running: bool,
    /// Both ends of a pipe: writing to it makes the thread look at the sources again.
    wake: Option<(OwnedFd, OwnedFd)>,
}

static POLLER: Mutex<Poller> = Mutex::new(Poller { sources: Vec::new(), next: 0, running: false, wake: None });

fn lock() -> MutexGuard<'static, Poller> {
    POLLER.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Keeps a source watched until it is dropped. Once the drop returns, the source is gone and
/// is not called again.
pub(crate) struct Registration(u64);

impl Drop for Registration {
    fn drop(&mut self) {
        let mut poller = lock();
        poller.sources.retain(|(id, _)| *id != self.0);
        poller.wake();
    }
}

/// Has the thread wait on `source`.
pub(crate) fn register(source: impl Source) -> io::Result<Registration> {
    let mut poller = lock();
    if poller.wake.is_none() {
        poller.wake = Some(pipe()?);
    }
    let id = poller.next;
    poller.next += 1;
    poller.sources.push((id, Box::new(source)));
    if poller.running {
        poller.wake();
    } else {
        if let Err(error) = std::thread::Builder::new().name("hostnet".to_owned()).spawn(run) {
            poller.sources.pop();
            return Err(error);
        }
        poller.running = true;
    }
    Ok(Registration(id))
}

impl Poller {
    fn wake(&self) {
        if let Some((_, write)) = &self.wake {
            // A full pipe wakes the thread as well as one more byte.
            // SAFETY: one byte is written from a buffer of one byte to an open descriptor.
            unsafe { libc::write(write.as_raw_fd(), [0u8].as_ptr().cast(), 1) };
        }
    }
}

/// A pipe whose ends neither wait nor outlive an `exec`.
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut ends = [0 as RawFd; 2];
    // SAFETY: `ends` holds two descriptors.
    if unsafe { libc::pipe(ends.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptors are new and owned by nobody else.
    let ends = unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    for end in [&ends.0, &ends.1] {
        // SAFETY: plain flag changes on an open descriptor.
        let done = unsafe {
            libc::fcntl(end.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) == 0
                && libc::fcntl(end.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) == 0
        };
        if !done {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(ends)
}

fn run() {
    let mut fds: Vec<libc::pollfd> = Vec::new();
    let mut ids: Vec<u64> = Vec::new();
    loop {
        {
            let mut poller = lock();
            if poller.sources.is_empty() {
                poller.running = false;
                return;
            }
            let wake = poller.wake.as_ref().expect("the pipe is made before the thread").0.as_raw_fd();
            fds.clear();
            ids.clear();
            fds.push(libc::pollfd { fd: wake, events: libc::POLLIN, revents: 0 });
            for (id, source) in &poller.sources {
                fds.push(libc::pollfd { fd: source.fd(), events: libc::POLLIN, revents: 0 });
                ids.push(*id);
            }
        }
        // SAFETY: `fds` holds as many entries as the call is told.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            let mut poller = lock();
            for (_, source) in &mut poller.sources {
                source.fail(&error);
            }
            poller.sources.clear();
            poller.running = false;
            return;
        }
        if fds[0].revents != 0 {
            let mut bytes = [0u8; 64];
            // SAFETY: at most as many bytes as `bytes` holds are read from an open descriptor.
            while unsafe { libc::read(fds[0].fd, bytes.as_mut_ptr().cast(), bytes.len()) } > 0 {}
        }
        let mut poller = lock();
        for (fd, id) in fds[1..].iter().zip(&ids) {
            if fd.revents == 0 {
                continue;
            }
            // A source that was dropped since the wait began is no longer in the list.
            if let Some(at) = poller.sources.iter().position(|(other, _)| other == id)
                && poller.sources[at].1.ready().is_err()
            {
                poller.sources.remove(at);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use super::*;

    /// Counts the bytes that arrive on the reading end of a pipe.
    struct Counter {
        end: OwnedFd,
        seen: Arc<AtomicUsize>,
    }

    impl Source for Counter {
        fn fd(&self) -> RawFd {
            self.end.as_raw_fd()
        }

        fn ready(&mut self) -> io::Result<()> {
            let mut bytes = [0u8; 16];
            loop {
                // SAFETY: at most as many bytes as `bytes` holds are read.
                let count = unsafe { libc::read(self.end.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
                if count <= 0 {
                    return Ok(());
                }
                self.seen.fetch_add(count as usize, Ordering::SeqCst);
            }
        }

        fn fail(&mut self, _error: &io::Error) {}
    }

    fn wait_for(seen: &AtomicUsize, count: usize) {
        let start = Instant::now();
        while seen.load(Ordering::SeqCst) != count {
            assert!(start.elapsed() < Duration::from_secs(5), "saw {} of {count} bytes", seen.load(Ordering::SeqCst));
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn write(end: &OwnedFd) {
        // SAFETY: one byte is written from a buffer of one byte.
        assert_eq!(unsafe { libc::write(end.as_raw_fd(), [1u8].as_ptr().cast(), 1) }, 1);
    }

    #[test]
    fn sources_are_called_while_registered_and_not_after() {
        let (first_read, first_write) = pipe().unwrap();
        let (second_read, second_write) = pipe().unwrap();
        let first_seen = Arc::new(AtomicUsize::new(0));
        let second_seen = Arc::new(AtomicUsize::new(0));
        let first = register(Counter { end: first_read, seen: first_seen.clone() }).unwrap();
        write(&first_write);
        wait_for(&first_seen, 1);
        // A source that joins while the thread waits is waited on too.
        let second = register(Counter { end: second_read, seen: second_seen.clone() }).unwrap();
        write(&second_write);
        write(&first_write);
        wait_for(&second_seen, 1);
        wait_for(&first_seen, 2);
        drop(first);
        write(&second_write);
        wait_for(&second_seen, 2);
        assert_eq!(first_seen.load(Ordering::SeqCst), 2);
        drop(second);
        // The thread has ended or is about to; a new source starts it again.
        let (third_read, third_write) = pipe().unwrap();
        let third_seen = Arc::new(AtomicUsize::new(0));
        let _third = register(Counter { end: third_read, seen: third_seen.clone() }).unwrap();
        write(&third_write);
        wait_for(&third_seen, 1);
    }
}
