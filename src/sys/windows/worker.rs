//! One thread that brings watched sets up to date, for every watcher of the process. Windows
//! tells what changes by calling back on a thread of its own, which must not wait and must
//! not be the one that ends the notifications; the callbacks only say which watcher has
//! something to read, and this thread reads it. It starts with the first watcher and ends
//! with the last.

use std::io;
use std::sync::{Condvar, Mutex, MutexGuard};

/// What brings a watched set up to date.
pub(crate) trait Source: Send + 'static {
    /// Something changed: reads the set again. An error ends the watch: the source has told
    /// its set already.
    fn ready(&mut self) -> io::Result<()>;
}

struct Worker {
    sources: Vec<(u64, Box<dyn Source>)>,
    next: u64,
    running: bool,
}

/// What the thread is woken for. A callback holds this lock only to write a number down.
struct Pending {
    /// The sources that were told of a change since they last read.
    ids: Vec<u64>,
    /// A source was dropped: the thread looks whether any are left.
    dropped: bool,
}

static WORKER: Mutex<Worker> = Mutex::new(Worker { sources: Vec::new(), next: 0, running: false });
static PENDING: Mutex<Pending> = Mutex::new(Pending { ids: Vec::new(), dropped: false });
static WAKE: Condvar = Condvar::new();

fn worker() -> MutexGuard<'static, Worker> {
    WORKER.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn pending() -> MutexGuard<'static, Pending> {
    PENDING.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Keeps a source until it is dropped. Once the drop returns, the source is gone and is not
/// called again. Whatever calls [`notify`] with its number has to have ended before.
pub(crate) struct Registration(u64);

impl Registration {
    /// The number that tells [`notify`] which source has something to read.
    pub fn id(&self) -> u64 {
        self.0
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        worker().sources.retain(|(id, _)| *id != self.0);
        let mut pending = pending();
        pending.ids.retain(|id| *id != self.0);
        pending.dropped = true;
        drop(pending);
        WAKE.notify_all();
    }
}

/// Keeps `source`, to be called on the thread whenever [`notify`] is called with its number.
pub(crate) fn register(source: impl Source) -> io::Result<Registration> {
    let mut worker = worker();
    let id = worker.next;
    worker.next += 1;
    worker.sources.push((id, Box::new(source)));
    if !worker.running {
        if let Err(error) = std::thread::Builder::new().name("hostnet".to_owned()).spawn(run) {
            worker.sources.pop();
            return Err(error);
        }
        worker.running = true;
    }
    Ok(Registration(id))
}

/// Runs `read` while the thread calls no source. A set that is first read after its source
/// began to be told of changes is read so: a change told during the reading is read by the
/// source after it, and no reading of the source comes between the first reading and the set
/// it makes, where the older reading would take the place of the newer.
pub(crate) fn paused<R>(read: impl FnOnce() -> R) -> R {
    let _worker = worker();
    read()
}

/// The source with this number has something to read.
pub(crate) fn notify(id: u64) {
    let mut pending = pending();
    if !pending.ids.contains(&id) {
        pending.ids.push(id);
    }
    drop(pending);
    WAKE.notify_all();
}

fn run() {
    loop {
        let id = {
            let mut pending = pending();
            loop {
                if let Some(id) = pending.ids.pop() {
                    break Some(id);
                }
                if std::mem::take(&mut pending.dropped) {
                    break None;
                }
                pending = WAKE.wait(pending).unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        };
        let mut worker = worker();
        if worker.sources.is_empty() {
            worker.running = false;
            return;
        }
        // The source reads while the lock is held: a watcher that is dropped meanwhile waits
        // until its source has returned.
        if let Some(id) = id
            && let Some(at) = worker.sources.iter().position(|(other, _)| *other == id)
            && worker.sources[at].1.ready().is_err()
        {
            worker.sources.remove(at);
        }
    }
}
