//! Watching a set of things the system keeps, such as its interfaces or its routes.
//!
//! Whatever tells the library that the set changed brings the library's copy of it up to date
//! and remembers, for each thing that changed, how the watcher's reader last saw it. The reader
//! is told the difference between that and the copy as it is when it asks. A thing that changed
//! and changed back before the reader asked is no change, and nothing is lost when changes
//! come faster than they are read or faster than the system itself can report them: the
//! library reads the whole set again and the reader gets what differs.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

/// One change of a watched set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change<T> {
    /// A thing that was not there before.
    Added(T),
    /// A thing that is there as before but no longer the same.
    Changed {
        /// As the watcher's reader last saw it.
        old: T,
        /// As it is now.
        new: T,
    },
    /// A thing that is no longer there, as the watcher's reader last saw it.
    Removed(T),
}

/// A thing of a watched set.
pub(crate) trait Item: Clone + PartialEq + Send + 'static {
    /// What tells it from every other thing of the set for as long as it is there.
    type Key: Ord + Clone + Send + 'static;

    fn key(&self) -> Self::Key;
}

struct State<T: Item> {
    current: BTreeMap<T::Key, T>,
    /// For each key that changed since the reader last asked about it: the thing as the reader
    /// last saw it, or nothing if it was not there.
    behind: BTreeMap<T::Key, Option<T>>,
    /// Why the set is no longer followed.
    failed: Option<(io::ErrorKind, String)>,
    /// How many times the set has changed.
    generation: u64,
    /// The tasks to wake at the next change.
    wakers: Vec<Waker>,
}

/// The library's copy of a watched set, which a source of the system keeps up to date and a
/// [`Watcher`] reads.
pub(crate) struct Shared<T: Item> {
    state: Mutex<State<T>>,
}

impl<T: Item> Shared<T> {
    pub fn new(items: impl IntoIterator<Item = T>) -> Arc<Shared<T>> {
        let current = items.into_iter().map(|item| (item.key(), item)).collect();
        let state = State { current, behind: BTreeMap::new(), failed: None, generation: 0, wakers: Vec::new() };
        Arc::new(Shared { state: Mutex::new(state) })
    }

    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Wakes whoever waits if `changed`.
    fn announce(&self, mut state: MutexGuard<'_, State<T>>, changed: bool) {
        if !changed {
            return;
        }
        state.generation += 1;
        let wakers = std::mem::take(&mut state.wakers);
        drop(state);
        for waker in wakers {
            waker.wake();
        }
    }

    /// Has `waker` woken at the next change, and returns how many times the set has changed
    /// so far.
    pub fn listen(&self, waker: &Waker) -> u64 {
        let mut state = self.lock();
        state.listen(waker);
        state.generation
    }

    /// How many times the set has changed.
    pub fn generation(&self) -> u64 {
        self.lock().generation
    }

    /// Why the set is no longer followed, if it is not.
    pub fn failure(&self) -> Option<io::Error> {
        self.lock().failure()
    }

    /// Calls `read` with the set as it is now, in the order of its keys.
    pub fn read<R>(&self, read: impl FnOnce(&mut dyn Iterator<Item = &T>) -> R) -> R {
        read(&mut self.lock().current.values())
    }

    /// The thing is there, as `item` has it.
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    pub fn set(&self, item: T) {
        let mut state = self.lock();
        let changed = state.set(item);
        self.announce(state, changed);
    }

    /// The thing with this key is gone.
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    pub fn remove(&self, key: &T::Key) {
        let mut state = self.lock();
        let changed = state.remove(key);
        self.announce(state, changed);
    }

    /// The thing is there, as `item` has it, and every other thing whose key lies in `place`
    /// is gone.
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    pub fn swap(&self, place: std::ops::RangeInclusive<T::Key>, item: T) {
        let mut state = self.lock();
        let key = item.key();
        let gone: Vec<T::Key> = state.current.range(place).map(|(other, _)| other.clone()).filter(|other| *other != key).collect();
        let mut changed = state.set(item);
        for key in gone {
            changed |= state.remove(&key);
        }
        self.announce(state, changed);
    }

    /// The set is `items` and nothing else, and that is what the reader has seen: for a set
    /// that is first read after its source began to tell of changes.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn reset(&self, items: impl IntoIterator<Item = T>) {
        let mut state = self.lock();
        state.current = items.into_iter().map(|item| (item.key(), item)).collect();
        state.behind.clear();
    }

    /// The set is `items` and nothing else.
    pub fn replace(&self, items: impl IntoIterator<Item = T>) {
        let mut state = self.lock();
        let mut gone: Vec<T::Key> = state.current.keys().cloned().collect();
        let mut changed = false;
        for item in items {
            let key = item.key();
            if let Ok(at) = gone.binary_search(&key) {
                gone.remove(at);
            }
            changed |= state.set(item);
        }
        for key in gone {
            changed |= state.remove(&key);
        }
        self.announce(state, changed);
    }

    /// The set can no longer be followed.
    pub fn fail(&self, error: &io::Error) {
        let mut state = self.lock();
        state.failed = Some((error.kind(), error.to_string()));
        self.announce(state, true);
    }

    /// The set as it is now, in the order of its keys.
    pub fn snapshot(&self) -> Vec<T> {
        self.lock().current.values().cloned().collect()
    }

    /// The thing with this key as it is now.
    pub fn get(&self, key: &T::Key) -> Option<T> {
        self.lock().current.get(key).cloned()
    }
}

impl<T: Item> State<T> {
    fn listen(&mut self, waker: &Waker) {
        if !self.wakers.iter().any(|other| other.will_wake(waker)) {
            self.wakers.push(waker.clone());
        }
    }

    fn failure(&self) -> Option<io::Error> {
        self.failed.as_ref().map(|(kind, message)| io::Error::new(*kind, message.clone()))
    }

    fn set(&mut self, item: T) -> bool {
        let key = item.key();
        if self.current.get(&key) == Some(&item) {
            return false;
        }
        let old = self.current.insert(key.clone(), item);
        self.behind.entry(key).or_insert(old);
        true
    }

    fn remove(&mut self, key: &T::Key) -> bool {
        let Some(old) = self.current.remove(key) else {
            return false;
        };
        self.behind.entry(key.clone()).or_insert(Some(old));
        true
    }

    /// The next difference between what the reader saw and what is there.
    fn next(&mut self) -> io::Result<Option<Change<T>>> {
        while let Some((key, old)) = self.behind.pop_first() {
            match (old, self.current.get(&key)) {
                (None, Some(new)) => return Ok(Some(Change::Added(new.clone()))),
                (Some(old), None) => return Ok(Some(Change::Removed(old))),
                (Some(old), Some(new)) if old != *new => return Ok(Some(Change::Changed { old, new: new.clone() })),
                _ => {}
            }
        }
        self.failure().map_or(Ok(None), Err)
    }
}

/// Runs what `poll` waits for to its end on this thread, which sleeps while there is nothing
/// to do.
pub(crate) fn block_on<R>(mut poll: impl FnMut(&mut Context<'_>) -> Poll<R>) -> R {
    struct Thread(std::thread::Thread);

    impl std::task::Wake for Thread {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(Thread(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(result) = poll(&mut cx) {
            return result;
        }
        // A wake that came before this is kept, and ends the sleep at once.
        std::thread::park();
    }
}

/// The changes of a set of things the system keeps, in the order of what tells one thing from
/// another, not in the order they happened.
///
/// A watcher holds the set as it is now, [`Watcher::snapshot`], and tells its reader how that
/// differs from what the reader has seen: first the set as it was when the watcher was made,
/// then what each change it was told has made of it. Each of [`Watcher::next`],
/// [`Watcher::poll_next`], [`Watcher::try_next`] and [`Watcher::blocking_next`] gives the next
/// difference; none of them needs an asynchronous runtime.
///
/// Once the system stops telling what changes, every call returns that error after the
/// differences that are left.
pub struct Watcher<T: Watched> {
    shared: Arc<Shared<T>>,
    /// What keeps the system telling the library about changes.
    _source: Box<dyn Send + Sync>,
}

/// A thing whose set a [`Watcher`] follows: the library's own types and no others.
#[allow(private_bounds)]
pub trait Watched: Item {}

impl<T: Item> Watched for T {}

impl<T: Watched> Unpin for Watcher<T> {}

impl<T: Watched> Watcher<T> {
    pub(crate) fn new(shared: Arc<Shared<T>>, source: impl Send + Sync + 'static) -> Watcher<T> {
        Watcher { shared, _source: Box::new(source) }
    }

    /// The set as it is now. Changes the reader has not been told yet are already in it.
    pub fn snapshot(&self) -> Vec<T> {
        self.shared.snapshot()
    }

    /// Waits for the next change.
    pub async fn next(&mut self) -> io::Result<Change<T>> {
        std::future::poll_fn(|cx| self.poll_next(cx)).await
    }

    /// The next change, or `Pending` with the task of `cx` woken when there is one.
    pub fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Change<T>>> {
        let mut state = self.shared.lock();
        match state.next() {
            Ok(Some(change)) => Poll::Ready(Ok(change)),
            Ok(None) => {
                state.listen(cx.waker());
                Poll::Pending
            }
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    /// The next change if there is one, without waiting.
    pub fn try_next(&mut self) -> io::Result<Option<Change<T>>> {
        self.shared.lock().next()
    }

    /// Waits for the next change, blocking the thread.
    pub fn blocking_next(&mut self) -> io::Result<Change<T>> {
        block_on(|cx| self.poll_next(cx))
    }

    /// The watcher's copy of the set, for what follows it besides the reader.
    pub(crate) fn shared(&self) -> &Arc<Shared<T>> {
        &self.shared
    }
}

#[cfg(feature = "futures")]
impl<T: Watched> futures_core::Stream for Watcher<T> {
    type Item = io::Result<Change<T>>;

    fn poll_next(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Watcher::poll_next(self.get_mut(), cx).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::task::Wake;

    use proptest::prelude::*;

    use super::*;

    /// A thing with a key and something that changes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Thing(u8, u8);

    impl Item for Thing {
        type Key = u8;

        fn key(&self) -> u8 {
            self.0
        }
    }

    fn watcher(things: &[Thing]) -> (Arc<Shared<Thing>>, Watcher<Thing>) {
        let shared = Shared::new(things.iter().cloned());
        (shared.clone(), Watcher::new(shared, ()))
    }

    #[test]
    fn what_was_there_at_first_is_no_change() {
        let (_, mut watcher) = watcher(&[Thing(1, 0)]);
        assert_eq!(watcher.snapshot(), [Thing(1, 0)]);
        assert_eq!(watcher.try_next().unwrap(), None);
    }

    #[test]
    fn each_kind_of_change_is_told() {
        let (shared, mut watcher) = watcher(&[Thing(1, 0), Thing(2, 0)]);
        shared.set(Thing(3, 0));
        shared.set(Thing(2, 5));
        shared.remove(&1);
        assert_eq!(watcher.try_next().unwrap(), Some(Change::Removed(Thing(1, 0))));
        assert_eq!(watcher.try_next().unwrap(), Some(Change::Changed { old: Thing(2, 0), new: Thing(2, 5) }));
        assert_eq!(watcher.try_next().unwrap(), Some(Change::Added(Thing(3, 0))));
        assert_eq!(watcher.try_next().unwrap(), None);
    }

    #[test]
    fn a_change_that_was_undone_is_none() {
        let (shared, mut watcher) = watcher(&[Thing(1, 0)]);
        shared.set(Thing(1, 9));
        shared.set(Thing(1, 0));
        shared.set(Thing(2, 0));
        shared.remove(&2);
        assert_eq!(watcher.try_next().unwrap(), None);
    }

    #[test]
    fn several_changes_of_one_thing_are_one() {
        let (shared, mut watcher) = watcher(&[Thing(1, 0)]);
        shared.set(Thing(1, 1));
        shared.set(Thing(1, 2));
        assert_eq!(watcher.try_next().unwrap(), Some(Change::Changed { old: Thing(1, 0), new: Thing(1, 2) }));
        shared.remove(&1);
        shared.set(Thing(1, 3));
        assert_eq!(watcher.try_next().unwrap(), Some(Change::Changed { old: Thing(1, 2), new: Thing(1, 3) }));
    }

    #[test]
    fn a_whole_new_set_tells_what_differs() {
        let (shared, mut watcher) = watcher(&[Thing(1, 0), Thing(2, 0), Thing(3, 0)]);
        shared.replace([Thing(2, 0), Thing(3, 1), Thing(4, 0)]);
        assert_eq!(watcher.try_next().unwrap(), Some(Change::Removed(Thing(1, 0))));
        assert_eq!(watcher.try_next().unwrap(), Some(Change::Changed { old: Thing(3, 0), new: Thing(3, 1) }));
        assert_eq!(watcher.try_next().unwrap(), Some(Change::Added(Thing(4, 0))));
        assert_eq!(watcher.try_next().unwrap(), None);
    }

    #[test]
    fn a_failure_comes_after_the_changes_that_are_left() {
        let (shared, mut watcher) = watcher(&[]);
        shared.set(Thing(1, 0));
        shared.fail(&io::Error::new(io::ErrorKind::ConnectionAborted, "the source is gone"));
        assert_eq!(watcher.try_next().unwrap(), Some(Change::Added(Thing(1, 0))));
        for _ in 0..2 {
            let error = watcher.try_next().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            assert_eq!(error.to_string(), "the source is gone");
        }
    }

    struct Flag(std::sync::atomic::AtomicBool);

    impl Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn a_waiting_task_is_woken_by_a_change_and_not_by_none() {
        let (shared, mut watcher) = watcher(&[Thing(1, 0)]);
        let flag = Arc::new(Flag(false.into()));
        let waker = Waker::from(flag.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(watcher.poll_next(&mut cx).is_pending());
        shared.set(Thing(1, 0));
        assert!(!flag.0.load(std::sync::atomic::Ordering::SeqCst));
        shared.set(Thing(1, 1));
        assert!(flag.0.load(std::sync::atomic::Ordering::SeqCst));
        assert!(matches!(watcher.poll_next(&mut cx), Poll::Ready(Ok(Change::Changed { .. }))));
    }

    #[test]
    fn a_blocked_thread_is_woken() {
        let (shared, mut watcher) = watcher(&[]);
        let reader = std::thread::spawn(move || watcher.blocking_next().unwrap());
        std::thread::sleep(std::time::Duration::from_millis(50));
        shared.set(Thing(7, 7));
        assert_eq!(reader.join().unwrap(), Change::Added(Thing(7, 7)));
    }

    #[derive(Debug, Clone)]
    enum Step {
        Set(u8, u8),
        Remove(u8),
        Replace(Vec<(u8, u8)>),
        Read(usize),
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (0u8..6, 0u8..3).prop_map(|(key, value)| Step::Set(key, value)),
            (0u8..6).prop_map(Step::Remove),
            prop::collection::vec((0u8..6, 0u8..3), 0..6).prop_map(Step::Replace),
            (0usize..4).prop_map(Step::Read),
        ]
    }

    proptest! {
        /// A reader that applies what it is told has the set as it is whenever nothing is left
        /// to tell, and is never told of something that is as it knows it.
        #[test]
        fn a_reader_that_applies_every_change_has_the_set(
            first in prop::collection::btree_map(0u8..6, 0u8..3, 0..6),
            steps in prop::collection::vec(step(), 0..40),
        ) {
            let first: Vec<Thing> = first.into_iter().map(|(key, value)| Thing(key, value)).collect();
            let (shared, mut watcher) = watcher(&first);
            let mut seen: BTreeMap<u8, Thing> = first.into_iter().map(|thing| (thing.0, thing)).collect();
            let apply = |change: Change<Thing>, seen: &mut BTreeMap<u8, Thing>| -> Result<(), TestCaseError> {
                match change {
                    Change::Added(thing) => prop_assert_eq!(seen.insert(thing.0, thing), None),
                    Change::Changed { old, new } => {
                        prop_assert_ne!(&old, &new);
                        prop_assert_eq!(seen.insert(new.0, new), Some(old));
                    }
                    Change::Removed(thing) => prop_assert_eq!(seen.remove(&thing.0), Some(thing)),
                }
                Ok(())
            };
            for step in steps {
                match step {
                    Step::Set(key, value) => shared.set(Thing(key, value)),
                    Step::Remove(key) => shared.remove(&key),
                    Step::Replace(things) => {
                        let things: BTreeMap<u8, u8> = things.into_iter().collect();
                        shared.replace(things.into_iter().map(|(key, value)| Thing(key, value)));
                    }
                    Step::Read(count) => {
                        for _ in 0..count {
                            if let Some(change) = watcher.try_next().unwrap() {
                                apply(change, &mut seen)?;
                            }
                        }
                    }
                }
            }
            while let Some(change) = watcher.try_next().unwrap() {
                apply(change, &mut seen)?;
            }
            prop_assert_eq!(seen.into_values().collect::<Vec<_>>(), watcher.snapshot());
        }
    }
}
