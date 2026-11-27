//! The resolvers the host asks for names.

use std::io;
use std::net::IpAddr;

use crate::sys;
use crate::watch::{Item, Watcher};

/// A set of resolvers the host asks, with what it asks them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Resolvers {
    /// The interface whose resolvers these are, on a system that keeps resolvers for each
    /// interface; none for the resolvers of the host as a whole.
    pub link: Option<u32>,
    /// The resolvers, in the order the host tries them.
    pub servers: Vec<IpAddr>,
    /// The domains the host puts behind a name that has too few of its own, in the order it
    /// tries them.
    pub search: Vec<String>,
}

impl Resolvers {
    /// The resolvers of an interface, or with `None` those of the host as a whole, with no
    /// domains to search.
    ///
    /// ```
    /// use hostnet::resolvers::Resolvers;
    /// let resolvers = Resolvers::new(Some(7), &["192.0.2.53".parse().unwrap()]).search(&["example.net"]);
    /// assert_eq!((resolvers.link, resolvers.search.as_slice()), (Some(7), &["example.net".to_owned()][..]));
    /// ```
    pub fn new(link: Option<u32>, servers: &[IpAddr]) -> Resolvers {
        Resolvers { link, servers: servers.to_vec(), search: Vec::new() }
    }

    /// The resolvers with these domains to search.
    pub fn search(mut self, domains: &[&str]) -> Resolvers {
        self.search = domains.iter().map(|domain| (*domain).to_owned()).collect();
        self
    }
}

impl Item for Resolvers {
    type Key = Option<u32>;

    fn key(&self) -> Option<u32> {
        self.link
    }
}

/// The resolvers of the host: those of the host as a whole first, where the system has such,
/// then those of each interface in the order of the interfaces.
///
/// A host that asks a resolver of its own, as one on which systemd-resolved runs does, is
/// listed with the resolvers that one asks in turn.
///
/// On Android and iOS, what the program reported with `report` is listed, once it has
/// reported.
pub fn list() -> io::Result<Vec<Resolvers>> {
    #[cfg(any(target_os = "android", all(target_vendor = "apple", not(target_os = "macos"))))]
    if let Some(reported) = reported::last() {
        return Ok(reported);
    }
    let mut resolvers = sys::resolvers::list()?;
    resolvers.sort_by_key(Item::key);
    Ok(resolvers)
}

/// Watches the resolvers of the host. On Android and iOS, a program that has reported
/// resolvers with `report` watches what it reports.
pub fn watch() -> io::Result<Watcher<Resolvers>> {
    #[cfg(any(target_os = "android", all(target_vendor = "apple", not(target_os = "macos"))))]
    if let Some(watcher) = reported::watch() {
        return Ok(watcher);
    }
    sys::resolvers::watch()
}

/// Tells the library the resolvers of the host, where the system tells a program of them
/// through its frameworks alone: an application of Android reports the resolvers of the
/// networks that `ConnectivityManager` calls back with, a packet tunnel provider of iOS those
/// of the path it is told of. One set for each interface, or one for the host as a whole.
///
/// From the first report on, [`list`] gives what was reported last, and a watcher made
/// with [`watch`] tells how each report differs from the one before.
#[cfg(any(target_os = "android", all(target_vendor = "apple", not(target_os = "macos"))))]
pub fn report(resolvers: Vec<Resolvers>) {
    reported::set(resolvers);
}

/// The resolvers a program reported in the system's place.
#[cfg(any(target_os = "android", all(target_vendor = "apple", not(target_os = "macos"))))]
mod reported {
    use std::sync::{Arc, Mutex, MutexGuard, Weak};

    use super::Resolvers;
    use crate::watch::{Item, Shared, Watcher};

    /// What was reported last, if anything was, and the set of each watcher that is told of
    /// the reports.
    struct Reported {
        last: Option<Vec<Resolvers>>,
        watched: Vec<Weak<Shared<Resolvers>>>,
    }

    static REPORTED: Mutex<Reported> = Mutex::new(Reported { last: None, watched: Vec::new() });

    fn lock() -> MutexGuard<'static, Reported> {
        REPORTED.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// What was reported last, in the order of the interfaces, if anything was reported.
    pub(super) fn last() -> Option<Vec<Resolvers>> {
        lock().last.clone()
    }

    /// A watcher of what is reported, if anything was reported.
    pub(super) fn watch() -> Option<Watcher<Resolvers>> {
        let mut reported = lock();
        let shared = Shared::new(reported.last.clone()?);
        reported.watched.push(Arc::downgrade(&shared));
        Some(Watcher::new(shared, ()))
    }

    pub(super) fn set(mut resolvers: Vec<Resolvers>) {
        // One set for each interface: of several, the first.
        resolvers.sort_by_key(Item::key);
        resolvers.dedup_by_key(|resolvers| resolvers.link);
        let mut reported = lock();
        // A watcher that is gone has let go of its set.
        reported.watched.retain(|watched| match watched.upgrade() {
            Some(shared) => {
                shared.replace(resolvers.iter().cloned());
                true
            }
            None => false,
        });
        reported.last = Some(resolvers);
    }
}

/// The resolvers an interface or the host is to ask, and for which names.
///
/// ```
/// use hostnet::resolvers::Setting;
/// let setting = Setting::new(&["192.0.2.53".parse().unwrap()]).search(&["example.net"]).domains(&["corp.example"]);
/// assert_eq!(setting.domains, ["corp.example"]);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Setting {
    /// The resolvers, in the order they are to be tried.
    pub servers: Vec<IpAddr>,
    /// The domains to put behind a name that has too few of its own.
    pub search: Vec<String>,
    /// Only the names under these domains are asked of these resolvers; with none, every
    /// name is.
    pub domains: Vec<String>,
}

impl Setting {
    /// These resolvers, for every name.
    pub fn new(servers: &[IpAddr]) -> Setting {
        Setting { servers: servers.to_vec(), search: Vec::new(), domains: Vec::new() }
    }

    /// The setting with these domains to put behind a short name.
    pub fn search(mut self, domains: &[&str]) -> Setting {
        self.search = domains.iter().map(|domain| (*domain).to_owned()).collect();
        self
    }

    /// The setting for the names under these domains alone.
    pub fn domains(mut self, domains: &[&str]) -> Setting {
        self.domains = domains.iter().map(|domain| (*domain).to_owned()).collect();
        self
    }
}

/// What puts the resolvers back as they were before [`set`].
pub(crate) type Undo = Box<dyn FnOnce() -> io::Result<()> + Send + Sync>;

/// Keeps the resolvers that [`set`] put in place, until it is dropped.
#[must_use = "the resolvers are put back as they were when this is dropped"]
pub struct Override {
    undo: Option<Undo>,
}

impl std::fmt::Debug for Override {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Override").finish_non_exhaustive()
    }
}

impl Override {
    /// Puts the resolvers back as they were. Dropping does the same and has nobody to tell
    /// if it fails.
    pub fn remove(mut self) -> io::Result<()> {
        self.undo.take().map_or(Ok(()), |undo| undo())
    }
}

impl Drop for Override {
    fn drop(&mut self) {
        if let Some(undo) = self.undo.take() {
            let _ = undo();
        }
    }
}

/// Has an interface, or with `None` the host as a whole, ask the resolvers of `setting`,
/// until what is returned is dropped. What an earlier run left behind is replaced. An
/// interface, and the host, has one setting at a time: the one before is removed before the
/// next is set.
///
/// What a system keeps resolvers for decides what can be set:
///
/// - Windows and macOS keep them for each interface, and take the names a setting is for.
/// - Linux keeps them for each interface where systemd-resolved runs, which is asked with
///   the feature `resolved`.
/// - Linux, FreeBSD, NetBSD and illumos keep those of the host in `/etc/resolv.conf`, which
///   is written anew and put back; such resolvers are for every name. On a Linux whose file
///   names systemd-resolved, the host has none of its own to set.
/// - OpenBSD writes that file itself, from the resolvers proposed for each interface: those
///   of a setting are asked before the ones a DHCP server or a router handed out, and come
///   without domains.
/// - Android and iOS take resolvers from the application that owns the interface.
///
/// Everything else fails with [`io::ErrorKind::Unsupported`].
pub fn set(link: Option<u32>, setting: &Setting) -> io::Result<Override> {
    if setting.servers.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a setting without resolvers"));
    }
    let named = |domain: &String| !domain.is_empty() && !domain.contains(char::is_whitespace) && !domain.contains([',', ';']);
    if !setting.search.iter().chain(&setting.domains).all(named) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a domain that is no name"));
    }
    Ok(Override { undo: Some(change(link, setting)?) })
}

/// Puts a setting in place the way the system has for it.
fn change(link: Option<u32>, setting: &Setting) -> io::Result<Undo> {
    #[cfg(any(windows, target_os = "macos", target_os = "linux", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
    return sys::resolvers::set(link, setting);
    #[cfg(target_os = "illumos")]
    return sys::unix::resolv::set(link, setting);
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "illumos")))]
    {
        let _ = (link, setting);
        Err(io::Error::new(io::ErrorKind::Unsupported, "this system takes resolvers from the application that owns an interface"))
    }
}

#[cfg(feature = "dhcp")]
mod dhcp;

/// Asks the DHCP server on the network of an interface which resolvers it hands out: the
/// resolvers and the search domains of the first offer that comes within `timeout`. Nothing
/// is taken from the server: the offer is left unanswered.
///
/// The question leaves from the port of DHCP clients, which takes the privilege to bind it,
/// or on OpenBSD and NetBSD in a frame written to the interface, which takes the privilege
/// to do that. It fails with [`io::ErrorKind::TimedOut`] where no server answers.
#[cfg(feature = "dhcp")]
pub fn dhcp(link: u32, timeout: std::time::Duration) -> io::Result<Resolvers> {
    dhcp::ask(link, timeout)
}
