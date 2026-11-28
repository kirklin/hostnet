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
    /// The domains whose names the host asks these resolvers: a name under the domains of
    /// several sets is asked of the set that names the longest of them. With none, every
    /// name is asked of them; resolvers that are asked every name and have domains of their
    /// own besides list those with the root `.` behind them.
    pub domains: Vec<String>,
}

impl Resolvers {
    /// The resolvers of an interface, or with `None` those of the host as a whole, with no
    /// domains to search and for every name.
    ///
    /// ```
    /// use hostnet::resolvers::Resolvers;
    /// let resolvers = Resolvers::new(Some(7), &["192.0.2.53".parse().unwrap()]).search(&["example.net"]).domains(&["corp.example"]);
    /// assert_eq!((resolvers.link, resolvers.search.as_slice(), resolvers.domains.as_slice()), (Some(7), &["example.net".to_owned()][..], &["corp.example".to_owned()][..]));
    /// ```
    pub fn new(link: Option<u32>, servers: &[IpAddr]) -> Resolvers {
        Resolvers { link, servers: servers.to_vec(), search: Vec::new(), domains: Vec::new() }
    }

    /// The resolvers with these domains to search.
    pub fn search(mut self, domains: &[&str]) -> Resolvers {
        self.search = domains.iter().map(|domain| (*domain).to_owned()).collect();
        self
    }

    /// The resolvers for the names under these domains.
    pub fn domains(mut self, domains: &[&str]) -> Resolvers {
        self.domains = domains.iter().map(|domain| (*domain).to_owned()).collect();
        self
    }
}

/// The host, or an interface, has one set of resolvers for each list of domains.
impl Item for Resolvers {
    type Key = (Option<u32>, Vec<String>);

    fn key(&self) -> Self::Key {
        (self.link, self.domains.clone())
    }
}

/// The domains a set of resolvers is listed with, from those the system names for it: each
/// once, without the dots around it, and the root, which the empty name and `.` stand for, as
/// `.` behind the others. `every` says that the set is asked every name, whether or not the
/// root is among its domains. None for a set that is asked no name at all.
#[cfg(any(windows, target_os = "macos", all(target_os = "linux", feature = "resolved")))]
pub(crate) fn asked<'a>(named: impl IntoIterator<Item = &'a str>, mut every: bool) -> Option<Vec<String>> {
    let mut domains: Vec<String> = Vec::new();
    for domain in named {
        let domain = domain.trim_matches('.');
        if domain.is_empty() {
            every = true;
        } else if !domains.iter().any(|other| other.eq_ignore_ascii_case(domain)) {
            domains.push(domain.to_owned());
        }
    }
    match (every, domains.is_empty()) {
        (true, false) => domains.push(".".to_owned()),
        (false, true) => return None,
        _ => {}
    }
    Some(domains)
}

/// The resolvers of the host: those of the host as a whole first, where the system has such,
/// then those of each interface in the order of the interfaces; of several sets of the host
/// or of one interface, the one without domains of its own first.
///
/// A host that asks a resolver of its own, as one on which systemd-resolved runs does, is
/// listed with the resolvers that one asks in turn: with the feature `resolved`, those it
/// keeps for each interface and the domains of each; without it, all of them as one set of
/// the host.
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
/// of the path it is told of. One set for each interface and set of domains, or for the host
/// as a whole.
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
        // One set for each interface and set of domains: of several, the first.
        resolvers.sort_by_key(Item::key);
        resolvers.dedup_by_key(|resolvers| resolvers.key());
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
/// to do that. While the DHCP client of the system holds that port for itself, as the one of
/// macOS does while it renews a lease, the question waits for the port within `timeout`. It
/// fails with [`io::ErrorKind::TimedOut`] where no server answers.
#[cfg(feature = "dhcp")]
pub fn dhcp(link: u32, timeout: std::time::Duration) -> io::Result<Resolvers> {
    dhcp::ask(link, timeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_resolvers_without_domains_come_first_among_those_of_one_interface() {
        let server: IpAddr = "192.0.2.53".parse().unwrap();
        let mut listed = [Resolvers::new(Some(3), &[server]).domains(&["corp.example"]), Resolvers::new(None, &[server]).domains(&["corp.example"]), Resolvers::new(Some(3), &[server]), Resolvers::new(None, &[server])];
        listed.sort_by_key(Item::key);
        let domains = |resolvers: &Resolvers| (resolvers.link, resolvers.domains.join(" "));
        assert_eq!(listed.iter().map(domains).collect::<Vec<_>>(), [(None, String::new()), (None, "corp.example".to_owned()), (Some(3), String::new()), (Some(3), "corp.example".to_owned())]);
    }

    #[test]
    #[cfg(any(windows, target_os = "macos", all(target_os = "linux", feature = "resolved")))]
    fn the_root_stands_behind_the_domains_of_resolvers_that_are_asked_every_name() {
        let listed = |named: &[&str], every: bool| asked(named.iter().copied(), every).map(|domains| domains.join(" "));
        assert_eq!(listed(&["corp.example.", ".lab.example", "CORP.example"], false).as_deref(), Some("corp.example lab.example"));
        assert_eq!(listed(&["corp.example", ""], false).as_deref(), Some("corp.example ."));
        assert_eq!(listed(&["corp.example"], true).as_deref(), Some("corp.example ."));
        assert_eq!(listed(&["."], false).as_deref(), Some(""));
        assert_eq!(listed(&[], true).as_deref(), Some(""));
        assert_eq!(listed(&[], false), None);
    }
}
