//! The resolvers of macOS: the system's store of its network configuration holds those of the
//! host and those of each network service, and the system's notifications tell that the
//! configuration changed.

use std::ffi::{c_char, c_int};
use std::io;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::Arc;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::CFString;
use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};

use crate::resolvers::{Resolvers, Setting, Undo, asked};
use crate::sys::unix::poller::{self, Source};
use crate::watch::{Item, Shared, Watcher};

/// What the host asks whatever interface a question leaves through.
const GLOBAL: &str = "State:/Network/Global/DNS";
/// What each network service brought with it.
const SERVICES: &str = "State:/Network/Service/[^/]+/DNS";
/// Where the order is kept in which the system prefers its network services.
const ORDER: &str = "Setup:/Network/Global/IPv4";

fn store() -> io::Result<SCDynamicStore> {
    SCDynamicStoreBuilder::new("hostnet").build().ok_or_else(|| io::Error::other("the store of the system's configuration could not be opened"))
}

/// The dictionary the store has under `key`.
fn dictionary(store: &SCDynamicStore, key: &str) -> Option<CFDictionary<CFString, CFType>> {
    let value = store.get(key)?;
    let dictionary = value.downcast_into::<CFDictionary>()?;
    // SAFETY: the keys of a dictionary of the store are strings, and its values are objects.
    Some(unsafe { CFDictionary::wrap_under_get_rule(dictionary.as_concrete_TypeRef()) })
}

/// The string a dictionary has under `key`.
fn string(dictionary: &CFDictionary<CFString, CFType>, key: &str) -> Option<String> {
    dictionary.find(CFString::new(key)).and_then(|value| value.downcast::<CFString>()).map(|text| text.to_string())
}

/// The strings of the list a dictionary has under `key`.
fn strings(dictionary: &CFDictionary<CFString, CFType>, key: &str) -> Vec<String> {
    let Some(list) = dictionary.find(CFString::new(key)).and_then(|value| value.downcast::<CFArray>()) else {
        return Vec::new();
    };
    // SAFETY: the list holds objects.
    let list: CFArray<CFType> = unsafe { CFArray::wrap_under_get_rule(list.as_concrete_TypeRef()) };
    list.iter().filter_map(|item| item.downcast::<CFString>()).map(|text| text.to_string()).collect()
}

fn resolvers(dictionary: &CFDictionary<CFString, CFType>, link: Option<u32>, domains: Vec<String>) -> Resolvers {
    let servers = strings(dictionary, "ServerAddresses").iter().filter_map(|text| text.parse::<IpAddr>().ok()).collect();
    Resolvers { link, servers, search: strings(dictionary, "SearchDomains"), domains }
}

pub(crate) fn list() -> io::Result<Vec<Resolvers>> {
    let store = store()?;
    let mut all: Vec<Resolvers> = dictionary(&store, GLOBAL).map(|global| resolvers(&global, None, Vec::new())).into_iter().collect();
    // The services the system prefers come first, in its order.
    let order = dictionary(&store, ORDER).map(|setup| strings(&setup, "ServiceOrder")).unwrap_or_default();
    let mut services: Vec<String> = store.get_keys(SERVICES).iter().flat_map(|keys| keys.iter()).map(|key| key.to_string().trim_end_matches("/DNS").to_owned()).collect();
    services.sort_by_cached_key(|service| (order.iter().position(|preferred| service.ends_with(&format!("/{preferred}"))).unwrap_or(usize::MAX), service.clone()));
    for service in services {
        let Some(brought) = dictionary(&store, &format!("{service}/DNS")) else {
            continue;
        };
        let mut domains = strings(&brought, "SupplementalMatchDomains");
        // The service's interface is named where the service keeps its addresses. A service
        // with addresses is asked every name unless it names domains, and the domains that
        // were set up for it count with those it brought. A service without addresses is
        // one for the domains it names, and may name its interface beside them.
        let addressed = ["IPv4", "IPv6"].iter().find_map(|family| string(&dictionary(&store, &format!("{service}/{family}"))?, "InterfaceName"));
        if addressed.is_some() {
            domains.extend(dictionary(&store, &format!("{}/DNS", service.replacen("State:", "Setup:", 1))).iter().flat_map(|setup| strings(setup, "SupplementalMatchDomains")));
        }
        let every = addressed.is_some() && domains.is_empty();
        let name = addressed.or_else(|| string(&brought, "InterfaceName").filter(|name| name != "*"));
        let Some(domains) = asked(domains.iter().map(String::as_str), every) else {
            continue;
        };
        let link = match name {
            Some(name) => match crate::links::named(&name) {
                Ok(link) => Some(link.index),
                Err(_) => continue,
            },
            None => None,
        };
        // Several services with resolvers for the same names of one interface are listed
        // once, with what the first brought. A service without an interface that is asked
        // every name is where the host got its own resolvers from, which are listed first.
        let resolvers = resolvers(&brought, link, domains);
        if !all.iter().any(|other| other.key() == resolvers.key()) {
            all.push(resolvers);
        }
    }
    Ok(all)
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    /// Why the last call to the store failed, on the thread that made it.
    fn SCError() -> c_int;
}

/// The store lets only the administrator write.
const ACCESS_ERROR: c_int = 1003;
/// The store has nothing under a key.
const NO_KEY: c_int = 1004;

/// Why the last call to the store failed.
fn failure(what: &str) -> io::Error {
    // SAFETY: the call takes nothing and tells of this thread's last call.
    match unsafe { SCError() } {
        ACCESS_ERROR => io::Error::new(io::ErrorKind::PermissionDenied, format!("{what}: the store of the system's configuration takes changes from the administrator alone")),
        NO_KEY => io::Error::new(io::ErrorKind::NotFound, format!("{what}: the store of the system's configuration has no such key")),
        code => io::Error::other(format!("{what}: the store of the system's configuration failed with the code {code}")),
    }
}

/// Resolvers of an interface are a network service's: the interface gets a service of its
/// own in the store, under a name made of the interface's, whose only part is its resolvers.
/// A service that an earlier run left under that name is the one this run writes over.
pub(crate) fn set(link: Option<u32>, setting: &Setting) -> io::Result<Undo> {
    let Some(link) = link else {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "macOS keeps resolvers for each network service, and derives those of the host from them"));
    };
    let key = format!("State:/Network/Service/hostnet-{}/DNS", crate::links::get(link)?.name);
    let list = |texts: &[String]| CFArray::from_CFTypes(&texts.iter().map(|text| CFString::new(text)).collect::<Vec<_>>()).as_CFType();
    let servers: Vec<String> = setting.servers.iter().map(IpAddr::to_string).collect();
    // A service is asked the names under the domains it names, and with the empty name
    // among them every name.
    let domains = if setting.domains.is_empty() { vec![String::new()] } else { setting.domains.clone() };
    let mut entries = vec![(CFString::new("ServerAddresses"), list(&servers)), (CFString::new("SupplementalMatchDomains"), list(&domains))];
    if !setting.search.is_empty() {
        entries.push((CFString::new("SearchDomains"), list(&setting.search)));
    }
    // The store is kept until the reason of a failure was asked for.
    let store = store()?;
    if !store.set(key.as_str(), CFDictionary::from_CFType_pairs(&entries).to_untyped()) {
        return Err(failure("setting the resolvers"));
    }
    Ok(Box::new(move || {
        let store = self::store()?;
        if store.remove(key.as_str()) {
            return Ok(());
        }
        match failure("taking the resolvers back") {
            // What is not there needs no removing.
            error if error.kind() == io::ErrorKind::NotFound => Ok(()),
            error => Err(error),
        }
    }))
}

unsafe extern "C" {
    /// Makes a descriptor that becomes readable when the notification `name` is posted.
    fn notify_register_file_descriptor(name: *const c_char, descriptor: *mut c_int, flags: c_int, token: *mut c_int) -> u32;
    /// Ends a registration, and closes its descriptor.
    fn notify_cancel(token: c_int) -> u32;
}

/// The notification the system posts when its network configuration changed.
const CHANGED: &std::ffi::CStr = c"com.apple.system.config.network_change";

struct Notifications {
    descriptor: RawFd,
    token: c_int,
    shared: Arc<Shared<Resolvers>>,
}

impl Drop for Notifications {
    fn drop(&mut self) {
        // SAFETY: the token came from a registration, which is ended once.
        unsafe { notify_cancel(self.token) };
    }
}

impl Source for Notifications {
    fn fd(&self) -> RawFd {
        self.descriptor
    }

    fn ready(&mut self) -> io::Result<()> {
        // Each notification is a token of four bytes; what it says is in the store.
        let mut tokens = [0u8; 64];
        // SAFETY: `tokens` is writable for its length.
        unsafe { libc::read(self.descriptor, tokens.as_mut_ptr().cast(), tokens.len()) };
        match list() {
            Ok(resolvers) => {
                self.shared.replace(resolvers);
                Ok(())
            }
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
    let (mut descriptor, mut token) = (-1, 0);
    // SAFETY: the name is NUL-terminated and both numbers are writable.
    if unsafe { notify_register_file_descriptor(CHANGED.as_ptr(), &mut descriptor, 0, &mut token) } != 0 {
        return Err(io::Error::other("the system's notifications could not be asked for"));
    }
    let shared = Shared::new(Vec::new());
    let source = Notifications { descriptor, token, shared: shared.clone() };
    // SAFETY: plain flag change on an open descriptor.
    if unsafe { libc::fcntl(descriptor, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    shared.reset(list()?);
    let registration = poller::register(source)?;
    Ok(Watcher::new(shared, registration))
}
