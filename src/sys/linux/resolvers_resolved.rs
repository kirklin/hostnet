//! The resolvers systemd-resolved keeps for the host and for each interface, read and set over
//! the system's message bus. What is set goes with its interface, and is taken back by one
//! call.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use zbus::blocking::Connection;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, as_value};

use crate::resolvers::{Resolvers, Setting, Undo, asked};

const SERVICE: &str = "org.freedesktop.resolve1";
const PATH: &str = "/org/freedesktop/resolve1";
const MANAGER: &str = "org.freedesktop.resolve1.Manager";
const LINK: &str = "org.freedesktop.resolve1.Link";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
/// The bit among the scopes of an interface that says its resolvers are asked now: the
/// interface is up and has an address to ask from.
const ASKED_NOW: u64 = 1;
/// How long systemd-resolved is given to learn of an interface the kernel has.
const LEARNING: Duration = Duration::from_secs(5);

fn absent() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "systemd-resolved, which keeps resolvers for each interface, does not run on this host")
}

/// What the bus or systemd-resolved answered, as the kind of error every system reports
/// for it.
fn told(error: zbus::Error) -> io::Error {
    let kind = match &error {
        zbus::Error::MethodError(name, ..) => match name.as_str() {
            // Nobody has the name on the bus, and nothing can be started to take it.
            "org.freedesktop.DBus.Error.ServiceUnknown" | "org.freedesktop.DBus.Error.NameHasNoOwner" => return absent(),
            name if name.starts_with("org.freedesktop.DBus.Error.Spawn.") => return absent(),
            "org.freedesktop.DBus.Error.AccessDenied" | "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired" => io::ErrorKind::PermissionDenied,
            "org.freedesktop.resolve1.NoSuchLink" | "org.freedesktop.DBus.Error.UnknownObject" => io::ErrorKind::NotFound,
            "org.freedesktop.DBus.Error.InvalidArgs" => io::ErrorKind::InvalidInput,
            _ => io::ErrorKind::Other,
        },
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, format!("systemd-resolved: {error}"))
}

/// The system's bus, which a host without one cannot reach systemd-resolved over.
fn bus() -> io::Result<Connection> {
    Connection::system().map_err(|error| match &error {
        // No socket of a bus, or one that nobody listens on.
        zbus::Error::Connection(cause, _) | zbus::Error::InputOutput(cause) if matches!(cause.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused) => absent(),
        _ => told(error),
    })
}

fn index(link: u32) -> io::Result<i32> {
    i32::try_from(link).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "no interface has such an index"))
}

/// What systemd-resolved keeps for the host or for one interface.
#[derive(Default)]
struct Kept {
    servers: Vec<IpAddr>,
    /// Each domain, and whether it is there for its names to be asked here alone: a domain
    /// that is not is put behind short names as well.
    domains: Vec<(String, bool)>,
    /// Whether the names under nobody's domains are asked here.
    rest: bool,
}

/// The domains among `domains` that are put behind short names.
fn search(domains: &[(String, bool)]) -> Vec<String> {
    domains.iter().filter(|(_, alone)| !alone).map(|(domain, _)| domain.trim_end_matches('.').to_owned()).collect()
}

/// What is kept, as the sets it makes. A name is asked where the longest domain it is under
/// is kept, whatever the domain is there for. A name under nobody's domains is asked where
/// the root is kept, and only where nobody keeps the root, of those who take the rest. What
/// is asked no name is no set.
fn sets(kept: BTreeMap<Option<u32>, Kept>) -> Vec<Resolvers> {
    let rooted = kept.values().any(|kept| !kept.servers.is_empty() && kept.domains.iter().any(|(domain, _)| domain.trim_matches('.').is_empty()));
    let set = |(link, kept): (Option<u32>, Kept)| {
        let domains = asked(kept.domains.iter().map(|(domain, _)| domain.as_str()), kept.rest && !rooted)?;
        Some(Resolvers { link, search: search(&kept.domains), servers: kept.servers, domains })
    };
    kept.into_iter().filter(|(_, kept)| !kept.servers.is_empty()).filter_map(set).collect()
}

/// The address in the bytes systemd-resolved tells one by.
fn address(bytes: &[u8]) -> Option<IpAddr> {
    <[u8; 4]>::try_from(bytes).map(IpAddr::from).or_else(|_| <[u8; 16]>::try_from(bytes).map(IpAddr::from)).ok()
}

/// Whether an interface takes the names under nobody's domains; nothing for an interface
/// systemd-resolved knows no longer. `alone` says whether the interface keeps a domain for
/// its names to be asked there alone.
fn rest(bus: &Connection, link: u32, alone: bool) -> io::Result<Option<bool>> {
    let gone = |error: io::Error| if error.kind() == io::ErrorKind::NotFound { Ok(None) } else { Err(error) };
    let path: OwnedObjectPath = match bus.call_method(Some(SERVICE), PATH, Some(MANAGER), "GetLink", &(index(link)?,)).map_err(told) {
        Ok(answer) => answer.body().deserialize().map_err(told)?,
        Err(error) => return gone(error),
    };
    let mut properties: HashMap<String, OwnedValue> = match bus.call_method(Some(SERVICE), path.as_str(), Some(PROPERTIES), "GetAll", &(LINK,)).map_err(told) {
        Ok(answer) => answer.body().deserialize().map_err(told)?,
        Err(error) => return gone(error),
    };
    let scopes = properties.remove("ScopesMask").map(u64::try_from).transpose().map_err(|error| told(error.into()))?.unwrap_or(0);
    // systemd-resolved before version 240 tells of no default route.
    let told_rest = properties.remove("DefaultRoute").map(bool::try_from).transpose().map_err(|error| told(error.into()))?;
    Ok(Some(match told_rest {
        Some(true) => true,
        Some(false) if scopes & ASKED_NOW != 0 => false,
        // An interface that was told nothing takes the rest unless it keeps a domain for its
        // names alone; one that is not asked now says no until it is.
        _ => !alone,
    }))
}

/// What systemd-resolved keeps: the resolvers and the domains of the host and of each
/// interface, as it tells them all at once, and for each interface whether it takes the rest.
fn kept(bus: &Connection) -> io::Result<Vec<Resolvers>> {
    let told_of = |property: &str| bus.call_method(Some(SERVICE), PATH, Some(PROPERTIES), "Get", &(MANAGER, property)).map_err(told);
    // Each resolver comes with the index of its interface, zero for the host, and the family
    // of its address.
    let servers = |property: &str| -> io::Result<Vec<(i32, IpAddr)>> {
        let answer = told_of(property)?;
        let body = answer.body();
        let servers: as_value::Deserialize<Vec<(i32, i32, Vec<u8>)>> = body.deserialize().map_err(told)?;
        Ok(servers.0.into_iter().filter_map(|(link, _, bytes)| Some((link, address(&bytes)?))).collect())
    };
    let of = |link: i32| u32::try_from(link).ok().filter(|link| *link != 0);
    let mut kept: BTreeMap<Option<u32>, Kept> = BTreeMap::new();
    for (link, server) in servers("DNS")? {
        kept.entry(of(link)).or_default().servers.push(server);
    }
    let answer = told_of("Domains")?;
    let body = answer.body();
    let domains: as_value::Deserialize<Vec<(i32, String, bool)>> = body.deserialize().map_err(told)?;
    for (link, domain, alone) in domains.0 {
        kept.entry(of(link)).or_default().domains.push((domain, alone));
    }
    let links: Vec<u32> = kept.keys().copied().flatten().collect();
    for link in links {
        let alone = kept[&Some(link)].domains.iter().any(|(_, alone)| *alone);
        match rest(bus, link, alone)? {
            Some(rest) => kept.entry(Some(link)).or_default().rest = rest,
            None => drop(kept.remove(&Some(link))),
        }
    }
    // The host takes the rest whatever it keeps.
    let host = kept.entry(None).or_default();
    host.rest = true;
    let (unasked, searched) = (host.servers.is_empty(), search(&host.domains));
    let mut sets = sets(kept);
    // The resolvers systemd-resolved was built with are the host's where it has none, and
    // are asked the rest where nobody else is.
    if unasked && !sets.iter().any(|set| set.domains.last().is_none_or(|last| last == ".")) {
        let servers: Vec<IpAddr> = servers("FallbackDNS")?.into_iter().map(|(_, server)| server).collect();
        if !servers.is_empty() {
            sets.push(Resolvers { link: None, servers, search: searched, domains: Vec::new() });
        }
    }
    Ok(sets)
}

/// The resolvers systemd-resolved keeps for the host and for each interface, with the domains
/// whose names each is asked; nothing on a host systemd-resolved does not run on.
pub(super) fn list() -> io::Result<Option<Vec<Resolvers>>> {
    match bus().and_then(|bus| kept(&bus)) {
        Ok(sets) => Ok(Some(sets)),
        Err(error) if error.kind() == io::ErrorKind::Unsupported => Ok(None),
        Err(error) => Err(error),
    }
}

/// Takes back what was set for an interface. One that is gone took it along.
fn revert(link: i32) -> io::Result<()> {
    match bus()?.call_method(Some(SERVICE), PATH, Some(MANAGER), "RevertLink", &(link,)).map_err(told) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

pub(super) fn set(link: u32, setting: &Setting) -> io::Result<Undo> {
    let link = index(link)?;
    let bus = bus()?;
    // An address is its family, as the kernel numbers it, and its bytes.
    let servers: Vec<(i32, Vec<u8>)> = setting
        .servers
        .iter()
        .map(|server| match server {
            IpAddr::V4(ip) => (libc::AF_INET, ip.octets().to_vec()),
            IpAddr::V6(ip) => (libc::AF_INET6, ip.octets().to_vec()),
        })
        .collect();
    // A domain is one to put behind short names, or one whose names alone are asked here;
    // the root of all names stands for every name.
    let mut domains: Vec<(&str, bool)> = setting.search.iter().map(|domain| (domain.as_str(), false)).collect();
    domains.extend(setting.domains.iter().map(|domain| (domain.as_str(), true)));
    let every = setting.domains.is_empty();
    if every {
        domains.push((".", true));
    }
    // systemd-resolved learns of a new interface from the kernel a moment after the kernel
    // has it, and until then knows no such link.
    let start = Instant::now();
    loop {
        match bus.call_method(Some(SERVICE), PATH, Some(MANAGER), "SetLinkDNS", &(link, &servers)).map_err(told) {
            Err(error) if error.kind() == io::ErrorKind::NotFound && start.elapsed() < LEARNING && crate::links::get(link as u32).is_ok() => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
            Ok(_) => break,
        }
    }
    let set = bus.call_method(Some(SERVICE), PATH, Some(MANAGER), "SetLinkDomains", &(link, domains)).and_then(|_| {
        match bus.call_method(Some(SERVICE), PATH, Some(MANAGER), "SetLinkDefaultRoute", &(link, every)) {
            // systemd-resolved before version 240 has no default route of its own for an
            // interface: the domains alone choose where a name is asked, `.` every name.
            Err(zbus::Error::MethodError(name, ..)) if name.as_str() == "org.freedesktop.DBus.Error.UnknownMethod" => Ok(()),
            set => set.map(drop),
        }
    });
    if let Err(error) = set {
        let _ = revert(link);
        return Err(told(error));
    }
    Ok(Box::new(move || revert(link)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keeps(servers: &[&str], domains: &[(&str, bool)], rest: bool) -> Kept {
        Kept { servers: servers.iter().map(|server| server.parse().unwrap()).collect(), domains: domains.iter().map(|(domain, alone)| ((*domain).to_owned(), *alone)).collect(), rest }
    }

    /// The link, the search domains and the domains of each set.
    fn shown(sets: &[Resolvers]) -> Vec<(Option<u32>, String, String)> {
        sets.iter().map(|set| (set.link, set.search.join(" "), set.domains.join(" "))).collect()
    }

    #[test]
    fn a_name_is_asked_where_the_longest_of_its_domains_is_kept() {
        let all = BTreeMap::from([
            (None, keeps(&["192.0.2.1"], &[], true)),
            (Some(2), keeps(&["192.0.2.2"], &[("lan.example", false)], true)),
            (Some(7), keeps(&["192.0.2.7"], &[("corp.example.", true), ("team.example", false)], false)),
            // Asked no name.
            (Some(8), keeps(&["192.0.2.8"], &[], false)),
            // Without resolvers to ask.
            (Some(9), keeps(&[], &[("idle.example", true)], true)),
        ]);
        let expected = [(None, String::new(), String::new()), (Some(2), "lan.example".to_owned(), "lan.example .".to_owned()), (Some(7), "team.example".to_owned(), "corp.example team.example".to_owned())];
        assert_eq!(shown(&sets(all)), expected);
    }

    #[test]
    fn the_rest_is_asked_where_the_root_is_kept_alone() {
        let all = BTreeMap::from([
            (None, keeps(&["192.0.2.1"], &[], true)),
            (Some(2), keeps(&["192.0.2.2"], &[("lan.example", false)], true)),
            (Some(7), keeps(&["192.0.2.7"], &[(".", true)], false)),
        ]);
        let expected = [(Some(2), "lan.example".to_owned(), "lan.example".to_owned()), (Some(7), String::new(), String::new())];
        assert_eq!(shown(&sets(all)), expected);
    }
}
