//! The resolvers systemd-resolved keeps for an interface, set over the system's message bus.
//! What is set goes with its interface, and is taken back by one call.

use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use zbus::blocking::Connection;

use crate::resolvers::{Setting, Undo};

const SERVICE: &str = "org.freedesktop.resolve1";
const PATH: &str = "/org/freedesktop/resolve1";
const MANAGER: &str = "org.freedesktop.resolve1.Manager";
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
            "org.freedesktop.resolve1.NoSuchLink" => io::ErrorKind::NotFound,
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
