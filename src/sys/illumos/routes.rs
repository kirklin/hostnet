//! Routes: listed from the tables of the IP driver, changed, asked about and watched through
//! the routing socket.
//!
//! A route to the destinations on a link names an address of its interface where a route
//! through a router names the router, and the interface besides. A route through a router
//! that was added without an interface is bound to none: the system sends by it through
//! whichever interface reaches the router, and leaves it out when it looks for the route of
//! a socket that was bound to an interface.

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;

use super::logical::{self, Bound};
use super::{Events, LAYOUT, links, mib, routing_socket, sequence, stream};
use crate::Family;
use crate::routes::{Kind, Lookup, Route};
use crate::sys::rtsock::layout::{RTM_ADD, RTM_DELETE, RTM_GET};
use crate::sys::rtsock::{self, Message, Request};
use crate::sys::unix::poller::{self, Source};
use crate::watch::{Shared, Watcher};

/// The one table the system has.
pub(crate) const MAIN: u32 = 0;

/// The routes of the host, each with whether it is bound to its interface.
pub(crate) fn bound() -> io::Result<Vec<Bound>> {
    let listed = mib::routes(&stream::tables(mib::MIB2_IP)?)?;
    Ok(logical::routes(&listed, &links::logical()?))
}

pub(crate) fn list() -> io::Result<Vec<Route>> {
    Ok(bound()?.into_iter().map(|bound| bound.route).collect())
}

/// Sends one message about a route and returns what the system made of it. `own` is the
/// address of the interface that a route to a link goes through.
fn send(kind: u8, route: &Route, best: bool, own: Option<IpAddr>) -> io::Result<Option<Route>> {
    let socket = routing_socket()?;
    let seq = sequence();
    let message = rtsock::write(&LAYOUT, &Request { kind, route, seq, best, own });
    // The system does what the message asks before the call returns, and fails the call
    // with what went wrong.
    // SAFETY: `message` is readable for its length.
    if unsafe { libc::write(socket.as_raw_fd(), message.as_ptr().cast(), message.len()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if kind != RTM_GET {
        return Ok(None);
    }
    // Every routing socket hears every answer: this process's is the one with its number.
    let pid = std::process::id() as i32;
    let mut buffer = [0u8; 2048];
    loop {
        // SAFETY: `buffer` is writable for its length.
        let size = unsafe { libc::read(socket.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
        if size < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        for answer in rtsock::messages(&LAYOUT, &buffer[..size as usize]) {
            if let Message::Route(answer) = answer
                && answer.kind == RTM_GET
                && answer.pid == pid
                && answer.seq == seq
            {
                if answer.errno != 0 {
                    return Err(io::Error::from_raw_os_error(answer.errno));
                }
                return Ok(answer.route(&LAYOUT, MAIN));
            }
        }
    }
}

/// The system's ways of saying that a route is there already or is not there, as the kinds
/// of error every system reports for them.
fn named(error: io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(libc::ESRCH) => io::Error::new(io::ErrorKind::NotFound, "the system has no such route"),
        Some(libc::EEXIST) => io::Error::new(io::ErrorKind::AlreadyExists, error),
        Some(libc::EPERM | libc::EACCES) => io::Error::new(io::ErrorKind::PermissionDenied, error),
        _ => error,
    }
}

/// An address of the interface for a route of `family` to its link to go through.
fn own(link: u32, family: Family) -> io::Result<IpAddr> {
    let addresses = links::get(link)?.addresses;
    let of_family = addresses.iter().map(|address| address.net.addr()).filter(|ip| Family::of(ip) == family);
    let routable = of_family.clone().find(|ip| !matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local()));
    routable.or(of_family.clone().next()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the interface has no address of the route's family for the route to go through"))
}

pub(crate) fn add(route: &Route) -> io::Result<()> {
    let own = match (route.gateway, route.link) {
        (None, Some(link)) => Some(own(link, Family::of(&route.destination.addr()))?),
        _ => None,
    };
    send(RTM_ADD, route, false, own).map(drop).map_err(named)
}

/// Adds a route to a link that goes through this address of its interface, and with it.
pub(crate) fn add_through(route: &Route, own: IpAddr) -> io::Result<()> {
    send(RTM_ADD, route, false, Some(own)).map(drop).map_err(named)
}

/// Removes a route that was listed: the one that is bound to its interface, which the
/// system finds when the interface is named, or the one that is bound to none.
fn delete(found: &Bound, bound: bool) -> io::Result<()> {
    let mut route = Route::new(found.route.destination);
    route.gateway = found.route.gateway;
    route.link = found.route.link.filter(|_| bound);
    let own = match route.gateway {
        Some(_) => None,
        None => Some(found.route.source.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a route to a link that goes through no address of its interface"))?),
    };
    send(RTM_DELETE, &route, false, own).map(drop).map_err(named)
}

/// Whether a route that was listed is the one `route` describes, as far as `route` names
/// its interface.
fn described(found: &Bound, route: &Route) -> bool {
    found.route.destination == route.destination && found.route.gateway == route.gateway && route.link.is_none_or(|link| found.route.link == Some(link))
}

/// The system keeps several routes to the same destinations side by side: the new one is
/// added, and the others that are there are removed.
pub(crate) fn replace(route: &Route) -> io::Result<()> {
    let there: Vec<Bound> = bound()?.into_iter().filter(|found| found.route.destination == route.destination).collect();
    match add(route) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    for other in there.iter().filter(|other| !described(other, route)) {
        for bound in [true, false] {
            if if bound { other.bound } else { other.unbound } {
                match delete(other, bound) {
                    Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

/// A route that names its interface is the one bound to the interface, where the system has
/// that; a route that names none is the one bound to none, where the system has that.
pub(crate) fn remove(route: &Route) -> io::Result<()> {
    let found = bound()?.into_iter().find(|found| described(found, route)).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the system has no such route"))?;
    if !(found.bound && found.unbound) {
        return delete(&found, found.bound);
    }
    if route.link.is_some() {
        return delete(&found, true);
    }
    // Of two routes that differ in being bound alone, the system removes the one it comes
    // by first unless the interface is named. The bound one is taken out of the way, and
    // put back when the other is gone.
    delete(&found, true)?;
    let removed = delete(&found, false);
    send(RTM_ADD, &found.route, false, None).map_err(named)?;
    removed
}

/// Removes the route through a router that is bound to its interface, and leaves one with
/// the same router that is bound to none.
pub(crate) fn remove_bound(route: &Route) -> io::Result<()> {
    send(RTM_DELETE, route, false, None).map(drop).map_err(named)
}

pub(crate) fn lookup(lookup: &Lookup) -> io::Result<Route> {
    let host = ipnet::IpNet::new(lookup.destination, if lookup.destination.is_ipv4() { 32 } else { 128 }).expect("the length of an address");
    let mut question = Route::new(host);
    // A socket bound to an interface is asked about in the routes of that interface.
    question.link = lookup.link;
    let found = send(RTM_GET, &question, true, None).map_err(|error| match error.raw_os_error() {
        Some(libc::ESRCH | libc::ENETUNREACH | libc::EHOSTUNREACH) => io::Error::new(io::ErrorKind::NetworkUnreachable, error),
        _ => named(error),
    })?;
    let route = found.ok_or_else(|| io::Error::other("the system answered with a route of neither IPv4 nor IPv6"))?;
    if matches!(route.kind, Kind::Unreachable | Kind::Blackhole) {
        return Err(io::Error::new(io::ErrorKind::NetworkUnreachable, format!("a route that drops packets: {:?}", route.kind)));
    }
    Ok(route)
}

/// The routing socket tells that a route, an interface or an address changed; what the
/// routes are is listed again.
struct RouteSource {
    events: Events,
    shared: Arc<Shared<Route>>,
}

impl Source for RouteSource {
    fn fd(&self) -> RawFd {
        self.events.fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        let result = self.events.drain().and_then(|changed| if changed { list().map(|routes| self.shared.replace(routes)) } else { Ok(()) });
        if let Err(error) = &result {
            self.shared.fail(error);
        }
        result
    }

    fn fail(&mut self, error: &io::Error) {
        self.shared.fail(error);
    }
}

pub(crate) fn watch() -> io::Result<Watcher<Route>> {
    let events = Events::new()?;
    let shared = Shared::new(list()?);
    let registration = poller::register(RouteSource { events, shared: shared.clone() })?;
    Ok(Watcher::new(shared, registration))
}
