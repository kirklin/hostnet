//! Routes through `sysctl` and the routing socket.

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;

use super::{Events, LAYOUT, listing, routing_socket, sequence, tables};
use crate::routes::{Kind, Lookup, Route};
use crate::sys::rtsock::layout::{RTM_ADD, RTM_CHANGE, RTM_DELETE, RTM_GET};
use crate::sys::rtsock::{self, Message, Request};
use crate::sys::unix::poller::{self, Source};
use crate::watch::{Shared, Watcher};

/// The table of a system that has one, and the one a process uses unless it says otherwise
/// on a system that has several. On macOS, a route for packets bound to one interface is in
/// the table with that interface's index.
pub(crate) const MAIN: u32 = 0;

/// The routes of one table.
pub(crate) fn list_table(table: u32) -> io::Result<Vec<Route>> {
    Ok(rtsock::routes(&LAYOUT, &listing(libc::NET_RT_DUMP, 0, table)?, table))
}

pub(crate) fn list() -> io::Result<Vec<Route>> {
    let mut routes = Vec::new();
    for table in tables()? {
        match list_table(table) {
            Ok(listed) => routes.extend(listed),
            // A table that went since the tables were counted.
            Err(error) if table != MAIN && error.raw_os_error() == Some(libc::ENOENT) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(routes)
}

/// Sends one message about a route and returns what the system made of it.
fn send(kind: u8, route: &Route, best: bool) -> io::Result<Option<Route>> {
    let socket = routing_socket()?;
    // A routing socket of FreeBSD is about the table it was told; the messages of OpenBSD
    // name theirs.
    #[cfg(target_os = "freebsd")]
    if route.table != MAIN {
        super::set_fib(socket.as_raw_fd(), route.table)?;
    }
    // The table may be one the message is about to make, which a socket cannot ask to hear
    // of yet: it hears of every table, and takes the answer with its own number.
    #[cfg(target_os = "openbsd")]
    if route.table != MAIN {
        super::hear_table(socket.as_raw_fd(), super::EVERY_TABLE)?;
    }
    let seq = sequence();
    // Where a route to a link names its interface by an address of the interface, one of
    // the route's family is looked up.
    let own = match (LAYOUT.link_by_address && kind == RTM_ADD && route.gateway.is_none(), route.link) {
        (true, Some(link)) => {
            let family = crate::Family::of(&route.destination.addr());
            let addresses = super::links::get(link)?.addresses;
            let of_family = addresses.iter().map(|address| address.net.addr()).filter(|ip| crate::Family::of(ip) == family);
            let own = of_family.clone().find(|ip| !matches!(ip, std::net::IpAddr::V6(ip) if ip.is_unicast_link_local())).or(of_family.clone().next());
            Some(own.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the interface has no address of the route's family to be named by"))?)
        }
        _ => None,
    };
    let message = rtsock::write(&LAYOUT, &Request { kind, route, seq, best, own });
    // SAFETY: `message` is readable for its length.
    if unsafe { libc::write(socket.as_raw_fd(), message.as_ptr().cast(), message.len()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if kind != RTM_GET {
        return Ok(None);
    }
    // Every routing socket hears every answer: this process's is the one with its number.
    let pid = std::process::id() as i32;
    let mut buffer = [0u8; 4096];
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
                // On macOS an answer with a route for packets bound to an interface says so,
                // and any other route it gives is of the main table, whichever was asked.
                let table = if LAYOUT.flags.scoped != 0 { MAIN } else { route.table };
                return Ok(answer.route(&LAYOUT, table));
            }
        }
    }
}

/// The route the system has to exactly the destinations of `route` in its table, if it has
/// one. A system asked for destinations it has no route to answers with a route to more of
/// them, as macOS answers with the default route: that one is no route to these.
fn there(route: &Route) -> io::Result<Option<Route>> {
    let place = Route::new(route.destination).table(route.table);
    let there = match send(RTM_GET, &place, false) {
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Ok(None),
        there => there.map_err(named)?.ok_or_else(|| io::Error::other("the system did not tell the route"))?,
    };
    Ok(Some(there).filter(|there| there.destination == place.destination && there.table == place.table))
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

pub(crate) fn add(route: &Route) -> io::Result<()> {
    send(RTM_ADD, route, false).map(drop).map_err(named)
}

/// A route that is there is changed where the two are of one kind, and removed and added
/// again where one goes through a router and the other does not: these systems change the
/// router of a route, and do not make a route to a link of one through a router.
///
/// The route that is there is asked for first: FreeBSD takes a second route through another
/// router as one more way to the same destinations, where the others say that there is one.
pub(crate) fn replace(route: &Route) -> io::Result<()> {
    let Some(there) = there(route)? else {
        return add(route);
    };
    // macOS changes whichever route it finds for the destinations, as it answers a question
    // about them: the route is changed only once it is known to be there.
    if there.gateway.is_some() && route.gateway.is_some() {
        return send(RTM_CHANGE, route, false).map(drop).map_err(named);
    }
    send(RTM_DELETE, &Route::new(route.destination).table(route.table), false).map_err(named)?;
    send(RTM_ADD, route, false).map(drop).map_err(named)
}

/// The system removes the route to these destinations whatever its router is: the route is
/// looked at first, so that one that is not the route described stays.
pub(crate) fn remove(route: &Route) -> io::Result<()> {
    let place = Route::new(route.destination).table(route.table);
    // FreeBSD may have several routes to the same destinations, each through a router of its
    // own, and removes the one whose router is named.
    #[cfg(target_os = "freebsd")]
    if let Some(gateway) = route.gateway {
        let mut through = place.clone().gateway(gateway);
        through.link = route.link;
        return send(RTM_DELETE, &through, false).map(drop).map_err(named);
    }
    let missing = || io::Error::new(io::ErrorKind::NotFound, "the system has no such route");
    let there = there(route)?.ok_or_else(missing)?;
    let other_gateway = route.gateway.is_some_and(|gateway| there.gateway != Some(gateway)) || (route.gateway.is_none() && there.gateway.is_some());
    let other_link = route.link.is_some_and(|link| there.link != Some(link));
    if other_gateway || other_link {
        return Err(missing());
    }
    send(RTM_DELETE, &place, false).map(drop).map_err(named)
}

pub(crate) fn lookup(lookup: &Lookup) -> io::Result<Route> {
    let host = ipnet::IpNet::new(lookup.destination, if lookup.destination.is_ipv4() { 32 } else { 128 }).expect("the length of an address");
    let mut question = Route::new(host);
    // A socket bound to an interface is asked about in that interface's table.
    if let Some(link) = lookup.link
        && LAYOUT.flags.scoped != 0
    {
        question.table = link;
    }
    let found = send(RTM_GET, &question, true).map_err(|error| match error.raw_os_error() {
        Some(libc::ESRCH | libc::ENETUNREACH | libc::EHOSTUNREACH) => io::Error::new(io::ErrorKind::NetworkUnreachable, error),
        _ => named(error),
    })?;
    let mut route = found.ok_or_else(|| io::Error::other("the system answered with a route of neither IPv4 nor IPv6"))?;
    if matches!(route.kind, Kind::Unreachable | Kind::Blackhole) {
        return Err(io::Error::new(io::ErrorKind::NetworkUnreachable, format!("a route that drops packets: {:?}", route.kind)));
    }
    // The address a route names is the first its interface has, which for IPv6 is one of
    // the link alone. What the system sends from to a destination elsewhere it chooses
    // among all the addresses, and tells of a socket that is connected to the destination.
    if let (std::net::IpAddr::V6(to), Some(std::net::IpAddr::V6(named))) = (lookup.destination, route.source)
        && named.is_unicast_link_local()
        && !to.is_unicast_link_local()
        && let Some(chosen) = chosen_source(to, lookup.link)
    {
        route.source = Some(chosen);
    }
    Ok(route)
}

/// The address the system sends from to `to`, through the interface `link` if one is named:
/// the address a UDP socket has once it is connected, which sends nothing.
fn chosen_source(to: std::net::Ipv6Addr, link: Option<u32>) -> Option<std::net::IpAddr> {
    let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, Some(socket2::Protocol::UDP)).ok()?;
    if let Some(link) = link {
        super::socket::bind_link(&socket, link).ok()?;
    }
    socket.connect(&std::net::SocketAddr::new(to.into(), 9).into()).ok()?;
    let from = socket.local_addr().ok()?.as_socket()?.ip();
    (!from.is_unspecified()).then_some(from)
}

/// The routing socket tells that a route changed; what the routes are is listed again.
struct RouteSource {
    events: Events,
    shared: Arc<Shared<Route>>,
}

impl Source for RouteSource {
    fn fd(&self) -> RawFd {
        self.events.fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        let result = self.events.drain().and_then(|seen| if seen.routes || seen.links { list().map(|routes| self.shared.replace(routes)) } else { Ok(()) });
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
