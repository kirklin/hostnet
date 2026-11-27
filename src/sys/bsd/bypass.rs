//! The way around a `Divert` for the sockets of the program that installed it, on the systems
//! that bind no socket to an interface.
//!
//! FreeBSD and OpenBSD have several routing tables and let a socket choose the one its
//! packets are looked up in. The routes of the main table, but for those into the interface,
//! are kept in a table of their own, and a socket is told to use that table.
//!
//! NetBSD has one table. Each destination such a socket goes to gets a route of its own,
//! through the router it was reached by before the interface took its traffic, for as long
//! as a socket needs it.
//!
//! The routes made here carry a mark, by which a later installation finds what an earlier
//! one left behind.

use std::io;
use std::os::fd::RawFd;
use std::sync::Arc;

use super::Events;
use super::routes;
use crate::routes::{Kind, Origin, Route};
use crate::sys::unix::poller::{self, Registration, Source};

/// The mark of the routes this module makes.
const OURS: Origin = Origin::Other(2);

/// Removes a route; one that is no longer there needs no removing.
fn remove(route: &Route) -> io::Result<()> {
    match routes::remove(route) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            Err(io::Error::new(error.kind(), format!("removing the route to {} from the table {}: {error}", route.destination, route.table)))
        }
        _ => Ok(()),
    }
}

/// Adds a route; one that is there already needs no adding.
fn add(route: &Route) -> io::Result<()> {
    match routes::add(route) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
            Err(io::Error::new(error.kind(), format!("adding the route to {} to the table {}: {error}", route.destination, route.table)))
        }
        _ => Ok(()),
    }
}

/// What tells two routes of one table apart.
fn place(route: &Route) -> (ipnet::IpNet, Option<std::net::IpAddr>, Option<u32>, u32) {
    (route.destination, route.gateway, route.link, route.metric)
}

/// Looks at the routes again whenever a route, an address or an interface changed.
struct Keeper<P: Reconcile> {
    events: Events,
    plan: Arc<P>,
}

/// What is to be in the system, made so again after each change.
trait Reconcile: Send + Sync + 'static {
    fn reconcile(&self) -> io::Result<()>;
}

impl<P: Reconcile> Source for Keeper<P> {
    fn fd(&self) -> RawFd {
        self.events.fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        let seen = self.events.drain()?;
        if seen.routes || seen.links {
            // What cannot be put right now is tried again at the next change.
            let _ = self.plan.reconcile();
        }
        Ok(())
    }

    fn fail(&mut self, _error: &io::Error) {}
}

#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
pub(crate) use tabled::Table;

#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
mod tabled {
    use std::net::IpAddr;

    use super::*;
    use crate::links::Kind as LinkKind;
    use crate::sys::links;

    /// A routing table with the routes of the main table but those into one interface, for as
    /// long as it is to be kept.
    pub(crate) struct Table {
        plan: Arc<Plan>,
        registration: Registration,
    }

    struct Plan {
        /// The interface whose routes are left out.
        link: u32,
        table: u32,
    }

    /// Whether the destinations of a route are ones a socket is sent around the interface
    /// for: those of one link alone and those of groups are not.
    fn far(net: &ipnet::IpNet) -> bool {
        match net.addr() {
            IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_multicast() && !ip.is_loopback(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local() && !ip.is_multicast() && !ip.is_loopback(),
        }
    }

    impl Plan {
        /// The routes the table is to have, as the main table is now.
        fn wanted(&self) -> io::Result<Vec<Route>> {
            let links = links::list()?;
            let loopback = |index: u32| links.iter().any(|link| link.index == index && link.kind == LinkKind::Loopback);
            let copied = |route: &Route| {
                // FreeBSD reaches the neighbors of an interface by a route to the interface,
                // which is copied; OpenBSD by a route that makes one for each neighbor, which
                // a table other than the interface's own cannot hold.
                let kept = route.gateway.is_some() || cfg!(target_os = "freebsd");
                kept && route.link != Some(self.link)
                    && route.link.is_none_or(|index| !loopback(index))
                    && matches!(route.kind, Kind::Unicast | Kind::Blackhole | Kind::Unreachable | Kind::Prohibit)
                    && route.origin != OURS
                    && far(&route.destination)
            };
            let main = routes::list_table(routes::MAIN)?;
            Ok(main
                .iter()
                .filter(|route| copied(route))
                .map(|route| {
                    let mut copy = Route::new(route.destination).table(self.table).origin(OURS).kind(route.kind).metric(route.metric);
                    copy.gateway = route.gateway;
                    copy.link = route.link;
                    copy.mtu = route.mtu;
                    copy
                })
                .collect())
        }

        /// The routes of this module that the table has.
        fn kept(&self) -> io::Result<Vec<Route>> {
            // A table FreeBSD does not have yet holds nothing.
            #[cfg(target_os = "freebsd")]
            if !super::super::tables()?.contains(&self.table) {
                return Ok(Vec::new());
            }
            match routes::list_table(self.table) {
                Ok(routes) => Ok(routes.into_iter().filter(|route| route.origin == OURS).collect()),
                // OpenBSD makes a table with its first route.
                Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(Vec::new()),
                Err(error) => Err(error),
            }
        }

        fn clear(&self) -> io::Result<()> {
            for route in self.kept()? {
                remove(&route)?;
            }
            Ok(())
        }
    }

    impl Reconcile for Plan {
        fn reconcile(&self) -> io::Result<()> {
            let wanted = self.wanted()?;
            let kept = self.kept()?;
            for route in &kept {
                if !wanted.iter().any(|other| place(other) == place(route)) {
                    remove(route)?;
                }
            }
            // A router is reached through a route to its link, which comes first.
            let (direct, through): (Vec<&Route>, Vec<&Route>) = wanted.iter().partition(|route| route.gateway.is_none());
            for route in direct.into_iter().chain(through) {
                if !kept.iter().any(|other| place(other) == place(route)) {
                    add(route)?;
                }
            }
            Ok(())
        }
    }

    /// Makes sure the system has the table.
    #[cfg(target_os = "freebsd")]
    fn provide(table: u32) -> io::Result<()> {
        if super::super::tables()?.contains(&table) {
            return Ok(());
        }
        // The tables are numbered from 0, and their number only grows.
        let count = libc::c_int::try_from(table).ok().and_then(|table| table.checked_add(1)).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no such routing table"))?;
        // SAFETY: the name ends with a NUL, and the value is readable for its size.
        match unsafe { libc::sysctlbyname(c"net.fibs".as_ptr(), std::ptr::null_mut(), std::ptr::null_mut(), (&raw const count).cast(), size_of::<libc::c_int>()) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// OpenBSD makes a table with its first route. One that is there has to be of the
    /// interfaces the main table is of: a table of other interfaces reaches no router of
    /// these.
    #[cfg(target_os = "openbsd")]
    fn provide(table: u32) -> io::Result<()> {
        const NET_RT_TABLE: libc::c_int = 5;
        let mut name = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, NET_RT_TABLE, table as libc::c_int];
        // The table's number and that of the group of interfaces it belongs to.
        let mut told = [0u32; 2];
        let mut length = size_of_val(&told);
        // SAFETY: `told` is writable for `length` bytes.
        if unsafe { libc::sysctl(name.as_mut_ptr(), name.len() as libc::c_uint, told.as_mut_ptr().cast(), &mut length, std::ptr::null_mut(), 0) } != 0 {
            return match io::Error::last_os_error() {
                error if error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
                error => Err(error),
            };
        }
        if told[1] != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("the routing table {table} is of the routing domain {}", told[1])));
        }
        Ok(())
    }

    impl Table {
        /// Fills the table `table` and keeps it as the main table changes.
        pub fn install(link: u32, table: u32) -> io::Result<Table> {
            if table == routes::MAIN {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "the main table cannot lead around what its own routes say"));
            }
            provide(table).map_err(|error| io::Error::new(error.kind(), format!("making the routing table {table}: {error}")))?;
            let plan = Arc::new(Plan { link, table });
            // Listening begins before the first look at the system, so that no change falls
            // between the two.
            let events = Events::new()?;
            if let Err(error) = plan.reconcile() {
                let _ = plan.clear();
                return Err(error);
            }
            let registration = poller::register(Keeper { events, plan: plan.clone() })?;
            Ok(Table { plan, registration })
        }

        pub fn table(&self) -> u32 {
            self.plan.table
        }

        /// Removes the routes an earlier run left in the table.
        pub fn clear(table: u32) -> io::Result<()> {
            Plan { link: 0, table }.clear()
        }

        pub fn remove(self) -> io::Result<()> {
            // Nothing puts the routes back once the keeper is gone.
            drop(self.registration);
            self.plan.clear()
        }
    }
}

/// The route to `destination` that leads around `link`, as `all` routes of the host are; none
/// if the destination is reached another way already.
#[cfg(any(target_os = "netbsd", test))]
fn around(link: u32, destination: std::net::IpAddr, all: &[Route]) -> io::Result<Option<Route>> {
    let to = |route: &&Route| route.kind == Kind::Unicast && route.origin != OURS && route.destination.contains(&destination);
    // The route with the longest prefix is the one the system takes.
    let taken = all.iter().filter(to).max_by_key(|route| route.destination.prefix_len());
    if taken.is_none_or(|route| route.link != Some(link)) {
        return Ok(None);
    }
    let other = all.iter().filter(to).filter(|route| route.link != Some(link)).max_by_key(|route| route.destination.prefix_len());
    let Some(other) = other else {
        return Err(io::Error::new(io::ErrorKind::NetworkUnreachable, format!("the host has no route to {destination} besides the interface")));
    };
    let whole = if destination.is_ipv4() { 32 } else { 128 };
    let mut route = Route::new(ipnet::IpNet::new(destination, whole).expect("the length of an address")).origin(OURS);
    route.gateway = other.gateway;
    route.link = other.link;
    Ok(Some(route))
}

#[cfg(target_os = "netbsd")]
pub(crate) use hosted::Hosts;

#[cfg(target_os = "netbsd")]
mod hosted {
    use std::collections::BTreeMap;
    use std::net::IpAddr;
    use std::sync::Mutex;

    use super::*;

    /// The routes of single destinations around one interface, for as long as sockets need
    /// them.
    pub(crate) struct Hosts {
        plan: Arc<Plan>,
        registration: Registration,
    }

    struct Plan {
        /// The interface the routes lead around.
        link: u32,
        /// For each destination, how many sockets need its route, and the route it has; none
        /// for a destination that is reached another way as the routes are.
        kept: Mutex<BTreeMap<IpAddr, (usize, Option<Route>)>>,
    }

    /// Keeps the route of one destination until dropped.
    pub(crate) struct Host {
        plan: Arc<Plan>,
        destination: IpAddr,
    }

    impl Plan {
        fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<IpAddr, (usize, Option<Route>)>> {
            self.kept.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
        }
    }

    impl Reconcile for Plan {
        /// Has each destination go through the router that leads to it now.
        fn reconcile(&self) -> io::Result<()> {
            let all = routes::list()?;
            let mut kept = self.lock();
            for (destination, (_, route)) in kept.iter_mut() {
                let wanted = around(self.link, *destination, &all).unwrap_or(None);
                if route.as_ref().map(place) == wanted.as_ref().map(place) {
                    continue;
                }
                if let Some(old) = route.take() {
                    remove(&old)?;
                }
                if let Some(new) = &wanted {
                    add(new)?;
                }
                *route = wanted;
            }
            Ok(())
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let mut kept = self.plan.lock();
            if let Some((count, route)) = kept.get_mut(&self.destination) {
                *count -= 1;
                if *count == 0 {
                    if let Some(route) = route {
                        let _ = routes::remove(route);
                    }
                    kept.remove(&self.destination);
                }
            }
        }
    }

    /// Removes the routes of single destinations an earlier run left.
    fn clear() -> io::Result<()> {
        for route in routes::list()? {
            if route.origin == OURS && route.destination.prefix_len() == route.destination.max_prefix_len() {
                remove(&route)?;
            }
        }
        Ok(())
    }

    impl Hosts {
        pub fn install(link: u32) -> io::Result<Hosts> {
            clear()?;
            let plan = Arc::new(Plan { link, kept: Mutex::new(BTreeMap::new()) });
            let registration = poller::register(Keeper { events: Events::new()?, plan: plan.clone() })?;
            Ok(Hosts { plan, registration })
        }

        /// Has `destination` reached around the interface until what is returned is dropped.
        pub fn keep(&self, destination: IpAddr) -> io::Result<Host> {
            let mut kept = self.plan.lock();
            match kept.get_mut(&destination) {
                Some((count, _)) => *count += 1,
                None => {
                    let route = around(self.plan.link, destination, &routes::list()?)?;
                    if let Some(route) = &route {
                        add(route)?;
                    }
                    kept.insert(destination, (1, route));
                }
            }
            Ok(Host { plan: self.plan.clone(), destination })
        }

        pub fn remove(self) -> io::Result<()> {
            // Nothing puts the routes back once the keeper is gone.
            drop(self.registration);
            let mut kept = self.plan.lock();
            for (_, route) in std::mem::take(&mut *kept).into_values() {
                if let Some(route) = route {
                    remove(&route)?;
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(destination: &str, link: u32, gateway: Option<&str>) -> Route {
        let route = Route::new(destination.parse().unwrap()).link(link);
        match gateway {
            Some(gateway) => route.gateway(gateway.parse().unwrap()),
            None => route,
        }
    }

    /// The routes of a host whose interface 9 took the traffic of every destination.
    fn routes() -> Vec<Route> {
        vec![
            route("0.0.0.0/0", 2, Some("192.0.2.1")),
            route("192.0.2.0/24", 2, None),
            route("198.51.100.0/24", 3, Some("192.0.2.77")),
            route("0.0.0.0/1", 9, None),
            route("128.0.0.0/1", 9, None),
            route("198.51.100.128/25", 9, None),
            route("::/1", 9, None),
        ]
    }

    #[test]
    fn a_destination_the_interface_took_goes_through_the_router_it_went_through() {
        let found = |destination: &str| around(9, destination.parse().unwrap(), &routes()).unwrap().map(|route| (route.destination.to_string(), route.gateway.map(|ip| ip.to_string()), route.link));
        assert_eq!(found("203.0.113.5"), Some(("203.0.113.5/32".to_owned(), Some("192.0.2.1".to_owned()), Some(2))));
        // The route with the longest prefix among the others is the one that led there.
        assert_eq!(found("198.51.100.200"), Some(("198.51.100.200/32".to_owned(), Some("192.0.2.77".to_owned()), Some(3))));
        // What another route reaches before the interface needs nothing.
        assert_eq!(found("192.0.2.9"), None);
        assert_eq!(found("198.51.100.9"), None);
    }

    #[test]
    fn a_destination_nothing_else_leads_to_is_refused() {
        let refused = around(9, "2001:db8::1".parse().unwrap(), &routes()).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::NetworkUnreachable);
    }

    #[test]
    fn a_route_of_a_destination_of_its_own_does_not_count() {
        let mut routes = routes();
        routes.push(route("203.0.113.5/32", 2, Some("192.0.2.1")).origin(OURS));
        let found = around(9, "203.0.113.5".parse().unwrap(), &routes).unwrap().expect("a route around the interface");
        assert_eq!((found.gateway, found.link, found.origin), (Some("192.0.2.1".parse().unwrap()), Some(2), OURS));
    }
}
