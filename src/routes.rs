//! The routes of the host.

use std::io;
use std::net::IpAddr;

use ipnet::IpNet;

use crate::sys;
use crate::watch::{Item, Watcher};

/// The table a lookup without policy rules uses, and the only table of a system that has no
/// others: Linux's `main`, routing table 0 of OpenBSD, FIB 0 of FreeBSD.
pub const MAIN: u32 = sys::routes::MAIN;

/// What the system does with a packet that a route matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Kind {
    /// Sends it on, to the gateway or to the destination itself on the route's interface.
    Unicast,
    /// Takes it as one for this host.
    Local,
    /// Takes it as a broadcast for this host, and sends it as one.
    Broadcast,
    /// Sends it to the members of a group.
    Multicast,
    /// Drops it without a word.
    Blackhole,
    /// Drops it and answers that the destination cannot be reached.
    Unreachable,
    /// Drops it and answers that reaching the destination is not allowed.
    Prohibit,
    /// Looks on as if the table did not match: Linux's `throw`.
    Throw,
    /// Something else.
    Other,
}

/// Who made a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Origin {
    /// The system, for an address or an interface it has.
    Kernel,
    /// Whoever configured the host while it started.
    Boot,
    /// An administrator or a program, by hand.
    Static,
    /// A DHCP client.
    Dhcp,
    /// A router's advertisement.
    RouterAdvertisement,
    /// A redirect from a router.
    Redirect,
    /// Another source, by the number Linux keeps for it: a routing daemon, or a program that
    /// marks its routes with a number of its own to find them again. The systems descended
    /// from BSD keep the numbers 1 and 2, as two flags of a route. Systems that keep no such
    /// number never report it and take it as [`Origin::Static`].
    Other(u8),
}

/// One of several next hops of a route.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub struct Hop {
    /// The router that packets go to, or none for destinations on the interface's own link.
    pub gateway: Option<IpAddr>,
    /// The interface that packets leave through.
    pub link: Option<u32>,
    /// The share of this hop among the others.
    pub weight: u32,
}

/// A route as the system has it, or as it is to be added.
///
/// ```
/// let route = hostnet::routes::Route::new("192.0.2.0/24".parse().unwrap()).gateway("10.0.0.1".parse().unwrap()).metric(50);
/// assert_eq!(route.table, hostnet::routes::MAIN);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Route {
    /// The destinations the route is for.
    pub destination: IpNet,
    /// The router that packets go to, or none for destinations on the interface's own link.
    pub gateway: Option<IpAddr>,
    /// The interface that packets leave through.
    pub link: Option<u32>,
    /// The address the host prefers to send from when it uses the route.
    pub source: Option<IpAddr>,
    /// The route's cost among routes to the same destinations; the lowest wins. Systems that
    /// keep no cost per route report 0.
    pub metric: u32,
    /// The table the route is in.
    pub table: u32,
    /// What the system does with a packet the route matches.
    pub kind: Kind,
    /// Who made the route.
    pub origin: Origin,
    /// The largest packet towards these destinations, where the route says so.
    pub mtu: Option<u32>,
    /// Every next hop of a route that has more than one; `gateway` and `link` are those of the
    /// first. Empty for a route with one next hop.
    pub hops: Vec<Hop>,
}

impl Route {
    /// A route to `destination` in the main table, by hand, to be given a gateway, an
    /// interface or both.
    pub fn new(destination: IpNet) -> Route {
        Route {
            destination: destination.trunc(),
            gateway: None,
            link: None,
            source: None,
            metric: 0,
            table: MAIN,
            kind: Kind::Unicast,
            origin: Origin::Static,
            mtu: None,
            hops: Vec::new(),
        }
    }

    /// The route through this router.
    pub fn gateway(mut self, gateway: IpAddr) -> Route {
        self.gateway = Some(gateway);
        self
    }

    /// The route through this interface.
    pub fn link(mut self, index: u32) -> Route {
        self.link = Some(index);
        self
    }

    /// The route with a preferred address to send from.
    pub fn source(mut self, source: IpAddr) -> Route {
        self.source = Some(source);
        self
    }

    /// The route with this cost.
    pub fn metric(mut self, metric: u32) -> Route {
        self.metric = metric;
        self
    }

    /// The route in this table.
    pub fn table(mut self, table: u32) -> Route {
        self.table = table;
        self
    }

    /// The route doing this with the packets it matches.
    pub fn kind(mut self, kind: Kind) -> Route {
        self.kind = kind;
        self
    }

    /// The route made by this source.
    pub fn origin(mut self, origin: Origin) -> Route {
        self.origin = origin;
        self
    }

    /// The route with this largest packet.
    pub fn mtu(mut self, mtu: u32) -> Route {
        self.mtu = Some(mtu);
        self
    }

    /// Whether the route is for every destination of its family.
    pub fn is_default(&self) -> bool {
        self.destination.prefix_len() == 0
    }
}

/// What tells a route from every other: two routes that differ in any of these are two routes
/// to the system too.
impl Item for Route {
    type Key = (u32, IpNet, u32, Option<u32>, Option<IpAddr>, Option<IpAddr>);

    fn key(&self) -> Self::Key {
        (self.table, self.destination, self.metric, self.link, self.gateway, self.source)
    }
}

/// Every route of the host, of every table: by table, then by destination.
pub fn list() -> io::Result<Vec<Route>> {
    let mut routes = sys::routes::list()?;
    routes.sort_unstable_by_key(Item::key);
    Ok(routes)
}

/// Adds a route. Fails if the system has a route to the same destinations with the same cost
/// in the same table.
pub fn add(route: &Route) -> io::Result<()> {
    sys::routes::add(route).map_err(|error| io::Error::new(error.kind(), format!("adding the route to {}: {error}", route.destination)))
}

/// Adds a route, in place of the route to the same destinations with the same cost in the
/// same table if the system has one.
pub fn replace(route: &Route) -> io::Result<()> {
    sys::routes::replace(route).map_err(|error| io::Error::new(error.kind(), format!("replacing the route to {}: {error}", route.destination)))
}

/// Removes the route that `route` describes: the one to its destinations in its table that
/// has its gateway, interface and cost, as far as `route` names them.
pub fn remove(route: &Route) -> io::Result<()> {
    sys::routes::remove(route).map_err(|error| io::Error::new(error.kind(), format!("removing the route to {}: {error}", route.destination)))
}

/// The route the system would send a packet to `destination` by, with the address it would
/// send from as the route's `source`.
pub fn lookup(destination: IpAddr) -> io::Result<Route> {
    Lookup::new(destination).run()
}

/// A question to the system: by which route would a packet go?
#[derive(Debug, Clone)]
pub struct Lookup {
    pub(crate) destination: IpAddr,
    pub(crate) source: Option<IpAddr>,
    pub(crate) link: Option<u32>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) mark: Option<u32>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) uid: Option<u32>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) input: Option<u32>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) port: Option<(crate::Protocol, u16)>,
}

impl Lookup {
    /// A packet to `destination`.
    pub fn new(destination: IpAddr) -> Lookup {
        Lookup {
            destination,
            source: None,
            link: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            mark: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            uid: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            input: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            port: None,
        }
    }

    /// The packet comes from this address of the host.
    pub fn source(mut self, source: IpAddr) -> Lookup {
        self.source = Some(source);
        self
    }

    /// The packet is of a socket bound to this interface.
    pub fn link(mut self, index: u32) -> Lookup {
        self.link = Some(index);
        self
    }

    /// The packet carries this mark, which policy rules match.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn mark(mut self, mark: u32) -> Lookup {
        self.mark = Some(mark);
        self
    }

    /// The packet is of a socket of this user, which policy rules match.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn uid(mut self, uid: u32) -> Lookup {
        self.uid = Some(uid);
        self
    }

    /// The packet arrived on this interface from the source that was named, and the host is
    /// to forward it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn input(mut self, index: u32) -> Lookup {
        self.input = Some(index);
        self
    }

    /// The packet goes to this port, which policy rules match.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn port(mut self, protocol: crate::Protocol, port: u16) -> Lookup {
        self.port = Some((protocol, port));
        self
    }

    /// Asks the system.
    pub fn run(&self) -> io::Result<Route> {
        sys::routes::lookup(self).map_err(|error| io::Error::new(error.kind(), format!("looking up the route to {}: {error}", self.destination)))
    }
}

/// Watches the routes of every table.
pub fn watch() -> io::Result<Watcher<Route>> {
    sys::routes::watch()
}
