//! The default route of the host, followed as it changes.

use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use crate::Family;
use crate::links::{self, Kind, Link};
use crate::routes::{self, Route};
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::rules::{self, Action, Rule};
use crate::watch::{Watcher, block_on};

/// Where packets leave the host when no route names their destination.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DefaultRoute {
    /// The interface they leave through.
    pub link: u32,
    /// The router they go to, or none on a link that reaches every destination itself.
    pub gateway: Option<IpAddr>,
}

impl DefaultRoute {
    /// A default route through the interface with this index, to no router.
    pub fn new(link: u32) -> DefaultRoute {
        DefaultRoute { link, gateway: None }
    }

    /// The default route through this router.
    pub fn gateway(mut self, gateway: IpAddr) -> DefaultRoute {
        self.gateway = Some(gateway);
        self
    }
}

/// The default routes of both families, IPv4 first.
type Defaults = [Option<DefaultRoute>; 2];

/// Follows the default route of each family: the default route with the lowest cost through
/// an interface that is up, has its link, is not the loopback and was not excluded.
///
/// On Linux and Android the policy rules say which routing tables count. The rules are gone
/// through in the order the system tries them for a packet of this process that has no mark
/// and no source address yet, comes from a socket bound to no interface and goes to no
/// destination a rule names; the first table that has such a default route gives it. The rules
/// a [`Divert`](crate::Divert) made are passed over.
///
/// A program that sends the host's traffic into an interface of its own excludes that
/// interface, and learns here through which interface its own packets reach the network.
///
/// [`Monitor::default_route`] is as the host is at that moment. [`Monitor::changed`] waits
/// until a default route is no longer what this monitor last reported through it. A clone
/// follows the same host and waits on its own.
///
/// ```no_run
/// # async fn example() -> std::io::Result<()> {
/// let mut monitor = hostnet::Monitor::builder().build()?;
/// loop {
///     println!("{:?}", monitor.default_route(hostnet::Family::V4));
///     monitor.changed().await?;
/// }
/// # }
/// ```
///
/// Where the system tells a program of its default route through its frameworks alone, as
/// Android tells an application and iOS a packet tunnel provider, the program tells the
/// monitor: see [`Monitor::reported`].
pub struct Monitor {
    from: Source,
    seen: Defaults,
}

/// Where a monitor has its default routes from.
#[derive(Clone)]
enum Source {
    /// The interfaces, the routes and the rules of the host, which it watches.
    Host(Arc<Core>),
    /// What the program reports.
    Reports(Arc<Reports>),
}

/// The default routes a program reported, and the tasks that wait for the next report.
struct Reports {
    state: Mutex<(Defaults, Vec<std::task::Waker>)>,
}

/// Tells a [`Monitor`] made with [`Monitor::reported`] what the default routes are. A clone
/// tells the same monitor.
#[derive(Clone)]
pub struct Reporter {
    reports: Arc<Reports>,
}

impl std::fmt::Debug for Reporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reporter").finish_non_exhaustive()
    }
}

impl Reports {
    fn lock(&self) -> std::sync::MutexGuard<'_, (Defaults, Vec<std::task::Waker>)> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Reporter {
    /// The default route of `family` is now `route`, or the host has none. What is the same
    /// as it was is no change.
    pub fn set(&self, family: Family, route: Option<DefaultRoute>) {
        let mut state = self.reports.lock();
        if state.0[family as usize] == route {
            return;
        }
        state.0[family as usize] = route;
        let wakers = std::mem::take(&mut state.1);
        drop(state);
        for waker in wakers {
            waker.wake();
        }
    }
}

struct Core {
    links: Watcher<Link>,
    routes: Watcher<Route>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    rules: Watcher<Rule>,
    excluded: Vec<u32>,
    /// The default routes as they were when the interfaces, the routes and the rules had
    /// changed this many times.
    known: Mutex<Option<([u64; 3], Defaults)>>,
}

/// What a [`Monitor`] is made with.
#[derive(Debug, Default)]
pub struct Builder {
    excluded: Vec<u32>,
}

impl Builder {
    /// Leaves the default routes through this interface out.
    pub fn exclude(mut self, index: u32) -> Builder {
        self.excluded.push(index);
        self
    }

    /// Begins to follow the host.
    pub fn build(self) -> io::Result<Monitor> {
        let core = Core {
            links: links::watch()?,
            routes: routes::watch()?,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            rules: rules::watch()?,
            excluded: self.excluded,
            known: Mutex::new(None),
        };
        let seen = core.defaults();
        Ok(Monitor { from: Source::Host(Arc::new(core)), seen })
    }
}

impl Source {
    fn defaults(&self) -> Defaults {
        match self {
            Source::Host(core) => core.defaults(),
            Source::Reports(reports) => reports.lock().0.clone(),
        }
    }

    /// Has the task of `waker` woken when a default route may have changed.
    fn listen(&self, waker: &std::task::Waker) {
        match self {
            Source::Host(core) => core.listen(waker),
            Source::Reports(reports) => {
                let mut state = reports.lock();
                if !state.1.iter().any(|other| other.will_wake(waker)) {
                    state.1.push(waker.clone());
                }
            }
        }
    }

    /// What ended the following of the host, if something did.
    fn failure(&self) -> Option<io::Error> {
        match self {
            Source::Host(core) => core.failure(),
            Source::Reports(_) => None,
        }
    }
}

impl Core {
    /// How many times the interfaces, the routes and the rules have changed.
    fn generations(&self) -> [u64; 3] {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let rules = self.rules.shared().generation();
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let rules = 0;
        [self.links.shared().generation(), self.routes.shared().generation(), rules]
    }

    fn defaults(&self) -> Defaults {
        let mut known = self.known.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        // Read before the sets: a change that comes meanwhile makes the next reading new.
        let generations = self.generations();
        if let Some((at, defaults)) = &*known
            && *at == generations
        {
            return defaults.clone();
        }
        let links = self.links.snapshot();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let defaults = {
            let rules = self.rules.snapshot();
            // SAFETY: the call takes nothing and cannot fail.
            let user = unsafe { libc::geteuid() };
            self.routes.shared().read(|routes| by_rules(&links, routes, &rules, &self.excluded, user))
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let defaults = self.routes.shared().read(|routes| {
            let routes: Vec<&Route> = routes.collect();
            [Family::V4, Family::V6].map(|family| lowest(&links, &self.excluded, family, routes.iter().copied()))
        });
        *known = Some((generations, defaults.clone()));
        defaults
    }

    /// Has the task of `waker` woken when something a default route comes from changes.
    fn listen(&self, waker: &std::task::Waker) {
        self.links.shared().listen(waker);
        self.routes.shared().listen(waker);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.rules.shared().listen(waker);
    }

    /// What ended the following of the host, if something did.
    fn failure(&self) -> Option<io::Error> {
        let failure = self.links.shared().failure().or_else(|| self.routes.shared().failure());
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let failure = failure.or_else(|| self.rules.shared().failure());
        failure
    }
}

/// The default route of `family` that comes first among `routes`.
fn lowest<'a>(links: &[Link], excluded: &[u32], family: Family, routes: impl Iterator<Item = &'a Route>) -> Option<DefaultRoute> {
    let usable = |index: u32| {
        links.iter().find(|link| link.index == index && link.up && link.running && link.kind != Kind::Loopback).filter(|_| !excluded.contains(&index))
    };
    let mut best: Option<(Rank, DefaultRoute)> = None;
    for route in routes {
        if !route.is_default() || route.kind != routes::Kind::Unicast || Family::of(&route.destination.addr()) != family {
            continue;
        }
        let Some(link) = route.link.and_then(usable) else {
            continue;
        };
        let cost = u64::from(route.metric) + u64::from(link.metrics[family as usize]);
        let rank = (route.table != routes::MAIN, cost, link.index);
        if best.as_ref().is_none_or(|(other, _)| rank < *other) {
            best = Some((rank, DefaultRoute { link: link.index, gateway: route.gateway }));
        }
    }
    best.map(|(_, route)| route)
}

/// What puts one default route before another: a route of the main table before one of
/// another table, which a system keeps for packets bound to one interface; then the lower
/// cost, the route's and its interface's together; then the interface that has been there
/// longer.
type Rank = (bool, u64, u32);

/// The default route of each family as the rules lead to it, for a packet of `user`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn by_rules(links: &[Link], routes: &mut dyn Iterator<Item = &Route>, rules: &[Rule], excluded: &[u32], user: u32) -> Defaults {
    let routes: Vec<&Route> = routes.filter(|route| route.is_default()).collect();
    [Family::V4, Family::V6].map(|family| {
        let mut rules: Vec<&Rule> = rules.iter().filter(|rule| rule.family == family && rule.origin != crate::sys::divert::ORIGIN).collect();
        rules.sort_by_key(|rule| rule.priority);
        let mut next = 0;
        while let Some(rule) = rules.get(next) {
            next += 1;
            if !applies(rule, user) {
                continue;
            }
            match rule.action {
                // A table whose default route the rule does not take gives none.
                Action::Table(_) if rule.suppress_prefix_length.is_some() => {}
                Action::Table(table) => {
                    let found = lowest(links, excluded, family, routes.iter().copied().filter(|route| route.table == table));
                    if found.is_some() {
                        return found;
                    }
                }
                // The system goes on with the first rule of that priority, which comes after
                // this one, and passes a rule over that names a priority no rule has.
                Action::Goto(priority) => {
                    if let Some(target) = rules.iter().position(|other| other.priority == priority).filter(|target| *target >= next) {
                        next = target;
                    }
                }
                Action::Nop => {}
                Action::Blackhole | Action::Unreachable | Action::Prohibit => return None,
            }
        }
        None
    })
}

/// Whether a rule matches a packet of `user` that has no mark and no source address yet,
/// comes from a socket bound to no interface, and goes to a destination, a protocol and
/// ports that no rule names.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn applies(rule: &Rule, user: u32) -> bool {
    // The source address of such a packet of IPv4 is all zeros; one of IPv6 meets no rule
    // that names a source.
    let from = rule.from.is_none_or(|net| match net {
        ipnet::IpNet::V4(net) => net.contains(&std::net::Ipv4Addr::UNSPECIFIED),
        ipnet::IpNet::V6(net) => net.prefix_len() == 0,
    });
    let met = from
        && rule.to.is_none_or(|net| net.prefix_len() == 0)
        && rule.input.as_deref().is_none_or(|name| name == "lo")
        && rule.output.is_none()
        && rule.mark.is_none_or(|(value, mask)| value & mask == 0)
        && rule.users.as_ref().is_none_or(|users| users.contains(&user))
        && rule.protocol.is_none()
        && rule.source_ports.is_none()
        && rule.destination_ports.is_none();
    met != rule.invert
}

impl Monitor {
    /// What a monitor is made with.
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// A monitor that is told its default routes, with what tells it: for a program that
    /// learns them from the frameworks of its system, where the system lets it watch neither
    /// its interfaces nor its routes. An application of Android reports the interface and
    /// the routes of the network that `ConnectivityManager` calls back with; a packet tunnel
    /// provider of iOS, the interface of the path it is told of.
    ///
    /// The monitor begins without a default route, and excludes nothing: what is reported
    /// is what it tells.
    ///
    /// ```
    /// use hostnet::{DefaultRoute, Family, Monitor};
    /// let (monitor, reporter) = Monitor::reported();
    /// reporter.set(Family::V4, Some(DefaultRoute::new(7).gateway("192.0.2.1".parse().unwrap())));
    /// assert_eq!(monitor.default_route(Family::V4).unwrap().link, 7);
    /// ```
    pub fn reported() -> (Monitor, Reporter) {
        let reports = Arc::new(Reports { state: Mutex::new(([None, None], Vec::new())) });
        (Monitor { from: Source::Reports(reports.clone()), seen: [None, None] }, Reporter { reports })
    }

    /// The default route of a family as the host is now.
    pub fn default_route(&self, family: Family) -> Option<DefaultRoute> {
        let [v4, v6] = self.from.defaults();
        match family {
            Family::V4 => v4,
            Family::V6 => v6,
        }
    }

    /// The interface with this index as it is now. A monitor that is told its default
    /// routes asks the system at this moment, and has none where the system refuses.
    pub fn link(&self, index: u32) -> Option<Link> {
        match &self.from {
            Source::Host(core) => core.links.shared().get(&index),
            Source::Reports(_) => links::get(index).ok(),
        }
    }

    /// Every interface of the host as it is now. A monitor that is told its default routes
    /// asks the system at this moment, and has none where the system refuses.
    pub fn links(&self) -> Vec<Link> {
        match &self.from {
            Source::Host(core) => core.links.snapshot(),
            Source::Reports(_) => links::list().unwrap_or_default(),
        }
    }

    /// Waits until a default route is no longer what this monitor last reported here; at
    /// first, what it was when the monitor was made.
    pub async fn changed(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_changed(cx)).await
    }

    /// Whether a default route changed, or `Pending` with the task of `cx` woken when one
    /// may have.
    pub fn poll_changed(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Listening comes before reading, so that a change after the reading wakes the task.
        self.from.listen(cx.waker());
        let now = self.from.defaults();
        if now != self.seen {
            self.seen = now;
            return Poll::Ready(Ok(()));
        }
        match self.from.failure() {
            Some(error) => Poll::Ready(Err(error)),
            None => Poll::Pending,
        }
    }

    /// Waits until a default route changed, blocking the thread.
    pub fn blocking_changed(&mut self) -> io::Result<()> {
        block_on(|cx| self.poll_changed(cx))
    }
}

impl Clone for Monitor {
    fn clone(&self) -> Monitor {
        Monitor { from: self.from.clone(), seen: self.seen.clone() }
    }
}

#[cfg(test)]
mod tests {
    use ipnet::IpNet;

    use super::*;

    fn link(index: u32, kind: Kind, running: bool) -> Link {
        Link {
            index,
            name: format!("link{index}"),
            kind,
            up: true,
            running,
            point_to_point: false,
            broadcast: true,
            multicast: true,
            mtu: 1500,
            metrics: [0, 0],
            hardware_address: Vec::new(),
            addresses: Vec::new(),
        }
    }

    fn route(destination: &str, link: u32, gateway: Option<&str>, metric: u32) -> Route {
        let route = Route::new(destination.parse::<IpNet>().unwrap()).link(link).metric(metric);
        match gateway {
            Some(gateway) => route.gateway(gateway.parse().unwrap()),
            None => route,
        }
    }

    type Found = [Option<(u32, Option<String>)>; 2];

    fn told(defaults: Defaults) -> Found {
        defaults.map(|found| found.map(|route| (route.link, route.gateway.map(|ip| ip.to_string()))))
    }

    /// The default routes of a host that has the rules a Linux system begins with.
    fn defaults(links: &[Link], routes: &[Route], excluded: &[u32]) -> Found {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let found = {
            let rules: Vec<Rule> = [Family::V4, Family::V6]
                .into_iter()
                .flat_map(|family| [(0, 255), (32766, routes::MAIN), (32767, 253)].map(|(priority, table)| Rule::new(family, priority, Action::Table(table))))
                .collect();
            by_rules(links, &mut routes.iter(), &rules, excluded, 0)
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let found = [Family::V4, Family::V6].map(|family| lowest(links, excluded, family, routes.iter()));
        told(found)
    }

    #[test]
    fn the_lowest_cost_wins_in_each_family() {
        let links = [link(1, Kind::Loopback, true), link(2, Kind::Ethernet, true), link(3, Kind::Ethernet, true), link(4, Kind::Ip, true)];
        let routes = [
            route("0.0.0.0/0", 2, Some("192.0.2.1"), 100),
            route("0.0.0.0/0", 3, Some("198.51.100.1"), 50),
            route("10.0.0.0/8", 4, None, 0),
            route("::/0", 4, None, 1024),
            route("::/0", 2, Some("fe80::1"), 2048),
        ];
        assert_eq!(defaults(&links, &routes, &[]), [Some((3, Some("198.51.100.1".to_owned()))), Some((4, None))]);
    }

    #[test]
    fn excluded_interfaces_do_not_count() {
        let links = [link(2, Kind::Ethernet, true), link(3, Kind::Ip, true)];
        let routes = [route("0.0.0.0/0", 3, None, 0), route("0.0.0.0/0", 2, Some("192.0.2.1"), 100), route("::/0", 3, None, 0)];
        assert_eq!(defaults(&links, &routes, &[3]), [Some((2, Some("192.0.2.1".to_owned()))), None]);
    }

    #[test]
    fn interfaces_without_a_link_do_not_count() {
        let mut down = link(2, Kind::Ethernet, true);
        down.up = false;
        let links = [down, link(3, Kind::Ethernet, false), link(4, Kind::Ethernet, true), link(1, Kind::Loopback, true)];
        let routes = [
            route("0.0.0.0/0", 1, None, 0),
            route("0.0.0.0/0", 2, Some("192.0.2.1"), 1),
            route("0.0.0.0/0", 3, Some("192.0.2.1"), 2),
            route("0.0.0.0/0", 4, Some("192.0.2.1"), 3),
            route("0.0.0.0/0", 9, Some("192.0.2.1"), 0),
        ];
        assert_eq!(defaults(&links, &routes, &[]), [Some((4, Some("192.0.2.1".to_owned()))), None]);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod led_by_rules {
        use super::*;

        fn rule(priority: u32, action: Action) -> Rule {
            Rule::new(Family::V4, priority, action)
        }

        fn found(rules: &[Rule], routes: &[Route], excluded: &[u32], user: u32) -> Option<u32> {
            let links = [link(1, Kind::Loopback, true), link(2, Kind::Ethernet, true), link(3, Kind::Ethernet, true), link(4, Kind::Ip, true)];
            let [v4, v6] = told(by_rules(&links, &mut routes.iter(), rules, excluded, user));
            assert_eq!(v6, None);
            v4.map(|(link, _)| link)
        }

        /// The rules of an Android system whose default network is the interface 3, with
        /// the tables 1002 and 1003 of the interfaces 2 and 3.
        #[test]
        fn the_table_of_the_default_network_gives_the_route() {
            let rules = [
                rule(0, Action::Table(255)),
                rule(10_000, Action::Table(97)).mark(0xc0000, 0xd0000),
                rule(11_000, Action::Table(1002)).input("lo").output("link2").users(0..=0),
                rule(16_000, Action::Table(1002)).mark(0x10063, 0x1ffff).input("lo"),
                rule(17_000, Action::Table(1002)).input("lo").output("link2"),
                rule(18_000, Action::Table(98)).mark(0, 0x10000),
                rule(23_000, Action::Table(1002)).mark(0x64, 0x1ffff).input("lo"),
                rule(31_000, Action::Table(1003)).mark(0, 0xffff).input("lo"),
                rule(32_000, Action::Unreachable),
            ];
            let routes = [route("0.0.0.0/0", 2, None, 0).table(1002), route("0.0.0.0/0", 3, Some("192.0.2.1"), 0).table(1003), route("10.0.0.0/8", 2, None, 0).table(98)];
            assert_eq!(found(&rules, &routes, &[], 0), Some(3));
            assert_eq!(found(&rules, &routes, &[3], 0), None);
        }

        #[test]
        fn a_rule_for_other_packets_is_passed_over() {
            let elsewhere = |rule: Rule| {
                let rules = [rule, Rule::new(Family::V4, 32_766, Action::Table(routes::MAIN))];
                let routes = [route("0.0.0.0/0", 2, None, 0).table(7), route("0.0.0.0/0", 3, None, 0)];
                found(&rules, &routes, &[], 1000)
            };
            let table = || rule(100, Action::Table(7));
            assert_eq!(elsewhere(table()), Some(2));
            assert_eq!(elsewhere(table().input("lo")), Some(2));
            assert_eq!(elsewhere(table().from("0.0.0.0/32".parse().unwrap())), Some(2));
            assert_eq!(elsewhere(table().users(1000..=1999)), Some(2));
            assert_eq!(elsewhere(table().mark(0x100, 0xff)), Some(2));
            assert_eq!(elsewhere(table().output("link3").inverted()), Some(2));
            assert_eq!(elsewhere(table().from("192.0.2.0/24".parse().unwrap())), Some(3));
            assert_eq!(elsewhere(table().to("198.51.100.0/24".parse().unwrap())), Some(3));
            assert_eq!(elsewhere(table().input("link4")), Some(3));
            assert_eq!(elsewhere(table().output("link2")), Some(3));
            assert_eq!(elsewhere(table().users(0..=999)), Some(3));
            assert_eq!(elsewhere(table().mark(0x100, 0xf00)), Some(3));
            assert_eq!(elsewhere(table().protocol(6)), Some(3));
            assert_eq!(elsewhere(table().destination_ports(53..=53)), Some(3));
            assert_eq!(elsewhere(table().input("lo").inverted()), Some(3));
            assert_eq!(elsewhere(table().suppress_prefix_length(0)), Some(3));
            assert_eq!(elsewhere(table().origin(crate::sys::divert::ORIGIN)), Some(3));
            assert_eq!(elsewhere(rule(100, Action::Unreachable).origin(crate::sys::divert::ORIGIN)), Some(3));
            assert_eq!(elsewhere(rule(100, Action::Prohibit)), None);
        }

        #[test]
        fn a_rule_that_goes_on_elsewhere_is_followed() {
            let routes = [route("0.0.0.0/0", 2, None, 0).table(7), route("0.0.0.0/0", 3, None, 0).table(8), route("0.0.0.0/0", 4, None, 0)];
            let rules = |target: u32| [rule(10, Action::Goto(target)), rule(20, Action::Table(7)), rule(30, Action::Nop), rule(30, Action::Table(8)), rule(40, Action::Table(routes::MAIN))];
            assert_eq!(found(&rules(30), &routes, &[], 0), Some(3));
            assert_eq!(found(&rules(40), &routes, &[], 0), Some(4));
            // No rule has the priority 35, and the rule is as if it were not there.
            assert_eq!(found(&rules(35), &routes, &[], 0), Some(2));
        }

        #[test]
        fn a_table_without_a_route_that_can_be_used_leads_to_the_next() {
            let rules = [rule(10, Action::Table(7)), rule(20, Action::Table(8)), rule(30, Action::Table(routes::MAIN))];
            let routes = [route("0.0.0.0/0", 9, None, 0).table(7), route("0.0.0.0/0", 2, None, 0).table(8), route("0.0.0.0/0", 3, None, 0)];
            assert_eq!(found(&rules, &routes, &[], 0), Some(2));
            assert_eq!(found(&rules, &routes, &[2], 0), Some(3));
            assert_eq!(found(&rules, &routes, &[2, 3], 0), None);
        }
    }

    #[test]
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn the_main_table_comes_first_and_only_routes_that_send_on_count() {
        let links = [link(2, Kind::Ethernet, true), link(3, Kind::Ethernet, true)];
        let routes = [
            route("0.0.0.0/0", 2, Some("192.0.2.1"), 0).table(7),
            route("0.0.0.0/0", 3, Some("192.0.2.2"), 900),
            route("::/0", 2, None, 0).kind(routes::Kind::Unreachable),
            route("::/0", 3, Some("fe80::1"), 5).table(9),
        ];
        assert_eq!(defaults(&links, &routes, &[]), [Some((3, Some("192.0.2.2".to_owned()))), Some((3, Some("fe80::1".to_owned())))]);
    }

    #[test]
    fn equal_costs_go_to_the_older_interface() {
        let links = [link(5, Kind::Ethernet, true), link(4, Kind::Ethernet, true)];
        let routes = [route("0.0.0.0/0", 5, Some("192.0.2.5"), 10), route("0.0.0.0/0", 4, Some("192.0.2.4"), 10)];
        assert_eq!(defaults(&links, &routes, &[]), [Some((4, Some("192.0.2.4".to_owned()))), None]);
    }

    /// Counts how many times it was woken.
    struct Woken(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn a_monitor_tells_what_it_was_told() {
        let (mut monitor, reporter) = Monitor::reported();
        assert_eq!((monitor.default_route(Family::V4), monitor.default_route(Family::V6)), (None, None));
        let woken = Arc::new(Woken(std::sync::atomic::AtomicUsize::new(0)));
        let waker = std::task::Waker::from(woken.clone());
        let mut cx = Context::from_waker(&waker);
        let count = || woken.0.load(std::sync::atomic::Ordering::SeqCst);
        assert!(monitor.poll_changed(&mut cx).is_pending());

        let first = DefaultRoute::new(7).gateway("192.0.2.1".parse().unwrap());
        reporter.set(Family::V4, Some(first.clone()));
        assert_eq!(count(), 1);
        assert_eq!(monitor.default_route(Family::V4), Some(first.clone()));
        assert!(monitor.poll_changed(&mut cx).is_ready());
        assert!(monitor.poll_changed(&mut cx).is_pending());

        // What is the same as it was wakes nobody.
        reporter.set(Family::V4, Some(first.clone()));
        reporter.set(Family::V6, None);
        assert_eq!(count(), 1);
        assert!(monitor.poll_changed(&mut cx).is_pending());

        // A task that asked several times is woken once.
        assert!(monitor.poll_changed(&mut cx).is_pending());
        reporter.clone().set(Family::V6, Some(DefaultRoute::new(9)));
        assert_eq!(count(), 2);
        assert_eq!(monitor.default_route(Family::V6), Some(DefaultRoute { link: 9, gateway: None }));
        assert!(monitor.poll_changed(&mut cx).is_ready());

        reporter.set(Family::V4, None);
        assert_eq!(monitor.default_route(Family::V4), None);
        monitor.blocking_changed().unwrap();
    }

    #[test]
    fn clones_of_a_monitor_that_is_told_wait_on_their_own() {
        let (mut monitor, reporter) = Monitor::reported();
        reporter.set(Family::V4, Some(DefaultRoute::new(3)));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        // The clone has what the monitor has reported so far: nothing yet.
        let mut clone = monitor.clone();
        assert!(monitor.poll_changed(&mut cx).is_ready());
        let mut late = monitor.clone();
        assert!(clone.poll_changed(&mut cx).is_ready());
        assert!(late.poll_changed(&mut cx).is_pending());

        // A change that is undone before a monitor asked is none to it.
        reporter.set(Family::V4, None);
        reporter.set(Family::V4, Some(DefaultRoute::new(3)));
        for monitor in [&mut monitor, &mut clone, &mut late] {
            assert!(monitor.poll_changed(&mut cx).is_pending());
        }

        // A thread that waits is woken by a report from another.
        let waiting = std::thread::spawn(move || {
            late.blocking_changed().unwrap();
            late.default_route(Family::V4)
        });
        std::thread::sleep(std::time::Duration::from_millis(20));
        reporter.set(Family::V4, Some(DefaultRoute::new(4)));
        assert_eq!(waiting.join().unwrap(), Some(DefaultRoute::new(4)));
    }
}
