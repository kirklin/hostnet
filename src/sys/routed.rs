//! Sending traffic into an interface on the systems that have routes and nothing else to do
//! it with: a route into the interface for each prefix, more specific than any default route
//! of the host, which stays where it is. A socket bound to another interface is asked about
//! in the routes of that interface and goes as before.

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;

use ipnet::IpNet;

use crate::divert::Builder;
use crate::links::Link;
use crate::routes::{self, Route};
use crate::{Family, state};

pub(crate) struct Installed {
    routes: Vec<Route>,
    state: Option<PathBuf>,
    /// What refuses the traffic that would leave another way, where the system has it.
    #[cfg(windows)]
    _firewall: Option<super::windows::firewall::Firewall>,
    /// The routing table that leads around the interface, where a socket chooses its table.
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    bypass: super::bsd::bypass::Table,
    /// The routes of single destinations around the interface, where the system has one
    /// table and binds no socket to an interface.
    #[cfg(target_os = "netbsd")]
    hosts: super::bsd::bypass::Hosts,
    /// The routes a socket that was bound to an interface goes by, where such a socket sees
    /// only the routes that are bound to its interface.
    #[cfg(target_os = "illumos")]
    twins: super::illumos::bound::Twins,
}

/// The prefixes to route for `prefixes`: a prefix that holds every address of its family
/// would stand in the place of the host's default route, and is routed as its two halves.
fn halved(prefixes: Vec<IpNet>) -> Vec<IpNet> {
    prefixes
        .into_iter()
        .flat_map(|net| if net.prefix_len() == 0 { net.subnets(1).expect("a prefix of length one").collect() } else { vec![net] })
        .collect()
}

/// The route into `link` for `net`.
fn into(link: &Link, net: IpNet) -> Route {
    let route = Route::new(net).link(link.index);
    // Windows takes the last address of a prefix that is routed to a link itself for a
    // broadcast address. A route through a router has no such address; the interface takes
    // packets for any router, and the address next to its own stands for one.
    #[cfg(windows)]
    if let Some(gateway) = neighbor(link, Family::of(&net.addr())) {
        return route.gateway(gateway);
    }
    route
}

/// The address next to the first address of `link` in its subnet, if the subnet has two.
#[cfg(windows)]
fn neighbor(link: &Link, family: Family) -> Option<IpAddr> {
    let own = link.addresses.iter().map(|address| address.net).find(|net| Family::of(&net.addr()) == family && net.prefix_len() < net.max_prefix_len() && !link_local(&net.addr()))?;
    Some(match own.addr() {
        IpAddr::V4(ip) => IpAddr::V4(std::net::Ipv4Addr::from(u32::from(ip) ^ 1)),
        IpAddr::V6(ip) => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(ip) ^ 1)),
    })
}

fn link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

/// A thing that is no longer there needs no removing.
fn gone(removed: io::Result<()>) -> io::Result<()> {
    match removed {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

impl Installed {
    pub fn install(builder: Builder) -> io::Result<Installed> {
        #[cfg(not(windows))]
        if builder.strict {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "this system has nothing that refuses the traffic a route does not carry"));
        }
        if let Some(path) = &builder.state {
            for line in state::read(path)? {
                #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
                if let ["bypass", table] = line.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                    super::bsd::bypass::Table::clear(table.parse().map_err(|_| state::unknown(&line))?)?;
                    continue;
                }
                let route = match line.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                    ["route", destination, link] => destination.parse().ok().zip(link.parse().ok()).map(|(net, link)| Route::new(net).link(link)),
                    ["route", destination, link, gateway] => {
                        destination.parse().ok().zip(link.parse().ok()).zip(gateway.parse().ok()).map(|((net, link), gateway)| Route::new(net).link(link).gateway(gateway))
                    }
                    _ => None,
                };
                gone(routes::remove(&route.ok_or_else(|| state::unknown(&line))?))?;
            }
        }
        let link = crate::links::get(builder.link)?;
        let carried = |family: Family| link.addresses.iter().any(|address| Family::of(&address.net.addr()) == family && !link_local(&address.net.addr()));
        let routes: Vec<Route> =
            halved(crate::cover(&builder.include, &builder.exclude)).into_iter().filter(|net| carried(Family::of(&net.addr()))).map(|net| into(&link, net)).collect();
        if let Some(path) = &builder.state {
            #[cfg_attr(not(any(target_os = "freebsd", target_os = "openbsd")), expect(unused_mut))]
            let mut lines: Vec<String> = routes
                .iter()
                .map(|route| match route.gateway {
                    Some(gateway) => format!("route {} {} {gateway}", route.destination, link.index),
                    None => format!("route {} {}", route.destination, link.index),
                })
                .collect();
            #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
            lines.push(format!("bypass {}", builder.bypass_table));
            state::write(path, &lines)?;
        }
        // The way around the interface is there before the interface takes the traffic.
        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        let bypass = {
            super::bsd::bypass::Table::clear(builder.bypass_table)?;
            super::bsd::bypass::Table::install(link.index, builder.bypass_table)?
        };
        #[cfg(target_os = "netbsd")]
        let hosts = super::bsd::bypass::Hosts::install(link.index)?;
        #[cfg(target_os = "illumos")]
        let twins = super::illumos::bound::Twins::install(link.index)?;
        // The refusals come before the routes: nothing leaves another way while the routes
        // are added.
        #[cfg(windows)]
        let firewall = match builder.strict {
            true => {
                let carried: Vec<Family> = [Family::V4, Family::V6].into_iter().filter(|family| routes.iter().any(|route| Family::of(&route.destination.addr()) == *family)).collect();
                Some(super::windows::firewall::Firewall::install(super::windows::luid(link.index)?, &builder.include, &builder.exclude, &carried)?)
            }
            false => None,
        };
        let mut installed = Installed {
            routes: Vec::with_capacity(routes.len()),
            state: builder.state,
            #[cfg(windows)]
            _firewall: firewall,
            #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
            bypass,
            #[cfg(target_os = "netbsd")]
            hosts,
            #[cfg(target_os = "illumos")]
            twins,
        };
        // What goes on a failure is what was added: a route the system had already stays.
        for route in routes {
            if let Err(error) = routes::add(&route) {
                let _ = installed.remove();
                return Err(error);
            }
            installed.routes.push(route);
        }
        Ok(installed)
    }

    /// Has a socket reach `destination` around the interface, and returns what keeps it so,
    /// if something has to be kept.
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    pub fn exempt(&self, socket: &impl crate::socket::Handle, _destination: IpAddr) -> io::Result<Option<Box<dyn Send + Sync>>> {
        crate::socket::set_table(socket, self.bypass.table())?;
        Ok(None)
    }

    /// Has a socket reach `destination` around the interface, and returns what keeps it so.
    #[cfg(target_os = "netbsd")]
    pub fn exempt(&self, _socket: &impl crate::socket::Handle, destination: IpAddr) -> io::Result<Option<Box<dyn Send + Sync>>> {
        Ok(Some(Box::new(self.hosts.keep(destination)?)))
    }

    /// Removes everything that was installed, also after something failed to go, and returns
    /// the first failure. The file that keeps what was installed goes only with all of it: the
    /// next installation with the file removes what is left.
    pub fn remove(self) -> io::Result<()> {
        #[cfg_attr(not(any(target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "illumos")), expect(unused_mut))]
        let mut removed: Vec<io::Result<()>> = self.routes.iter().map(|route| gone(routes::remove(route))).collect();
        #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
        removed.push(self.bypass.remove());
        #[cfg(target_os = "netbsd")]
        removed.push(self.hosts.remove());
        #[cfg(target_os = "illumos")]
        removed.push(self.twins.remove());
        removed.into_iter().collect::<io::Result<()>>()?;
        self.state.as_deref().map_or(Ok(()), state::remove)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_of_everything_is_routed_as_its_halves() {
        let nets = |texts: &[&str]| texts.iter().map(|text| text.parse().unwrap()).collect::<Vec<IpNet>>();
        assert_eq!(halved(nets(&["0.0.0.0/0", "::/0", "10.0.0.0/8"])), nets(&["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", "10.0.0.0/8"]));
    }
}
