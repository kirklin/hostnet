//! Interfaces and their addresses through `sysctl`, interface ioctls and the routing socket.

use std::io;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::Arc;

use ipnet::IpNet;

use super::{Events, LAYOUT, NET_RT_IFLIST, ioctl, listing};
use crate::links::{Address, Link};
use crate::routes::Route;
use crate::sys::rtsock;
use crate::sys::unix::poller::{self, Source};
use crate::watch::{Shared, Watcher};

/// The interfaces a listing holds, each IPv6 address with its state, which the listing does
/// not have.
fn listed(index: libc::c_int) -> io::Result<Vec<Link>> {
    let mut links = rtsock::links(&LAYOUT, &listing(NET_RT_IFLIST, index, 0)?);
    for link in &mut links {
        let index = link.index;
        // An address that went since the listing has no state to tell and is left out.
        link.addresses.retain_mut(|address| {
            let IpAddr::V6(ip) = address.net.addr() else {
                return true;
            };
            match ioctl::flags_v6(index, ip) {
                Ok(Some(flags)) => {
                    address.tentative = flags & ioctl::IN6_IFF_TENTATIVE != 0;
                    address.duplicated = flags & ioctl::IN6_IFF_DUPLICATED != 0;
                    address.deprecated = flags & ioctl::IN6_IFF_DEPRECATED != 0;
                    address.temporary = flags & ioctl::IN6_IFF_TEMPORARY != 0;
                    true
                }
                Ok(None) => false,
                // A system that does not let the caller ask leaves the state untold.
                Err(_) => true,
            }
        });
    }
    Ok(links)
}

pub(crate) fn list() -> io::Result<Vec<Link>> {
    listed(0)
}

pub(crate) fn get(index: u32) -> io::Result<Link> {
    let number = libc::c_int::try_from(index).ok().filter(|number| *number != 0).ok_or_else(|| missing(index))?;
    let found = match listed(number) {
        // What the systems answer when asked to list an interface they do not have.
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENXIO)) => Vec::new(),
        result => result?,
    };
    found.into_iter().find(|link| link.index == index).ok_or_else(|| missing(index))
}

fn missing(index: u32) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("the host has no interface with the index {index}"))
}

pub(crate) fn set_up(index: u32, up: bool) -> io::Result<()> {
    ioctl::set_up(index, up)
}

pub(crate) fn set_mtu(index: u32, mtu: u32) -> io::Result<()> {
    ioctl::set_mtu(index, mtu)
}

/// The route to the subnet of an address of a point-to-point interface: these systems make
/// none for such an interface, as they do for every other.
fn subnet_route(index: u32, net: IpNet) -> Option<Route> {
    (net.prefix_len() < net.max_prefix_len()).then(|| Route::new(net.trunc()).link(index))
}

pub(crate) fn add_address(index: u32, address: &Address) -> io::Result<()> {
    let link = get(index)?;
    if link.addresses.iter().any(|other| other.net.addr() == address.net.addr()) {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "the interface has the address"));
    }
    let other = address.peer.or(match address.net {
        IpNet::V4(net) if link.broadcast && net.prefix_len() < 31 => Some(IpAddr::V4(address.broadcast.unwrap_or(net.broadcast()))),
        _ => None,
    });
    ioctl::add_address(index, address.net, other)?;
    if link.point_to_point
        && address.peer.is_none()
        && let Some(route) = subnet_route(index, address.net)
    {
        match super::routes::add(&route) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn remove_address(index: u32, net: IpNet) -> io::Result<()> {
    let link = get(index)?;
    if !link.addresses.iter().any(|other| other.net.addr() == net.addr()) {
        return Err(io::Error::new(io::ErrorKind::NotFound, "the interface has no such address"));
    }
    ioctl::remove_address(index, net.addr())?;
    // The route to the subnet goes with the last address of the subnet.
    let last = !link.addresses.iter().any(|other| other.net.addr() != net.addr() && other.net.trunc() == net.trunc());
    if link.point_to_point
        && last
        && let Some(route) = subnet_route(index, net)
    {
        match super::routes::remove(&route) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

/// The routing socket tells that an interface or an address changed; what the interfaces are
/// is listed again.
struct LinkSource {
    events: Events,
    shared: Arc<Shared<Link>>,
}

impl Source for LinkSource {
    fn fd(&self) -> RawFd {
        self.events.fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        // An interface that goes takes its routes along, and the routes are told of where
        // the interface is not.
        let result = self.events.drain().and_then(|seen| if seen.links || seen.routes { list().map(|links| self.shared.replace(links)) } else { Ok(()) });
        if let Err(error) = &result {
            self.shared.fail(error);
        }
        result
    }

    fn fail(&mut self, error: &io::Error) {
        self.shared.fail(error);
    }
}

/// The kernel of the Apple systems tells of an interface that arrived or left; what the
/// interfaces are is listed again.
#[cfg(target_vendor = "apple")]
struct KernelSource {
    events: super::KernelEvents,
    shared: Arc<Shared<Link>>,
}

#[cfg(target_vendor = "apple")]
impl Source for KernelSource {
    fn fd(&self) -> RawFd {
        self.events.fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        let result = self.events.drain().and_then(|()| list().map(|links| self.shared.replace(links)));
        if let Err(error) = &result {
            self.shared.fail(error);
        }
        result
    }

    fn fail(&mut self, error: &io::Error) {
        self.shared.fail(error);
    }
}

pub(crate) fn watch() -> io::Result<Watcher<Link>> {
    let events = Events::new()?;
    #[cfg(target_vendor = "apple")]
    let kernel = super::KernelEvents::new()?;
    let shared = Shared::new(list()?);
    let registration = poller::register(LinkSource { events, shared: shared.clone() })?;
    #[cfg(target_vendor = "apple")]
    let registration = (registration, poller::register(KernelSource { events: kernel, shared: shared.clone() })?);
    Ok(Watcher::new(shared, registration))
}
