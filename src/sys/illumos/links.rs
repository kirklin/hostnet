//! Interfaces and their addresses through the requests about logical interfaces, and their
//! changes through the routing socket.

use std::io;
use std::mem::zeroed;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use ipnet::IpNet;

use super::logical::{self, IFF_BROADCAST, IFF_POINTOPOINT, IFF_UP, Logical};
use super::{Events, socket, sys};
use crate::Family;
use crate::links::{Address, Link};
use crate::routes::Route;
use crate::sys::unix::poller::{self, Source};
use crate::watch::{Shared, Watcher};

/// The family as the system numbers it.
fn domain(family: Family) -> libc::c_int {
    match family {
        Family::V4 => libc::AF_INET,
        Family::V6 => libc::AF_INET6,
    }
}

/// A request about the logical interface `name`.
fn request(name: &str) -> io::Result<sys::lifreq> {
    // SAFETY: plain old data.
    let mut request: sys::lifreq = unsafe { zeroed() };
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= sys::LIFNAMSIZ || bytes.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{name:?} is not the name of an interface")));
    }
    for (slot, byte) in request.lifr_name.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    Ok(request)
}

/// One request about a logical interface, through a socket of its family.
fn ask(socket: &OwnedFd, number: libc::c_int, request: &mut sys::lifreq) -> io::Result<()> {
    // SAFETY: each request reads and writes a `lifreq`.
    if unsafe { libc::ioctl(socket.as_raw_fd(), number, std::ptr::from_mut(request)) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// One request through a socket made for it.
fn ask_once(family: Family, number: libc::c_int, request: &mut sys::lifreq) -> io::Result<()> {
    ask(&socket(domain(family), libc::SOCK_DGRAM)?, number, request)
}

/// The address in a socket address of IPv4 or IPv6.
fn address(storage: &libc::sockaddr_storage) -> Option<IpAddr> {
    match libc::c_int::from(storage.ss_family) {
        libc::AF_INET => {
            // SAFETY: a socket address of this family is a `sockaddr_in`, which the storage holds.
            let address = unsafe { &*std::ptr::from_ref(storage).cast::<libc::sockaddr_in>() };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(address.sin_addr.s_addr))))
        }
        libc::AF_INET6 => {
            // SAFETY: a socket address of this family is a `sockaddr_in6`, which the storage holds.
            let address = unsafe { &*std::ptr::from_ref(storage).cast::<libc::sockaddr_in6>() };
            Some(IpAddr::V6(Ipv6Addr::from(address.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

/// An address as the requests take it.
fn storage(ip: IpAddr) -> libc::sockaddr_storage {
    // SAFETY: plain old data.
    let mut storage: libc::sockaddr_storage = unsafe { zeroed() };
    match ip {
        IpAddr::V4(ip) => {
            // SAFETY: the storage holds a socket address of any family.
            let address = unsafe { &mut *(&raw mut storage).cast::<libc::sockaddr_in>() };
            address.sin_family = libc::AF_INET as libc::sa_family_t;
            address.sin_addr.s_addr = u32::from(ip).to_be();
        }
        IpAddr::V6(ip) => {
            // SAFETY: the storage holds a socket address of any family.
            let address = unsafe { &mut *(&raw mut storage).cast::<libc::sockaddr_in6>() };
            address.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            address.sin6_addr.s6_addr = ip.octets();
        }
    }
    storage
}

/// The length of the prefix a mask stands for.
fn prefix(mask: IpAddr) -> u8 {
    match mask {
        IpAddr::V4(mask) => u32::from(mask).leading_ones() as u8,
        IpAddr::V6(mask) => u128::from(mask).leading_ones() as u8,
    }
}

/// Whether an error says that the logical interface a request was about is not there.
fn gone(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENXIO | libc::ENOENT))
}

/// What the system tells of one logical interface it listed, or none for one that went
/// since.
fn told(socket: &OwnedFd, family: Family, listed: &sys::lifreq) -> io::Result<Option<Logical>> {
    let name: Vec<u8> = listed.lifr_name.iter().take_while(|byte| **byte != 0).map(|byte| *byte as u8).collect();
    let name = String::from_utf8_lossy(&name).into_owned();
    let get = |number: libc::c_int| -> io::Result<Option<sys::lifreq>> {
        let mut request = request(&name)?;
        match ask(socket, number, &mut request) {
            Ok(()) => Ok(Some(request)),
            Err(error) if gone(&error) => Ok(None),
            Err(error) => Err(error),
        }
    };
    let (Some(flags), Some(index), Some(mtu), Some(mask)) = (get(sys::SIOCGLIFFLAGS)?, get(sys::SIOCGLIFINDEX)?, get(sys::SIOCGLIFMTU)?, get(sys::SIOCGLIFNETMASK)?) else {
        return Ok(None);
    };
    // SAFETY: each request filled in the member of the union it is about.
    let (flags, index, mtu, mask) =
        unsafe { (flags.lifr_lifru.lifru_flags, index.lifr_lifru.lifru_index as u32, mtu.lifr_lifru.lifru_mtu, address(&mask.lifr_lifru.lifru_addr)) };
    // SAFETY: the listing filled in the address.
    let own = address(unsafe { &listed.lifr_lifru.lifru_addr }).filter(|own| !own.is_unspecified());
    let net = own.zip(mask).and_then(|(own, mask)| IpNet::new(own, prefix(mask)).ok());
    let other = match (net.is_some(), flags & IFF_POINTOPOINT != 0, flags & IFF_BROADCAST != 0) {
        (true, true, _) => get(sys::SIOCGLIFDSTADDR)?,
        (true, false, true) => get(sys::SIOCGLIFBRDADDR)?,
        _ => None,
    };
    // SAFETY: the request filled in the address.
    let other = other.and_then(|other| address(unsafe { &other.lifr_lifru.lifru_addr })).filter(|other| !other.is_unspecified());
    Ok(Some(Logical { name, family, index, kind: listed.lifr_type, flags, mtu, net, other }))
}

/// Every logical interface of the host, of both families, those that are down and those
/// without an address too.
pub(crate) fn logical() -> io::Result<Vec<Logical>> {
    let mut found = Vec::new();
    for family in [Family::V4, Family::V6] {
        let socket = socket(domain(family), libc::SOCK_DGRAM)?;
        let listed = loop {
            let mut number = sys::lifnum { lifn_family: domain(family) as libc::sa_family_t, lifn_flags: sys::LIFC_EVERY, lifn_count: 0 };
            // SAFETY: the request reads and writes a `lifnum`.
            if unsafe { libc::ioctl(socket.as_raw_fd(), sys::SIOCGLIFNUM, &mut number) } < 0 {
                return Err(io::Error::last_os_error());
            }
            // Room for a few more, which may come meanwhile; a listing that fills the room
            // may have left some out, and is made again.
            let room = number.lifn_count.max(0) as usize + 4;
            // SAFETY: plain old data.
            let mut requests: Vec<sys::lifreq> = (0..room).map(|_| unsafe { zeroed() }).collect();
            let mut list = sys::lifconf {
                lifc_family: domain(family) as libc::sa_family_t,
                lifc_flags: sys::LIFC_EVERY,
                lifc_len: (room * size_of::<sys::lifreq>()) as libc::c_int,
                lifc_buf: requests.as_mut_ptr(),
            };
            // SAFETY: the request fills in up to `lifc_len` bytes of `lifreq`s and says how many.
            if unsafe { libc::ioctl(socket.as_raw_fd(), sys::SIOCGLIFCONF, &mut list) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let count = list.lifc_len.max(0) as usize / size_of::<sys::lifreq>();
            if count < room {
                requests.truncate(count);
                break requests;
            }
        };
        for request in &listed {
            found.extend(told(&socket, family, request)?);
        }
    }
    Ok(found)
}

/// The hardware address of the interface `name`, empty for one that has none.
fn hardware(name: &str) -> Vec<u8> {
    let Ok(mut request) = request(name) else {
        return Vec::new();
    };
    // An interface is asked through whichever family it has.
    if ask_once(Family::V4, sys::SIOCGLIFHWADDR, &mut request).is_err() && ask_once(Family::V6, sys::SIOCGLIFHWADDR, &mut request).is_err() {
        return Vec::new();
    }
    // SAFETY: the request filled in a `sockaddr_dl`, which the storage holds.
    let link = unsafe { &*(&raw const request.lifr_lifru.lifru_addr).cast::<libc::sockaddr_dl>() };
    let start = usize::from(link.sdl_nlen);
    link.sdl_data.get(start..start + usize::from(link.sdl_alen)).map_or(Vec::new(), |bytes| bytes.iter().map(|byte| *byte as u8).collect())
}

pub(crate) fn list() -> io::Result<Vec<Link>> {
    Ok(logical::links(&logical()?, &hardware))
}

fn missing(index: u32) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("the host has no interface with the index {index}"))
}

/// The logical interfaces of the interface with this index.
fn of(index: u32) -> io::Result<Vec<Logical>> {
    let found: Vec<Logical> = logical()?.into_iter().filter(|entry| entry.index == index).collect();
    if found.is_empty() {
        return Err(missing(index));
    }
    Ok(found)
}

pub(crate) fn get(index: u32) -> io::Result<Link> {
    logical::links(&of(index)?, &hardware).pop().ok_or_else(|| missing(index))
}

/// Brings a logical interface up or down.
fn set_logical_up(entry: &Logical, up: bool) -> io::Result<()> {
    let wanted = if up { entry.flags | IFF_UP } else { entry.flags & !IFF_UP };
    if wanted == entry.flags {
        return Ok(());
    }
    let mut request = request(&entry.name)?;
    request.lifr_lifru.lifru_flags = wanted;
    ask_once(entry.family, sys::SIOCSLIFFLAGS, &mut request)
}

/// The system brings logical interfaces up and down: every one of the interface that has an
/// address, or every one of an interface that has no address at all.
pub(crate) fn set_up(index: u32, up: bool) -> io::Result<()> {
    let entries = of(index)?;
    let addressed = entries.iter().any(|entry| entry.net.is_some());
    for entry in entries.iter().filter(|entry| entry.net.is_some() || !addressed) {
        set_logical_up(entry, up)?;
    }
    Ok(())
}

/// The interface has a largest packet for each family, and IPv6 takes none below its own
/// least.
pub(crate) fn set_mtu(index: u32, mtu: u32) -> io::Result<()> {
    let entries = of(index)?;
    for family in [Family::V4, Family::V6] {
        let Some(entry) = entries.iter().find(|entry| entry.family == family) else {
            continue;
        };
        let mut request = request(entry.interface())?;
        request.lifr_lifru.lifru_mtu = if family == Family::V6 { mtu.max(sys::MIN_MTU_V6) } else { mtu };
        ask_once(family, sys::SIOCSLIFMTU, &mut request)?;
    }
    Ok(())
}

/// The route to the subnet of an address of a point-to-point interface, which the system
/// makes none for.
fn subnet_route(index: u32, net: IpNet) -> Option<Route> {
    (net.prefix_len() < net.max_prefix_len()).then(|| Route::new(net.trunc()).link(index))
}

pub(crate) fn add_address(index: u32, address: &Address) -> io::Result<()> {
    let entries = of(index)?;
    let net = address.net;
    if entries.iter().any(|entry| entry.net.is_some_and(|other| other.addr() == net.addr())) {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "the interface has the address"));
    }
    let family = Family::of(&net.addr());
    let name = entries[0].interface().to_owned();
    let of_family = || entries.iter().filter(|entry| entry.family == family);
    let point_to_point = of_family().any(|entry| entry.flags & IFF_POINTOPOINT != 0);
    // The first address of a family goes on the interface itself, the others each on a
    // logical interface of its own, which the system names in the request.
    let mut request = request(&name)?;
    request.lifr_lifru.lifru_addr = storage(net.addr());
    let logical = if of_family().any(|entry| entry.name == name && entry.net.is_none()) {
        ask_once(family, sys::SIOCSLIFADDR, &mut request)?;
        name
    } else {
        ask_once(family, sys::SIOCLIFADDIF, &mut request)?;
        let named: Vec<u8> = request.lifr_name.iter().take_while(|byte| **byte != 0).map(|byte| *byte as u8).collect();
        String::from_utf8_lossy(&named).into_owned()
    };
    let set = |number: libc::c_int, ip: IpAddr| {
        let mut request = self::request(&logical)?;
        request.lifr_lifru.lifru_addr = storage(ip);
        ask_once(family, number, &mut request)
    };
    set(sys::SIOCSLIFNETMASK, match net {
        IpNet::V4(net) => IpAddr::V4(net.netmask()),
        IpNet::V6(net) => IpAddr::V6(net.netmask()),
    })?;
    if point_to_point {
        // A point-to-point interface comes up only with another end: the address itself
        // stands in for one where there is none.
        set(sys::SIOCSLIFDSTADDR, address.peer.unwrap_or(net.addr()))?;
    } else if let Some(broadcast) = address.broadcast {
        set(sys::SIOCSLIFBRDADDR, IpAddr::V4(broadcast))?;
    }
    if entries.iter().any(|entry| entry.flags & IFF_UP != 0) {
        let mut request = self::request(&logical)?;
        ask_once(family, sys::SIOCGLIFFLAGS, &mut request)?;
        // SAFETY: the request filled in the flags.
        let flags = unsafe { request.lifr_lifru.lifru_flags };
        request.lifr_lifru.lifru_flags = flags | IFF_UP;
        ask_once(family, sys::SIOCSLIFFLAGS, &mut request)?;
    }
    // The route goes through the address itself, so that it goes with it.
    if point_to_point
        && address.peer.is_none()
        && let Some(route) = subnet_route(index, net)
    {
        match super::routes::add_through(&route, net.addr()) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn remove_address(index: u32, net: IpNet) -> io::Result<()> {
    let entries = of(index)?;
    let Some(entry) = entries.iter().find(|entry| entry.net.is_some_and(|other| other.addr() == net.addr())) else {
        return Err(io::Error::new(io::ErrorKind::NotFound, "the interface has no such address"));
    };
    let family = entry.family;
    // The route to the subnet goes first, while the address it goes through is there, unless
    // another address of the subnet still needs it.
    let last = !entries.iter().any(|other| other.net.is_some_and(|other| other.addr() != net.addr() && other.trunc() == net.trunc()));
    if entry.flags & IFF_POINTOPOINT != 0
        && last
        && let Some(route) = subnet_route(index, net)
    {
        match super::routes::remove(&route) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    // The interface itself only loses its address; a logical interface besides it goes.
    let mut request = request(&entry.name)?;
    if entry.name == entry.interface() {
        let unspecified = match family {
            Family::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Family::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        request.lifr_lifru.lifru_addr = storage(unspecified);
        ask_once(family, sys::SIOCSLIFADDR, &mut request)
    } else {
        request.lifr_lifru.lifru_addr = storage(net.addr());
        ask_once(family, sys::SIOCLIFREMOVEIF, &mut request)
    }
}

/// The routing socket tells that an interface, an address or a route changed; what the
/// interfaces are is listed again.
struct LinkSource {
    events: Events,
    shared: Arc<Shared<Link>>,
}

impl Source for LinkSource {
    fn fd(&self) -> RawFd {
        self.events.fd()
    }

    fn ready(&mut self) -> io::Result<()> {
        let result = self.events.drain().and_then(|changed| if changed { list().map(|links| self.shared.replace(links)) } else { Ok(()) });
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
    let shared = Shared::new(list()?);
    let registration = poller::register(LinkSource { events, shared: shared.clone() })?;
    Ok(Watcher::new(shared, registration))
}
