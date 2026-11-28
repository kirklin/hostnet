//! Routes through the IP Helper API.

use std::ffi::c_void;
use std::io::{Error, ErrorKind, Result};
use std::mem::zeroed;
use std::sync::Arc;

use ipnet::IpNet;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, DeleteIpForwardEntry2, GetBestRoute2, GetIpForwardTable2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_NOTIFICATION_TYPE, NotifyRouteChange2, SetIpForwardEntry2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_UNSPEC, MIB_IPPROTO_ICMP, MIB_IPPROTO_LOCAL, MIB_IPPROTO_NETMGMT, NlroDHCP, NlroRouterAdvertisement, SOCKADDR_INET,
};

use super::ip::{check, from_sockaddr, luid, rows, to_sockaddr, unspecified};
use super::links::{Notifications, changed};
use super::worker::{self, Source};
use crate::routes::{Kind, Lookup, Origin, Route};
use crate::watch::{Shared, Watcher};

/// Windows has one table.
pub(crate) const MAIN: u32 = 0;

pub(crate) fn list() -> Result<Vec<Route>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: the table is allocated by the call and freed by `rows`.
    check(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) })?;
    // SAFETY: the table holds `NumEntries` rows.
    let all = unsafe { rows(table.cast(), (*table).Table.as_ptr(), (*table).NumEntries) };
    Ok(all.iter().filter_map(route).collect())
}

fn route(row: &MIB_IPFORWARD_ROW2) -> Option<Route> {
    let prefix = from_sockaddr(&row.DestinationPrefix.Prefix)?;
    let mut route = Route::new(IpNet::new(prefix, row.DestinationPrefix.PrefixLength).ok()?);
    // A next hop of all zeros is no router: the destinations are on the interface's link.
    route.gateway = from_sockaddr(&row.NextHop).filter(|hop| !hop.is_unspecified());
    route.link = Some(row.InterfaceIndex);
    route.metric = row.Metric;
    route.origin = if row.Origin == NlroDHCP {
        Origin::Dhcp
    } else if row.Origin == NlroRouterAdvertisement {
        Origin::RouterAdvertisement
    } else if row.Protocol == MIB_IPPROTO_LOCAL {
        Origin::Kernel
    } else if row.Protocol == MIB_IPPROTO_ICMP {
        Origin::Redirect
    } else {
        Origin::Static
    };
    Some(route)
}

/// The row that names `route`: its interface, its destinations and its next hop, which are
/// what tells a route from the others on Windows.
fn row(route: &Route) -> Result<MIB_IPFORWARD_ROW2> {
    if route.kind != Kind::Unicast {
        return Err(Error::new(ErrorKind::Unsupported, "the routes of Windows all send packets on"));
    }
    if route.table != MAIN {
        return Err(Error::new(ErrorKind::Unsupported, "Windows has one routing table"));
    }
    let index = route.link.ok_or_else(|| Error::new(ErrorKind::InvalidInput, "a route on Windows names its interface"))?;
    // SAFETY: plain old data, initialized by the call.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
    // SAFETY: `row` is writable.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid(index)?;
    row.DestinationPrefix.Prefix = to_sockaddr(route.destination.addr());
    row.DestinationPrefix.PrefixLength = route.destination.prefix_len();
    row.NextHop = to_sockaddr(route.gateway.unwrap_or(unspecified(&route.destination.addr())));
    row.Metric = route.metric;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    Ok(row)
}

pub(crate) fn add(route: &Route) -> Result<()> {
    let row = row(route)?;
    // SAFETY: the row is complete.
    check(unsafe { CreateIpForwardEntry2(&row) })
}

/// A route of Windows is in the place of another if it has the same interface and the same
/// destinations. One with the same next hop too is changed as it stands; one with another
/// next hop is another route to the system, and goes when the new one is there.
pub(crate) fn replace(route: &Route) -> Result<()> {
    let row = row(route)?;
    // SAFETY: the row is complete.
    match check(unsafe { SetIpForwardEntry2(&row) }) {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // SAFETY: the row is complete.
    check(unsafe { CreateIpForwardEntry2(&row) })?;
    for other in list()? {
        if other.link == route.link && other.destination == route.destination && other.gateway != route.gateway {
            remove(&other)?;
        }
    }
    Ok(())
}

pub(crate) fn remove(route: &Route) -> Result<()> {
    let row = row(route)?;
    // SAFETY: the row names the route.
    check(unsafe { DeleteIpForwardEntry2(&row) })
}

pub(crate) fn lookup(lookup: &Lookup) -> Result<Route> {
    let destination = to_sockaddr(lookup.destination);
    let source = lookup.source.map(to_sockaddr);
    let link: Option<NET_LUID_LH> = lookup.link.map(luid).transpose()?;
    // SAFETY: plain old data, filled in by the call.
    let (mut best, mut from): (MIB_IPFORWARD_ROW2, SOCKADDR_INET) = unsafe { (zeroed(), zeroed()) };
    // SAFETY: every pointer is valid or null; a null interface and a null source leave the
    // choice of both to the system.
    let found = unsafe {
        GetBestRoute2(
            link.as_ref().map_or(std::ptr::null(), |luid| luid as *const NET_LUID_LH),
            0,
            source.as_ref().map_or(std::ptr::null(), |source| source as *const SOCKADDR_INET),
            &destination,
            0,
            &mut best,
            &mut from,
        )
    };
    check(found).map_err(|error| match error.kind() {
        // What the call answers when no route leads to the destination.
        ErrorKind::NotFound => Error::new(ErrorKind::NetworkUnreachable, error),
        _ => error,
    })?;
    let mut route = route(&best).ok_or_else(|| Error::other("the system answered with a route of neither IPv4 nor IPv6"))?;
    route.source = from_sockaddr(&from);
    Ok(route)
}

/// Reads the routes again whenever a notification said that one changed: the notification
/// names the route, and what became of it is in the table.
struct RouteSource {
    shared: Arc<Shared<Route>>,
}

impl Source for RouteSource {
    fn ready(&mut self) -> Result<()> {
        match list() {
            Ok(routes) => {
                self.shared.replace(routes);
                Ok(())
            }
            Err(error) => {
                self.shared.fail(&error);
                Err(error)
            }
        }
    }
}

unsafe extern "system" fn route_changed(context: *const c_void, _row: *const MIB_IPFORWARD_ROW2, _kind: MIB_NOTIFICATION_TYPE) {
    changed(context);
}

pub(crate) fn watch() -> Result<Watcher<Route>> {
    let shared = Shared::new(Vec::new());
    let mut notifications = Notifications::new(worker::register(RouteSource { shared: shared.clone() })?);
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: the callback takes what the system gives it, and the context is a number.
    check(unsafe { NotifyRouteChange2(AF_UNSPEC, Some(route_changed), notifications.context(), false, &mut handle) })?;
    notifications.keep(handle);
    worker::paused(|| list().map(|routes| shared.reset(routes)))?;
    Ok(Watcher::new(shared, notifications))
}
