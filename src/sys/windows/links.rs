//! Interfaces and their addresses through the IP Helper API.

use std::ffi::c_void;
use std::io::{Error, ErrorKind, Result};
use std::mem::zeroed;
use std::sync::Arc;

use ipnet::IpNet;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{CM_LOCATE_DEVNODE_NORMAL, CM_Locate_DevNodeW, CR_NO_SUCH_DEVNODE};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry, GetIfTable2Ex, GetIpInterfaceEntry,
    GetIpInterfaceTable, GetUnicastIpAddressTable, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP, IF_TYPE_PROP_VIRTUAL,
    IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, MIB_IF_ROW2, MIB_IF_TABLE2,
    MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    MibIfTableNormalWithoutStatistics, NotifyIpInterfaceChange, NotifyUnicastIpAddressChange, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::{
    IfOperStatusUp, NET_IF_ACCESS_BROADCAST, NET_IF_ACCESS_LOOPBACK, NET_IF_ACCESS_POINT_TO_POINT, NET_IF_ADMIN_STATUS_UP, NET_LUID_LH,
};
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IpDadStateDeprecated, IpDadStateDuplicate, IpDadStatePreferred, IpDadStateTentative,
    IpSuffixOriginRandom,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows_sys::core::GUID;

use super::ip::{check, from_sockaddr, luid, rows, text, to_sockaddr, wide};
use super::worker::{self, Registration, Source};
use crate::links::{Address, Kind, Link};
use crate::watch::{Shared, Watcher};

/// Where Windows lists the network connections, by the GUID of their interface.
const CONNECTIONS: &str = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";

/// The GUID as Windows writes it in the registry.
fn guid_text(guid: &GUID) -> String {
    let d4 = guid.data4;
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        guid.data1, guid.data2, guid.data3, d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
    )
}

/// Whether the interface with `guid` is what is left of an adapter that is gone. Windows 11
/// keeps the interface of an adapter that ran for more than a minute after it removed the
/// adapter: down, without addresses, and under the adapter's name, until another adapter takes
/// its place. Its network connection still names the adapter's device, which is no more.
fn leftover(guid: &GUID) -> bool {
    let path = wide(&format!(r"{CONNECTIONS}\{}\Connection", guid_text(guid)));
    let mut device = [0u16; 512];
    let mut size = size_of_val(&device) as u32;
    // SAFETY: both strings are NUL-terminated and `device` is writable for `size` bytes; a
    // string read this way ends with a NUL.
    let read = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            wide("PnPInstanceId").as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            device.as_mut_ptr().cast(),
            &mut size,
        )
    };
    // An interface without an adapter of its own, as the loopback interface, has no device.
    if read != 0 {
        return false;
    }
    let mut node = 0u32;
    // SAFETY: `device` is NUL-terminated and `node` is writable.
    unsafe { CM_Locate_DevNodeW(&mut node, device.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) == CR_NO_SUCH_DEVNODE }
}

fn same(one: &NET_LUID_LH, other: &NET_LUID_LH) -> bool {
    // SAFETY: both are plain unions of the same value.
    unsafe { one.Value == other.Value }
}

/// The interface a row of the interface table describes, without what each IP version adds.
fn link(row: &MIB_IF_ROW2) -> Link {
    let loopback = row.Type == IF_TYPE_SOFTWARE_LOOPBACK;
    Link {
        index: row.InterfaceIndex,
        name: text(&row.Alias),
        kind: match row.Type {
            IF_TYPE_SOFTWARE_LOOPBACK => Kind::Loopback,
            IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211 => Kind::Ethernet,
            // A Wintun adapter is of the type for virtual interfaces of a vendor's own.
            IF_TYPE_PPP | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL => Kind::Ip,
            _ => Kind::Other,
        },
        up: row.AdminStatus == NET_IF_ADMIN_STATUS_UP,
        running: row.AdminStatus == NET_IF_ADMIN_STATUS_UP && row.OperStatus == IfOperStatusUp,
        point_to_point: row.AccessType == NET_IF_ACCESS_POINT_TO_POINT,
        broadcast: row.AccessType == NET_IF_ACCESS_BROADCAST,
        multicast: !loopback && row.AccessType != NET_IF_ACCESS_LOOPBACK,
        mtu: row.Mtu,
        metrics: [0, 0],
        hardware_address: row.PhysicalAddress[..(row.PhysicalAddressLength as usize).min(row.PhysicalAddress.len())].to_vec(),
        addresses: Vec::new(),
    }
}

fn address(row: &MIB_UNICASTIPADDRESS_ROW) -> Option<Address> {
    let mut address = Address::new(IpNet::new(from_sockaddr(&row.Address)?, row.OnLinkPrefixLength).ok()?);
    address.tentative = row.DadState == IpDadStateTentative;
    address.duplicated = row.DadState == IpDadStateDuplicate;
    address.deprecated = row.DadState == IpDadStateDeprecated;
    address.temporary = row.SuffixOrigin == IpSuffixOriginRandom;
    if let IpNet::V4(net) = address.net
        && net.prefix_len() < 31
    {
        address.broadcast = Some(net.broadcast());
    }
    Some(address)
}

pub(crate) fn list() -> Result<Vec<Link>> {
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: the table is allocated by the call and freed by `rows`.
    check(unsafe { GetIfTable2Ex(MibIfTableNormalWithoutStatistics, &mut table) })?;
    // SAFETY: the table holds `NumEntries` rows.
    let interfaces = unsafe { rows(table.cast(), (*table).Table.as_ptr(), (*table).NumEntries) };
    let mut table: *mut MIB_IPINTERFACE_TABLE = std::ptr::null_mut();
    // SAFETY: as above.
    check(unsafe { GetIpInterfaceTable(AF_UNSPEC, &mut table) })?;
    // SAFETY: as above.
    let versions = unsafe { rows(table.cast(), (*table).Table.as_ptr(), (*table).NumEntries) };
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: as above.
    check(unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) })?;
    // SAFETY: as above.
    let addresses = unsafe { rows(table.cast(), (*table).Table.as_ptr(), (*table).NumEntries) };

    // An interface is one that runs IPv4 or IPv6. An adapter that is going away stays in the
    // table of interfaces for a moment after both versions have left it, and leaves the table
    // without a notification; the versions leave with one.
    Ok(interfaces
        .iter()
        .filter(|row| versions.iter().any(|version| same(&version.InterfaceLuid, &row.InterfaceLuid)))
        .filter(|row| !leftover(&row.InterfaceGuid))
        .map(|row| {
            let mut link = link(row);
            for version in versions.iter().filter(|version| same(&version.InterfaceLuid, &row.InterfaceLuid)) {
                complete(&mut link, version);
            }
            link.addresses = addresses.iter().filter(|address| same(&address.InterfaceLuid, &row.InterfaceLuid)).filter_map(address).collect();
            link.addresses.sort();
            link
        })
        .collect())
}

/// Adds what one IP version of an interface says about it: the largest packet of the version,
/// IPv4's before IPv6's, and the cost it adds to its routes.
fn complete(link: &mut Link, version: &MIB_IPINTERFACE_ROW) {
    let v4 = version.Family == AF_INET;
    if v4 || link.metrics == [0, 0] {
        link.mtu = version.NlMtu;
    }
    link.metrics[usize::from(!v4)] = version.Metric;
}

pub(crate) fn get(index: u32) -> Result<Link> {
    list()?
        .into_iter()
        .find(|link| link.index == index)
        .ok_or_else(|| Error::new(ErrorKind::NotFound, format!("the host has no interface with the index {index}")))
}

/// What an IP version of an interface is set to, or nothing where the interface does not run
/// the version.
fn version(luid: &NET_LUID_LH, family: ADDRESS_FAMILY) -> Result<Option<MIB_IPINTERFACE_ROW>> {
    // SAFETY: plain old data, initialized by the call.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { zeroed() };
    // SAFETY: `row` is writable.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = family;
    row.InterfaceLuid = *luid;
    // SAFETY: the row names the interface and the family.
    match check(unsafe { GetIpInterfaceEntry(&mut row) }) {
        Ok(()) => Ok(Some(row)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn set_mtu(index: u32, mtu: u32) -> Result<()> {
    let luid = luid(index)?;
    let mut set = false;
    for family in [AF_INET, AF_INET6] {
        let Some(mut row) = version(&luid, family)? else {
            continue;
        };
        row.NlMtu = mtu;
        // What the call that reads leaves in this field of an IPv4 row, the call that writes
        // refuses.
        if family == AF_INET {
            row.SitePrefixLength = 0;
        }
        // SAFETY: the row is complete.
        check(unsafe { SetIpInterfaceEntry(&mut row) })?;
        set = true;
    }
    if set { Ok(()) } else { Err(Error::new(ErrorKind::NotFound, "the interface runs neither IPv4 nor IPv6")) }
}

/// Windows has no call that brings an interface up or down: its adapters are enabled and
/// disabled as devices.
pub(crate) fn set_up(index: u32, up: bool) -> Result<()> {
    let _ = (index, up);
    Err(Error::new(ErrorKind::Unsupported, "Windows enables and disables an interface as a device, not as an interface"))
}

fn address_row(luid: &NET_LUID_LH, net: IpNet) -> MIB_UNICASTIPADDRESS_ROW {
    // SAFETY: plain old data, initialized by the call.
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { zeroed() };
    // SAFETY: `row` is writable.
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = *luid;
    row.Address = to_sockaddr(net.addr());
    row.OnLinkPrefixLength = net.prefix_len();
    row.DadState = IpDadStatePreferred;
    row
}

pub(crate) fn add_address(index: u32, address: &Address) -> Result<()> {
    let row = address_row(&luid(index)?, address.net);
    // SAFETY: the row is complete.
    check(unsafe { CreateUnicastIpAddressEntry(&row) })
}

pub(crate) fn remove_address(index: u32, net: IpNet) -> Result<()> {
    let row = address_row(&luid(index)?, net);
    // SAFETY: the row names the address.
    check(unsafe { DeleteUnicastIpAddressEntry(&row) })
}

/// Reads the interfaces again whenever a notification said that one changed.
struct LinkSource {
    shared: Arc<Shared<Link>>,
}

impl Source for LinkSource {
    fn ready(&mut self) -> Result<()> {
        match list() {
            Ok(links) => {
                self.shared.replace(links);
                Ok(())
            }
            Err(error) => {
                self.shared.fail(&error);
                Err(error)
            }
        }
    }
}

/// The notifications of a watcher, which end before its source goes.
pub(super) struct Notifications {
    handles: Vec<HANDLE>,
    /// Dropped after the notifications have ended: the field comes last.
    registration: Registration,
}

// SAFETY: notification handles may be cancelled from any thread.
unsafe impl Send for Notifications {}
// SAFETY: as above; nothing else is done with them.
unsafe impl Sync for Notifications {}

impl Notifications {
    pub fn new(registration: Registration) -> Notifications {
        Notifications { handles: Vec::new(), registration }
    }

    /// What the callbacks are given to tell the worker which source they are for.
    pub fn context(&self) -> *const c_void {
        self.registration.id() as usize as *const c_void
    }

    /// Keeps a notification the system was asked for.
    pub fn keep(&mut self, handle: HANDLE) {
        self.handles.push(handle);
    }
}

impl Drop for Notifications {
    fn drop(&mut self) {
        for handle in self.handles.drain(..) {
            // The call returns once no callback of the notification runs any more. A callback
            // waits for nothing this thread holds.
            // SAFETY: the handle came from a call that registers a notification, and is
            // cancelled once.
            unsafe { CancelMibChangeNotify2(handle) };
        }
    }
}

/// Tells the worker that the source a notification was registered for has something to read.
pub(super) fn changed(context: *const c_void) {
    worker::notify(context as usize as u64);
}

unsafe extern "system" fn interface_changed(context: *const c_void, _row: *const MIB_IPINTERFACE_ROW, _kind: MIB_NOTIFICATION_TYPE) {
    changed(context);
}

unsafe extern "system" fn address_changed(context: *const c_void, _row: *const MIB_UNICASTIPADDRESS_ROW, _kind: MIB_NOTIFICATION_TYPE) {
    changed(context);
}

pub(crate) fn watch() -> Result<Watcher<Link>> {
    // The first reading comes after the notifications begin: an empty set stands in until
    // then, and whatever changes after the notifications began is read with it or after it.
    let shared = Shared::new(Vec::new());
    let mut notifications = Notifications::new(worker::register(LinkSource { shared: shared.clone() })?);
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: the callback takes what the system gives it, and the context is a number.
    check(unsafe { NotifyIpInterfaceChange(AF_UNSPEC, Some(interface_changed), notifications.context(), false, &mut handle) })?;
    notifications.keep(handle);
    // SAFETY: as above.
    check(unsafe { NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address_changed), notifications.context(), false, &mut handle) })?;
    notifications.keep(handle);
    worker::paused(|| list().map(|links| shared.reset(links)))?;
    Ok(Watcher::new(shared, notifications))
}
