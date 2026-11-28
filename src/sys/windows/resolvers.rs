//! The resolvers of Windows, which keeps them for each interface, and rules that send the
//! names under some domains to resolvers of their own: the adapters tell theirs, and the
//! registry, where they and the rules are kept, tells the rules and that either changed.

use std::ffi::c_void;
use std::io::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_DATA, ERROR_NO_MORE_ITEMS, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER, DNS_SETTING_SEARCHLIST,
    FreeInterfaceDnsSettings, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses,
    GetInterfaceDnsSettings, IP_ADAPTER_ADDRESSES_LH, SetInterfaceDnsSettings,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_NOTIFY, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_MULTI_SZ, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    REG_NOTIFY_THREAD_AGNOSTIC, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegEnumKeyExW, RegNotifyChangeKeyValue, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, RegisterWaitForSingleObject, UnregisterWaitEx, WT_EXECUTEINWAITTHREAD};
use windows_sys::core::GUID;

use super::ip::{check, luid, wide};
use super::worker::{self, Registration, Source};
use crate::resolvers::{Resolvers, Setting, Undo, asked};
use crate::watch::{Item, Shared, Watcher};

/// What is watched: where the settings of each IP version are kept, one key for each
/// interface below, and the keys the rules of the name resolution policy come and go below.
const KEYS: [&str; 4] = [
    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
    r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces",
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
    r"SOFTWARE\Policies",
];

/// The address in a socket address of either family.
///
/// # Safety
///
/// `address` points to a socket address that is as long as its family says.
unsafe fn ip(address: *const SOCKADDR) -> Option<IpAddr> {
    // SAFETY: the caller says the address is whole.
    unsafe {
        match (*address).sa_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from((*address.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr.to_ne_bytes()))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from((*address.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

/// The three addresses Windows lists for an interface that was given no IPv6 resolver: they
/// stand for resolvers nobody runs.
fn placeholder(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(ip) if ip.segments()[..7] == [0xfec0, 0, 0, 0xffff, 0, 0, 0])
}

pub(crate) fn list() -> Result<Vec<Resolvers>> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    // The list holds pointers, and is aligned for them.
    let mut buffer: Vec<u64> = vec![0; 2048];
    loop {
        let mut size = (buffer.len() * 8) as u32;
        // SAFETY: the buffer is writable for `size` bytes.
        match unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, std::ptr::null(), buffer.as_mut_ptr().cast(), &mut size) } {
            0 => break,
            ERROR_NO_DATA => return Ok(Vec::new()),
            // Adapters may come between two calls: the call says how much room it needs now.
            ERROR_BUFFER_OVERFLOW if size as usize > buffer.len() * 8 => buffer.resize((size as usize).div_ceil(8) + 512, 0),
            code => return check(code).map(|()| Vec::new()),
        }
    }
    let mut all = Vec::new();
    let mut adapter: *const IP_ADAPTER_ADDRESSES_LH = buffer.as_ptr().cast();
    while !adapter.is_null() {
        // SAFETY: the call filled the buffer with a list of adapters, each pointing to the
        // next and to lists of its own inside the buffer.
        unsafe {
            let row = &*adapter;
            let mut servers = Vec::new();
            let mut server = row.FirstDnsServerAddress;
            while !server.is_null() {
                servers.extend(ip((*server).Address.lpSockaddr).filter(|ip| !placeholder(ip)));
                server = (*server).Next;
            }
            // An interface has an index for each IP version it runs, and they are the same.
            let index = if row.Anonymous1.Anonymous.IfIndex != 0 { row.Anonymous1.Anonymous.IfIndex } else { row.Ipv6IfIndex };
            if !servers.is_empty() && index != 0 {
                let suffix = pointed(row.DnsSuffix);
                all.push(Resolvers { link: Some(index), servers, search: Some(suffix).filter(|suffix| !suffix.is_empty()).into_iter().collect(), domains: Vec::new() });
            }
            adapter = row.Next;
        }
    }
    // Several rules for the same domains are listed once, with the resolvers of the first.
    for rule in read_rules()? {
        if !all.iter().any(|other| other.key() == rule.key()) {
            all.push(rule);
        }
    }
    Ok(all)
}

/// A key of the registry that is open for reading, and closed when this goes.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key is open and closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// The key under `path` below `parent`, or none where there is no such key.
    fn open(parent: HKEY, path: &str) -> Result<Option<Key>> {
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: the path ends with a NUL and `key` is writable.
        match unsafe { RegOpenKeyExW(parent, wide(path).as_ptr(), 0, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &mut key) } {
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => check(code).map(|()| Some(Key(key))),
        }
    }

    /// The names of the keys right below this one, in the order of the alphabet.
    fn below(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        // The name of a key has at most 255 characters.
        let mut name = [0u16; 256];
        loop {
            let mut length = name.len() as u32;
            // SAFETY: `name` is writable for `length` characters.
            match unsafe { RegEnumKeyExW(self.0, names.len() as u32, name.as_mut_ptr(), &mut length, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) } {
                ERROR_NO_MORE_ITEMS => break,
                code => check(code)?,
            }
            names.push(String::from_utf16_lossy(&name[..length as usize]));
        }
        names.sort();
        Ok(names)
    }

    /// The value under `name` as it is kept, with its kind; none where there is no such value.
    fn value(&self, name: &str) -> Result<Option<(u32, Vec<u8>)>> {
        let name = wide(name);
        let mut bytes = vec![0u8; 512];
        loop {
            let (mut kind, mut size) = (0u32, bytes.len() as u32);
            // SAFETY: the name ends with a NUL and `bytes` is writable for `size` bytes.
            match unsafe { RegQueryValueExW(self.0, name.as_ptr(), std::ptr::null(), &mut kind, bytes.as_mut_ptr(), &mut size) } {
                ERROR_FILE_NOT_FOUND => return Ok(None),
                // The call says how much room the value needs.
                ERROR_MORE_DATA => bytes.resize(size as usize, 0),
                code => {
                    check(code)?;
                    bytes.truncate(size as usize);
                    return Ok(Some((kind, bytes)));
                }
            }
        }
    }

    /// The number under `name`, or none where no number is kept there.
    fn number(&self, name: &str) -> Result<Option<u32>> {
        Ok(self.value(name)?.filter(|(kind, _)| *kind == REG_DWORD).and_then(|(_, bytes)| Some(u32::from_le_bytes(bytes.try_into().ok()?))))
    }

    /// The texts under `name`: the one of a value that keeps one, each of a value that keeps
    /// a list, where a NUL ends each text and one more the list.
    fn texts(&self, name: &str) -> Result<Vec<String>> {
        let Some((_, bytes)) = self.value(name)?.filter(|(kind, _)| matches!(*kind, REG_SZ | REG_MULTI_SZ)) else {
            return Ok(Vec::new());
        };
        let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
        Ok(units.split(|unit| *unit == 0).take_while(|text| !text.is_empty()).map(String::from_utf16_lossy).collect())
    }
}

/// The domains a rule is for, from the names it keeps: a domain has a dot before it, a dot
/// alone stands for every name, and a name with dots inside and none before is a name that
/// the rule is for by itself. A name without a dot is the beginning of names, which no domain
/// stands for.
fn rule_domains(names: &[String]) -> Option<Vec<String>> {
    asked(names.iter().map(String::as_str).filter(|name| name.contains('.')), false)
}

/// The resolvers a rule names, with semicolons between them. A resolver that is named
/// otherwise than by its address is left out.
fn rule_servers(named: &str) -> Vec<IpAddr> {
    named.split(';').filter_map(|server| server.trim().parse().ok()).collect()
}

/// The rules of the name resolution policy that send the names under some domains to
/// resolvers of their own, whatever interface has them. Where a policy of the domain brought
/// rules, or only the key for them, Windows goes by those and passes over the ones that were
/// made on the host.
fn read_rules() -> Result<Vec<Resolvers>> {
    let Some(rules) = [POLICY_RULES, RULES].into_iter().find_map(|path| Key::open(HKEY_LOCAL_MACHINE, path).transpose()).transpose()? else {
        return Ok(Vec::new());
    };
    let mut all = Vec::new();
    for name in rules.below()? {
        // A rule may go between the listing and the reading.
        let Some(rule) = Key::open(rules.0, &name)? else {
            continue;
        };
        // A rule of DirectAccess is in force only while the host is away from the network
        // the rule is of, which the rule does not tell.
        if rule.number("ConfigOptions")?.is_none_or(|options| options & (GENERIC_SERVERS | DIRECT_ACCESS) != GENERIC_SERVERS) {
            continue;
        }
        let servers: Vec<IpAddr> = rule.texts("GenericDNSServers")?.iter().flat_map(|named| rule_servers(named)).collect();
        if let Some(domains) = rule_domains(&rule.texts("Name")?).filter(|_| !servers.is_empty()) {
            all.push(Resolvers { link: None, servers, search: Vec::new(), domains });
        }
    }
    Ok(all)
}

/// The settings of one IP version that an interface was given by hand: its resolvers and its
/// search domains, each as the list Windows keeps, with commas between.
struct Given {
    servers: String,
    search: String,
}

/// The text a pointer of the system leads to, or none behind a pointer that leads nowhere.
///
/// # Safety
///
/// `text` is null or points to UTF-16 that ends with a NUL.
unsafe fn pointed(text: *const u16) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: the caller says the text ends with a NUL.
    let length = (0..).take_while(|at| unsafe { *text.add(*at) } != 0).count();
    // SAFETY: the text is readable up to its NUL.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) })
}

/// The flag that says which IP version's settings a call is about.
fn version(v6: bool) -> u64 {
    if v6 { u64::from(DNS_SETTING_IPV6) } else { 0 }
}

fn given(interface: GUID, v6: bool) -> Result<Given> {
    let mut settings = DNS_INTERFACE_SETTINGS { Version: DNS_INTERFACE_SETTINGS_VERSION1, Flags: version(v6), ..Default::default() };
    // SAFETY: the settings are writable, and say which version of them the caller knows.
    check(unsafe { GetInterfaceDnsSettings(interface, &mut settings) })?;
    // SAFETY: the call filled the settings with texts of its own, which are freed once read.
    unsafe {
        let given = Given { servers: pointed(settings.NameServer), search: pointed(settings.SearchList) };
        FreeInterfaceDnsSettings(&mut settings);
        Ok(given)
    }
}

/// Gives an interface resolvers, search domains, or both, for one IP version.
fn give(interface: GUID, v6: bool, servers: Option<&str>, search: Option<&str>) -> Result<()> {
    let mut settings = DNS_INTERFACE_SETTINGS { Version: DNS_INTERFACE_SETTINGS_VERSION1, Flags: version(v6), ..Default::default() };
    let servers = servers.map(wide);
    let search = search.map(wide);
    if let Some(servers) = &servers {
        settings.Flags |= u64::from(DNS_SETTING_NAMESERVER);
        settings.NameServer = servers.as_ptr().cast_mut();
    }
    if let Some(search) = &search {
        settings.Flags |= u64::from(DNS_SETTING_SEARCHLIST);
        settings.SearchList = search.as_ptr().cast_mut();
    }
    // SAFETY: the texts the settings point to end with a NUL and outlast the call.
    check(unsafe { SetInterfaceDnsSettings(interface, &settings) })
}

/// The rules that send the names under some domains to resolvers of their own, whatever
/// interface has them.
const RULES: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// The rules of that kind which a policy of the domain brought.
const POLICY_RULES: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
/// A rule names resolvers that are reached through DirectAccess.
const DIRECT_ACCESS: u32 = 0x4;
/// A rule names resolvers for its domains.
const GENERIC_SERVERS: u32 = 0x8;

/// Writes the rule under `path` that sends the names under `domains` to `servers`.
fn write_rule(path: &str, domains: &[String], servers: &[IpAddr]) -> Result<()> {
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: the path ends with a NUL and `key` is writable.
    check(unsafe {
        RegCreateKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, std::ptr::null(), &mut key, std::ptr::null_mut())
    })?;
    let value = |name: &str, kind: u32, bytes: &[u8]| {
        // SAFETY: the name ends with a NUL and the data is readable for its length.
        check(unsafe { RegSetValueExW(key, wide(name).as_ptr(), 0, kind, bytes.as_ptr(), bytes.len() as u32) })
    };
    let units = |units: Vec<u16>| units.into_iter().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    // A rule is for the names that end with what it names: a domain with a dot before it.
    // The list has a NUL behind each name and one more behind the last.
    let names: Vec<u16> = domains.iter().flat_map(|domain| wide(&format!(".{}", domain.trim_matches('.')))).chain(std::iter::once(0)).collect();
    let addresses = servers.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(";");
    let written = value("Version", REG_DWORD, &1u32.to_le_bytes())
        .and_then(|()| value("Name", REG_MULTI_SZ, &units(names)))
        .and_then(|()| value("GenericDNSServers", REG_SZ, &units(wide(&addresses))))
        .and_then(|()| value("ConfigOptions", REG_DWORD, &GENERIC_SERVERS.to_le_bytes()));
    // SAFETY: the key is open and closed once.
    unsafe { RegCloseKey(key) };
    written
}

/// Removes the rule under `path`, if there is one.
fn delete_rule(path: &str) -> Result<()> {
    // SAFETY: the path ends with a NUL.
    match check(unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, wide(path).as_ptr()) }) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Resolvers for every name are those of the interface. Resolvers for the names under some
/// domains are a rule of the name resolution policy, which is kept under a name made of the
/// interface's own: a rule that an earlier run left is the one this run replaces.
pub(crate) fn set(link: Option<u32>, setting: &Setting) -> Result<Undo> {
    let Some(link) = link else {
        return Err(Error::new(std::io::ErrorKind::Unsupported, "Windows keeps resolvers for each interface, and none for the host as a whole"));
    };
    let luid = luid(link)?;
    let mut interface = GUID::from_u128(0);
    // SAFETY: the LUID is readable and the GUID writable.
    check(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut interface) })?;
    let [a, b, c, d, e, f, g, h] = interface.data4;
    let rule = format!(r"{RULES}\{{hostnet-{:08X}-{:04X}-{:04X}-{a:02X}{b:02X}-{c:02X}{d:02X}{e:02X}{f:02X}{g:02X}{h:02X}}}", interface.data1, interface.data2, interface.data3);
    delete_rule(&rule)?;
    let before = [given(interface, false)?, given(interface, true)?];
    let placed = rule.clone();
    let undo = move || -> Result<()> {
        delete_rule(&placed)?;
        for (v6, before) in [false, true].into_iter().zip(&before) {
            give(interface, v6, Some(&before.servers), Some(&before.search))?;
        }
        Ok(())
    };
    let search = setting.search.join(",");
    let of_version = |v6: bool| setting.servers.iter().filter(|server| server.is_ipv6() == v6).map(IpAddr::to_string).collect::<Vec<_>>().join(",");
    let set = if setting.domains.is_empty() {
        give(interface, false, Some(&of_version(false)), Some(&search)).and_then(|()| give(interface, true, Some(&of_version(true)), Some(&search)))
    } else {
        // The interface keeps the resolvers it has, which other names are asked of.
        let searched = if setting.search.is_empty() { Ok(()) } else { give(interface, false, None, Some(&search)).and_then(|()| give(interface, true, None, Some(&search))) };
        searched.and_then(|()| write_rule(&rule, &setting.domains, &setting.servers))
    };
    if let Err(error) = set {
        let _ = undo();
        return Err(error);
    }
    Ok(Box::new(undo))
}

/// A key of the registry that signals an event when anything below it changes.
struct Watched {
    key: HKEY,
    event: HANDLE,
}

// SAFETY: registry keys and events may be used from any thread.
unsafe impl Send for Watched {}
// SAFETY: as above.
unsafe impl Sync for Watched {}

impl Watched {
    /// Asks for the event to be signalled at the next change. The registry signals once for
    /// each asking.
    fn arm(&self) -> Result<()> {
        let changes = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC;
        // SAFETY: the key and the event are open.
        check(unsafe { RegNotifyChangeKeyValue(self.key, 1, changes, self.event, 1) })
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        // SAFETY: each handle is open and released once.
        unsafe {
            CloseHandle(self.event);
            RegCloseKey(self.key);
        }
    }
}

unsafe extern "system" fn signalled(context: *mut c_void, _timed_out: bool) {
    worker::notify(context as usize as u64);
}

/// Reads the resolvers again whenever the registry said that a setting changed.
struct RegistrySource {
    shared: Arc<Shared<Resolvers>>,
    keys: Arc<Vec<Watched>>,
}

impl Source for RegistrySource {
    fn ready(&mut self) -> Result<()> {
        // The registry is asked again before the reading, so that a change after the
        // reading signals.
        let result = self.keys.iter().try_for_each(Watched::arm).and_then(|()| list());
        match result {
            Ok(resolvers) => {
                self.shared.replace(resolvers);
                Ok(())
            }
            Err(error) => {
                self.shared.fail(&error);
                Err(error)
            }
        }
    }
}

/// The waits on the events of the keys, which end before the source goes: nothing tells the
/// worker of a source that is gone. The keys and their events stay open until the waits have
/// ended, also where the source went first, as one does whose reading failed.
struct Watch {
    waits: Vec<HANDLE>,
    /// Dropped after the waits have ended, as the fields below are.
    _registration: Registration,
    _keys: Arc<Vec<Watched>>,
}

// SAFETY: waits may be ended from any thread.
unsafe impl Send for Watch {}
// SAFETY: as above; nothing else is done with them.
unsafe impl Sync for Watch {}

impl Drop for Watch {
    fn drop(&mut self) {
        for wait in self.waits.drain(..) {
            // The call returns once no callback of the wait runs any more. A callback waits
            // for nothing this thread holds.
            // SAFETY: the wait is open and ended once.
            unsafe { UnregisterWaitEx(wait, INVALID_HANDLE_VALUE) };
        }
    }
}

pub(crate) fn watch() -> Result<Watcher<Resolvers>> {
    let shared = Shared::new(Vec::new());
    let mut keys = Vec::new();
    for path in KEYS {
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: the path is NUL-terminated and `key` is writable.
        check(unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, KEY_NOTIFY, &mut key) })?;
        // SAFETY: plain creation of an event that resets itself, not signalled, without a name.
        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        if event.is_null() {
            let error = Error::last_os_error();
            // SAFETY: the key is open and closed once.
            unsafe { RegCloseKey(key) };
            return Err(error);
        }
        keys.push(Watched { key, event });
    }
    let keys = Arc::new(keys);
    let registration = worker::register(RegistrySource { shared: shared.clone(), keys: keys.clone() })?;
    let mut watch = Watch { waits: Vec::new(), _registration: registration, _keys: keys.clone() };
    for key in keys.iter() {
        let mut wait: HANDLE = std::ptr::null_mut();
        // SAFETY: the callback takes a number for its context, and the event stays open for
        // as long as the wait.
        if unsafe { RegisterWaitForSingleObject(&mut wait, key.event, Some(signalled), watch._registration.id() as usize as *const c_void, INFINITE, WT_EXECUTEINWAITTHREAD) } == 0 {
            return Err(Error::last_os_error());
        }
        watch.waits.push(wait);
        key.arm()?;
    }
    worker::paused(|| list().map(|resolvers| shared.reset(resolvers)))?;
    Ok(Watcher::new(shared, watch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_is_for_the_domains_and_the_resolvers_it_names() {
        let domains = |names: &[&str]| rule_domains(&names.iter().map(|name| (*name).to_owned()).collect::<Vec<_>>()).map(|domains| domains.join(" "));
        assert_eq!(domains(&[".corp.example", "host.lab.example", ".CORP.example"]).as_deref(), Some("corp.example host.lab.example"));
        assert_eq!(domains(&["."]).as_deref(), Some(""));
        assert_eq!(domains(&[".corp.example", "."]).as_deref(), Some("corp.example ."));
        // The beginning of names is under no domain.
        assert_eq!(domains(&["host"]), None);
        let servers: Vec<IpAddr> = ["192.0.2.53", "2001:db8::53"].iter().map(|server| server.parse().unwrap()).collect();
        assert_eq!(rule_servers("192.0.2.53; 2001:db8::53;resolver.corp.example"), servers);
    }
}
