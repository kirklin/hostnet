//! What refuses, on Windows, the traffic that should go into an interface and would leave by
//! another: filters of the Windows Filtering Platform on the two layers that authorize
//! outgoing connections. They belong to a session that ends with its handle or with the
//! process, and go with it.
//!
//! A sublayer of the library's own holds them, heavier than any other, so that its refusals
//! stand. The heaviest filter that matches a connection decides:
//!
//! | weight | does | to |
//! | --- | --- | --- |
//! | 15 | permits, and no other sublayer may refuse | the connections of this program |
//! | 14 | permits | connections within the host |
//! | 13 | permits | connections that leave through the interface |
//! | 12 | refuses | questions to a resolver, on port 53, by another interface |
//! | 11 | permits | the excluded destinations, and what an interface needs to keep its addresses and its neighbors: DHCP, router solicitations, neighbor discovery |
//! | 0 | refuses | the included destinations, and every destination of a family the interface carries nothing of |

use std::ffi::c_void;
use std::io::{Error, Result};
use std::mem::zeroed;

use ipnet::IpNet;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET,
    FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0,
    FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0,
};
use windows_sys::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, UuidCreate};
use windows_sys::core::GUID;

use super::ip::wide;
use crate::Family;

/// The session that holds the filters.
pub(crate) struct Firewall {
    engine: HANDLE,
}

// SAFETY: the handle of an engine session may be used and closed from any thread.
unsafe impl Send for Firewall {}
// SAFETY: as above; the handle is only closed.
unsafe impl Sync for Firewall {}

impl Drop for Firewall {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed once; the session's filters go with it.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

/// The result of a call of the platform, which is zero or an error code of Windows.
fn check(code: u32) -> Result<()> {
    if code == 0 { Ok(()) } else { Err(Error::from_raw_os_error(code as i32)) }
}

fn new_guid() -> Result<GUID> {
    // SAFETY: plain old data, filled in by the call.
    let mut guid: GUID = unsafe { zeroed() };
    // SAFETY: `guid` is writable. A GUID that is only unique on this machine, which the call
    // reports with a status above zero, serves as well.
    if unsafe { UuidCreate(&mut guid) } < 0 {
        return Err(Error::other("Windows made no identifier for the filters"));
    }
    Ok(guid)
}

/// One of the things a filter compares, with the memory its value points into.
enum Value {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(Box<u64>),
    V4(Box<FWP_V4_ADDR_AND_MASK>),
    V6(Box<FWP_V6_ADDR_AND_MASK>),
    Blob(*mut FWP_BYTE_BLOB),
}

/// A condition of a filter: a field, how it is compared, and what with.
struct Condition {
    field: GUID,
    flags: bool,
    value: Value,
}

fn equals(field: GUID, value: Value) -> Condition {
    Condition { field, flags: false, value }
}

/// The condition that the destination lies in `net`.
fn to(net: &IpNet) -> Condition {
    equals(FWPM_CONDITION_IP_REMOTE_ADDRESS, match net {
        // The platform takes an IPv4 address as a number in the order of the host.
        IpNet::V4(net) => Value::V4(Box::new(FWP_V4_ADDR_AND_MASK { addr: u32::from(net.network()), mask: u32::from(net.netmask()) })),
        IpNet::V6(net) => Value::V6(Box::new(FWP_V6_ADDR_AND_MASK { addr: net.network().octets(), prefixLength: net.prefix_len() })),
    })
}

impl Condition {
    fn raw(&mut self) -> FWPM_FILTER_CONDITION0 {
        // SAFETY: plain old data.
        let mut raw: FWPM_FILTER_CONDITION0 = unsafe { zeroed() };
        raw.fieldKey = self.field;
        raw.matchType = if self.flags { FWP_MATCH_FLAGS_ALL_SET } else { FWP_MATCH_EQUAL };
        match &mut self.value {
            Value::U8(value) => {
                raw.conditionValue.r#type = FWP_UINT8;
                raw.conditionValue.Anonymous.uint8 = *value;
            }
            Value::U16(value) => {
                raw.conditionValue.r#type = FWP_UINT16;
                raw.conditionValue.Anonymous.uint16 = *value;
            }
            Value::U32(value) => {
                raw.conditionValue.r#type = FWP_UINT32;
                raw.conditionValue.Anonymous.uint32 = *value;
            }
            Value::U64(value) => {
                raw.conditionValue.r#type = FWP_UINT64;
                raw.conditionValue.Anonymous.uint64 = &raw mut **value;
            }
            Value::V4(value) => {
                raw.conditionValue.r#type = FWP_V4_ADDR_MASK;
                raw.conditionValue.Anonymous.v4AddrMask = &raw mut **value;
            }
            Value::V6(value) => {
                raw.conditionValue.r#type = FWP_V6_ADDR_MASK;
                raw.conditionValue.Anonymous.v6AddrMask = &raw mut **value;
            }
            Value::Blob(blob) => {
                raw.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                raw.conditionValue.Anonymous.byteBlob = *blob;
            }
        }
        raw
    }
}

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;

impl Firewall {
    /// Refuses what goes to `include` and to none of `exclude` by another interface than
    /// the one with this LUID, everything of a family that is not among `carried`, and every
    /// question to a resolver by another interface.
    pub fn install(luid: u64, include: &[IpNet], exclude: &[IpNet], carried: &[Family]) -> Result<Firewall> {
        // SAFETY: plain old data.
        let mut session: FWPM_SESSION0 = unsafe { zeroed() };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec = u32::MAX;
        let mut engine: HANDLE = std::ptr::null_mut();
        // SAFETY: the session is complete and `engine` is writable.
        check(unsafe { FwpmEngineOpen0(std::ptr::null(), RPC_C_AUTHN_WINNT, std::ptr::null(), &session, &mut engine) })?;
        let firewall = Firewall { engine };
        // SAFETY: the engine is open.
        check(unsafe { FwpmTransactionBegin0(engine, 0) })?;
        match firewall.fill(luid, include, exclude, carried) {
            // SAFETY: the transaction was begun on this engine.
            Ok(()) => check(unsafe { FwpmTransactionCommit0(engine) })?,
            Err(error) => {
                // SAFETY: as above.
                unsafe { FwpmTransactionAbort0(engine) };
                return Err(error);
            }
        }
        Ok(firewall)
    }

    fn fill(&self, luid: u64, include: &[IpNet], exclude: &[IpNet], carried: &[Family]) -> Result<()> {
        let mut name = wide("hostnet");
        let mut provider_key = new_guid()?;
        // SAFETY: plain old data.
        let mut provider: FWPM_PROVIDER0 = unsafe { zeroed() };
        provider.providerKey = provider_key;
        provider.displayData.name = name.as_mut_ptr();
        // SAFETY: the provider is complete, and what it points to lives through the call.
        check(unsafe { FwpmProviderAdd0(self.engine, &provider, std::ptr::null_mut()) })?;
        let sublayer_key = new_guid()?;
        // SAFETY: plain old data.
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { zeroed() };
        sublayer.subLayerKey = sublayer_key;
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.providerKey = &mut provider_key;
        sublayer.weight = u16::MAX;
        // SAFETY: as above.
        check(unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, std::ptr::null_mut()) })?;

        // What names this program to the platform.
        let program = std::env::current_exe()?;
        let path = wide(&program.to_string_lossy());
        let mut application: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: the path is NUL-terminated and `application` is writable.
        check(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut application) })?;

        let mut add = |layer: GUID, weight: u8, permit: bool, hard: bool, mut conditions: Vec<Condition>| -> Result<()> {
            let mut raw: Vec<FWPM_FILTER_CONDITION0> = conditions.iter_mut().map(Condition::raw).collect();
            // SAFETY: plain old data.
            let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
            filter.displayData.name = name.as_mut_ptr();
            filter.providerKey = &mut provider_key;
            filter.layerKey = layer;
            filter.subLayerKey = sublayer_key;
            filter.weight.r#type = FWP_UINT8;
            filter.weight.Anonymous.uint8 = weight;
            filter.numFilterConditions = raw.len() as u32;
            // A filter without conditions points to none.
            filter.filterCondition = if raw.is_empty() { std::ptr::null_mut() } else { raw.as_mut_ptr() };
            filter.action.r#type = if permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
            filter.flags = if hard { FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT } else { 0 };
            // SAFETY: the filter is complete, and what it points to lives through the call.
            check(unsafe { FwpmFilterAdd0(self.engine, &filter, std::ptr::null_mut(), std::ptr::null_mut()) })
        };

        let filled = (|| -> Result<()> {
            for (layer, v4, family) in [(FWPM_LAYER_ALE_AUTH_CONNECT_V4, true, Family::V4), (FWPM_LAYER_ALE_AUTH_CONNECT_V6, false, Family::V6)] {
                let of_layer = |net: &&IpNet| net.addr().is_ipv4() == v4;
                add(layer, 15, true, true, vec![equals(FWPM_CONDITION_ALE_APP_ID, Value::Blob(application))])?;
                add(layer, 14, true, false, vec![Condition { field: FWPM_CONDITION_FLAGS, flags: true, value: Value::U32(FWP_CONDITION_FLAG_IS_LOOPBACK) }])?;
                add(layer, 13, true, false, vec![equals(FWPM_CONDITION_IP_LOCAL_INTERFACE, Value::U64(Box::new(luid)))])?;
                // Conditions on one field are alternatives; those on different fields all hold.
                add(layer, 12, false, false, vec![
                    equals(FWPM_CONDITION_IP_REMOTE_PORT, Value::U16(53)),
                    equals(FWPM_CONDITION_IP_PROTOCOL, Value::U8(UDP)),
                    equals(FWPM_CONDITION_IP_PROTOCOL, Value::U8(TCP)),
                ])?;
                let excluded: Vec<Condition> = exclude.iter().filter(of_layer).map(to).collect();
                if !excluded.is_empty() {
                    add(layer, 11, true, false, excluded)?;
                }
                // The client of the family's address configuration, from its port to the
                // server's.
                let (client, server) = if v4 { (68, 67) } else { (546, 547) };
                add(layer, 11, true, false, vec![
                    equals(FWPM_CONDITION_IP_PROTOCOL, Value::U8(UDP)),
                    equals(FWPM_CONDITION_IP_LOCAL_PORT, Value::U16(client)),
                    equals(FWPM_CONDITION_IP_REMOTE_PORT, Value::U16(server)),
                ])?;
                if !v4 {
                    // The type of an ICMP message is where a port would be: router
                    // solicitations, neighbor solicitations and neighbor advertisements.
                    let mut discovery = vec![equals(FWPM_CONDITION_IP_PROTOCOL, Value::U8(ICMPV6))];
                    discovery.extend([133, 135, 136].map(|kind| equals(FWPM_CONDITION_IP_LOCAL_PORT, Value::U16(kind))));
                    add(layer, 11, true, false, discovery)?;
                }
                let included: Vec<&IpNet> = include.iter().filter(of_layer).collect();
                // Every destination needs no condition: those of a family that goes into the
                // interface nowhere, and those of one whose every destination was included.
                if !carried.contains(&family) || included.iter().any(|net| net.prefix_len() == 0) {
                    add(layer, 0, false, false, Vec::new())?;
                } else {
                    add(layer, 0, false, false, included.into_iter().map(to).collect())?;
                }
            }
            Ok(())
        })();
        // SAFETY: the blob came from the platform and is freed once.
        unsafe { FwpmFreeMemory0((&raw mut application).cast::<*mut c_void>()) };
        filled
    }
}
