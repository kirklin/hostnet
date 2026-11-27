//! Windows: the IP Helper API, and the Windows Filtering Platform.

pub(crate) mod firewall;
mod ip;
pub(crate) mod links;
pub(crate) mod owner;
pub(crate) mod resolvers;
pub(crate) mod routes;
pub(crate) mod socket;
mod worker;

/// The number Windows knows the interface with this index by for as long as the interface
/// exists, which the index is not.
pub(crate) fn luid(index: u32) -> std::io::Result<u64> {
    // SAFETY: both members of the union are the same 64 bits.
    Ok(unsafe { ip::luid(index)?.Value })
}
