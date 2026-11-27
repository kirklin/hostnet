//! What the Unix systems share.

pub(crate) mod poller;
/// The Apple systems keep their resolvers elsewhere.
#[cfg(not(target_vendor = "apple"))]
pub(crate) mod resolv;
