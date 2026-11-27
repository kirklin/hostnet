//! What the Unix systems share.

pub(crate) mod poller;
/// Linux keeps its resolvers in a file.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) mod resolv;
