//! What each system brings: how its settings are read and changed, and how it tells that
//! they changed.

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) mod unix;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use linux::{divert, links, owner, resolvers, routes, rules, socket};
