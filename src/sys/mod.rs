//! What each system brings: how its settings are read and changed, and how it tells that
//! they changed.

#[cfg(unix)]
pub(crate) mod unix;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use linux::{divert, links, owner, resolvers, routes, rules, socket};

#[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "illumos", test, feature = "fuzzing"))]
// illumos lists nothing in the messages of its routing socket, and has no use for what reads
// a listing.
#[cfg_attr(not(any(target_vendor = "apple", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd")), allow(dead_code))]
pub(crate) mod rtsock;

// What reads the tables and the files of illumos reads them wherever it is tested.
#[cfg(any(target_os = "illumos", test, feature = "fuzzing"))]
#[cfg_attr(not(target_os = "illumos"), allow(dead_code))]
pub(crate) mod illumos;
#[cfg(target_os = "illumos")]
pub(crate) use illumos::{links, owner, resolvers, routes, socket};

#[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
pub(crate) mod bsd;
#[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
pub(crate) use bsd::{links, owner, resolvers, routes, socket};

#[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "illumos", windows))]
pub(crate) mod routed;
#[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "illumos", windows))]
pub(crate) use routed as divert;

#[cfg(windows)]
pub(crate) mod windows;
#[cfg(windows)]
pub(crate) use windows::{links, owner, resolvers, routes, socket};
