//! Linux and Android: everything goes over netlink.

pub(crate) mod links;
mod netlink;
pub(crate) mod owner;
pub(crate) mod routes;
pub(crate) mod rules;
pub(crate) mod socket;
