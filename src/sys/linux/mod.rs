//! Linux and Android: everything goes over netlink.

pub(crate) mod divert;
pub(crate) mod links;
mod netlink;
mod nft;
pub(crate) mod owner;
pub(crate) mod resolvers;
pub(crate) mod routes;
pub(crate) mod rules;
pub(crate) mod socket;
mod xtables;
