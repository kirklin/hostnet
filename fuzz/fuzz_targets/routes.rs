//! Any route a program could ask for, written as the message that adds it on each system and
//! read back from the message: the route that is read is the route that was written.

#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use arbitrary::Arbitrary;
use ipnet::IpNet;
use libfuzzer_sys::fuzz_target;
use hostnet::routes::{Kind, Origin, Route};

#[derive(Debug, Arbitrary)]
struct Input {
    v6: bool,
    destination: [u8; 16],
    length: u8,
    gateway: Option<[u8; 16]>,
    /// The interface, which a route without a router always names.
    link: Option<u16>,
    own: [u8; 16],
    blackhole: bool,
    origin: u8,
    mtu: Option<u32>,
}

/// An address of the family, of the kind a route goes to or through: the systems keep the
/// addresses of one link and of groups in forms of their own.
fn address(v6: bool, bytes: [u8; 16]) -> Option<IpAddr> {
    let ip = if v6 { IpAddr::V6(Ipv6Addr::from(bytes)) } else { IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])) };
    let plain = match ip {
        IpAddr::V4(ip) => !ip.is_multicast() && !ip.is_link_local(),
        IpAddr::V6(ip) => !ip.is_multicast() && !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none(),
    };
    plain.then_some(ip)
}

fuzz_target!(|input: Input| {
    let whole = if input.v6 { 128 } else { 32 };
    let Some(destination) = address(input.v6, input.destination) else {
        return;
    };
    let net = IpNet::new(destination, input.length % (whole + 1)).expect("a length within the address").trunc();
    let mut route = Route::new(net);
    let gateway = input.gateway.and_then(|bytes| address(input.v6, bytes)).filter(|ip| !ip.is_unspecified());
    let link = input.link.filter(|index| *index != 0).map(u32::from);
    match (gateway, link) {
        (Some(gateway), link) => {
            route = route.gateway(gateway);
            route.link = link;
        }
        (None, Some(link)) => route = route.link(link),
        // A route that names neither says nothing a system could add.
        (None, None) => return,
    }
    if input.blackhole {
        route = route.kind(Kind::Blackhole);
    }
    route = match input.origin % 3 {
        1 => route.origin(Origin::Other(1)),
        2 => route.origin(Origin::Other(2)),
        _ => route,
    };
    route.mtu = input.mtu.filter(|mtu| *mtu != 0);
    let own = address(input.v6, input.own).filter(|ip| !ip.is_unspecified());
    // An interface that is named by one of its addresses has one.
    if route.gateway.is_none() && own.is_none() {
        return;
    }
    hostnet::fuzzing::routing_message_written(&route, own.filter(|_| route.gateway.is_none()));
});
