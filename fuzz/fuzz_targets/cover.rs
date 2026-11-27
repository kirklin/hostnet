//! Any prefixes to include and to exclude: the prefixes that cover what is left hold an
//! address exactly when a prefix that was included holds it and none that was excluded does,
//! and no two of them hold the same address.

#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use arbitrary::Arbitrary;
use ipnet::IpNet;
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Prefix {
    v6: bool,
    address: [u8; 16],
    length: u8,
}

impl Prefix {
    fn address(&self) -> IpAddr {
        let bytes = self.address;
        if self.v6 { IpAddr::V6(Ipv6Addr::from(bytes)) } else { IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])) }
    }

    fn net(&self) -> IpNet {
        let whole = if self.v6 { 128 } else { 32 };
        IpNet::new(self.address(), self.length % (whole + 1)).expect("a length within the address")
    }
}

fuzz_target!(|input: (Vec<Prefix>, Vec<Prefix>, Vec<Prefix>)| {
    let (include, exclude, probes) = input;
    // Each prefix makes the result longer by at most as many prefixes as an address has bits.
    if include.len() + exclude.len() > 64 {
        return;
    }
    let included: Vec<IpNet> = include.iter().map(Prefix::net).collect();
    let excluded: Vec<IpNet> = exclude.iter().map(Prefix::net).collect();
    let covered = hostnet::cover(&included, &excluded);
    // The ends of every prefix are where what is covered may begin and end.
    let ends = included.iter().chain(&excluded).chain(&covered).flat_map(|net| [net.network(), net.broadcast()]);
    for address in probes.iter().map(Prefix::address).chain(ends) {
        let wanted = included.iter().any(|net| net.contains(&address)) && !excluded.iter().any(|net| net.contains(&address));
        let holding = covered.iter().filter(|net| net.contains(&address)).count();
        assert_eq!(holding, usize::from(wanted), "{address} with {included:?} without {excluded:?} in {covered:?}");
    }
});
