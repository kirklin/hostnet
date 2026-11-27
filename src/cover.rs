//! What is left of a set of prefixes after another set is taken out of it.

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// The fewest prefixes that together hold every address inside a prefix of `include` and
/// outside every prefix of `exclude`, the IPv4 prefixes first, each family in ascending order.
///
/// Routes for these prefixes carry what `include` names and leave what `exclude` names to the
/// routes the host already has.
///
/// ```
/// let include = ["10.0.0.0/8".parse().unwrap()];
/// let exclude = ["10.128.0.0/9".parse().unwrap(), "10.0.0.0/10".parse().unwrap()];
/// assert_eq!(hostnet::cover(&include, &exclude), ["10.64.0.0/10".parse().unwrap()]);
/// ```
pub fn cover(include: &[IpNet], exclude: &[IpNet]) -> Vec<IpNet> {
    let include = IpNet::aggregate(&include.to_vec());
    let exclude = IpNet::aggregate(&exclude.to_vec());
    let mut left = Vec::new();
    for width in [32, 128] {
        let blocks = |nets: &[IpNet]| {
            let mut blocks: Vec<Block> = nets.iter().filter_map(|net| Block::of(net, width)).collect();
            blocks.sort_unstable_by_key(|block| (block.bits, block.len));
            blocks
        };
        let exclude = blocks(&exclude);
        for block in blocks(&include) {
            // Aggregated prefixes do not overlap, so those that overlap `block` lie next to
            // each other.
            let first = exclude.partition_point(|other| other.last(width) < block.bits);
            let after = exclude.partition_point(|other| other.bits <= block.last(width));
            leave(block, &exclude[first..after], width, &mut left);
        }
    }
    left
}

/// A prefix of a family whose addresses are `width` bits wide, as the bits of its first
/// address and its length.
#[derive(Clone, Copy)]
struct Block {
    bits: u128,
    len: u8,
}

impl Block {
    fn of(net: &IpNet, width: u8) -> Option<Block> {
        match (net.trunc(), width) {
            (IpNet::V4(net), 32) => Some(Block { bits: u128::from(u32::from(net.addr())), len: net.prefix_len() }),
            (IpNet::V6(net), 128) => Some(Block { bits: u128::from(net.addr()), len: net.prefix_len() }),
            _ => None,
        }
    }

    /// The bits of the last address.
    fn last(self, width: u8) -> u128 {
        self.bits | host_bits(width - self.len)
    }

    fn net(self, width: u8) -> IpNet {
        if width == 32 {
            IpNet::V4(Ipv4Net::new(Ipv4Addr::from(self.bits as u32), self.len).expect("a length of at most 32"))
        } else {
            IpNet::V6(Ipv6Net::new(Ipv6Addr::from(self.bits), self.len).expect("a length of at most 128"))
        }
    }
}

/// A number whose lowest `count` bits are set.
fn host_bits(count: u8) -> u128 {
    if count == 128 { u128::MAX } else { (1 << count) - 1 }
}

/// Adds to `left` the largest blocks inside `block` that none of `exclude` touches. `exclude`
/// is in ascending order, and each of its blocks overlaps `block`.
fn leave(block: Block, exclude: &[Block], width: u8, left: &mut Vec<IpNet>) {
    if exclude.is_empty() {
        left.push(block.net(width));
        return;
    }
    // A block that overlaps this one and is no longer holds all of it.
    if exclude.iter().any(|other| other.len <= block.len) {
        return;
    }
    // Every block of `exclude` is longer, and lies in one half or the other.
    let upper = Block { bits: block.bits | (1 << (width - block.len - 1)), len: block.len + 1 };
    let lower = Block { bits: block.bits, len: block.len + 1 };
    let split = exclude.partition_point(|other| other.bits < upper.bits);
    leave(lower, &exclude[..split], width, left);
    leave(upper, &exclude[split..], width, left);
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use proptest::prelude::*;

    use super::*;

    /// Whether `address` lies in one of `nets`.
    fn holds(nets: &[IpNet], address: IpAddr) -> bool {
        nets.iter().any(|net| net.contains(&address))
    }

    fn nets(texts: &[&str]) -> Vec<IpNet> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    #[test]
    fn nothing_excluded_leaves_the_aggregate() {
        assert_eq!(cover(&nets(&["10.0.0.0/9", "10.128.0.0/9", "10.1.0.0/16"]), &[]), nets(&["10.0.0.0/8"]));
    }

    #[test]
    fn everything_excluded_leaves_nothing() {
        assert_eq!(cover(&nets(&["10.0.0.0/8", "fd00::/8"]), &nets(&["0.0.0.0/0", "::/0"])), nets(&[]));
    }

    #[test]
    fn one_address_out_of_everything() {
        let left = cover(&nets(&["0.0.0.0/0"]), &nets(&["192.0.2.1/32"]));
        assert_eq!(left.len(), 32);
        assert!(!holds(&left, "192.0.2.1".parse().unwrap()));
        assert!(holds(&left, "192.0.2.0".parse().unwrap()));
        assert!(holds(&left, "192.0.2.2".parse().unwrap()));
    }

    #[test]
    fn families_stay_apart() {
        let left = cover(&nets(&["::/0", "0.0.0.0/0"]), &nets(&["8000::/1", "128.0.0.0/1"]));
        assert_eq!(left, nets(&["0.0.0.0/1", "::/1"]));
    }

    #[test]
    fn host_bits_of_a_prefix_do_not_count() {
        assert_eq!(cover(&nets(&["10.0.0.7/30"]), &nets(&["10.0.0.7/31"])), nets(&["10.0.0.4/31"]));
    }

    /// A prefix inside 10.0.0.0/24 or inside fd00::/120, so that every address can be checked.
    fn small_net() -> impl Strategy<Value = IpNet> {
        (any::<bool>(), 0u8..=8, any::<u8>()).prop_map(|(v6, extra, host)| {
            if v6 {
                let address = Ipv6Addr::from(u128::from(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)) | u128::from(host));
                IpNet::new(IpAddr::V6(address), 120 + extra).unwrap().trunc()
            } else {
                IpNet::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, host)), 24 + extra).unwrap().trunc()
            }
        })
    }

    proptest! {
        #[test]
        fn every_address_is_on_the_right_side(
            include in prop::collection::vec(small_net(), 0..12),
            exclude in prop::collection::vec(small_net(), 0..12),
        ) {
            let left = cover(&include, &exclude);
            for host in 0..=255u8 {
                let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, host));
                let v6 = IpAddr::V6(Ipv6Addr::from(u128::from(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)) | u128::from(host)));
                for address in [v4, v6] {
                    let wanted = holds(&include, address) && !holds(&exclude, address);
                    prop_assert_eq!(left.iter().filter(|net| net.contains(&address)).count(), usize::from(wanted), "{}", address);
                }
            }
            // No two of them make one larger prefix, and they come in order.
            prop_assert_eq!(&IpNet::aggregate(&left), &left);
        }
    }
}
