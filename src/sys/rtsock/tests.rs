//! The messages of each system, as each system wrote them, read on whatever system the tests
//! run on.

use super::layout::{DARWIN, FREEBSD, ILLUMOS, NETBSD, OPENBSD, RTM_ADD, RTM_GET};
use super::*;

fn net(text: &str) -> IpNet {
    text.parse().unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// A message that was written is read back as the route it was written for.
#[test]
fn what_is_written_is_read() {
    for layout in [&DARWIN, &FREEBSD, &NETBSD, &OPENBSD, &ILLUMOS] {
        // The table these systems use unless told is their table 0, whatever the number of
        // the main table is where the tests run.
        let to = |text: &str| Route::new(net(text)).table(0);
        for route in [
            to("198.51.100.0/24").gateway(ip("192.0.2.1")),
            to("198.51.100.0/24").link(7),
            to("198.51.100.7/32").gateway(ip("192.0.2.1")).link(7),
            to("0.0.0.0/1").link(9),
            to("0.0.0.0/0").gateway(ip("192.0.2.1")),
            to("2001:db8::/32").gateway(ip("2001:db8:1::1")),
            to("2001:db8::/32").gateway(ip("fe80::1")).link(4),
            to("::/1").link(9),
            to("2001:db8::7/128").link(9),
            to("203.0.113.0/24").link(3).kind(Kind::Blackhole),
            to("203.0.113.7/32").gateway(ip("192.0.2.1")).origin(Origin::Other(2)),
            to("0.0.0.0/0").gateway(ip("192.0.2.1")).link(2).origin(Origin::Other(1)),
        ] {
            let bytes = write(layout, &Request { kind: RTM_ADD, route: &route, seq: 41, best: false, own: None });
            assert_eq!(usize::from(u16::from_ne_bytes([bytes[0], bytes[1]])), bytes.len());
            let mut read: Vec<Message> = messages(layout, &bytes).collect();
            assert_eq!(read.len(), 1);
            let Some(Message::Route(message)) = read.pop() else {
                panic!("a message about a route was read as something else");
            };
            assert_eq!((message.kind, message.seq), (RTM_ADD, 41));
            assert_eq!(message.route(layout, 0), Some(route.clone()), "{route:?} in {} bytes", bytes.len());
        }
    }
}

#[test]
fn a_question_names_the_destination_and_asks_for_the_interface() {
    for layout in [&DARWIN, &FREEBSD, &NETBSD, &OPENBSD, &ILLUMOS] {
        let question = Route::new(net("198.51.100.7/32")).table(0);
        let bytes = write(layout, &Request { kind: RTM_GET, route: &question, seq: 5, best: true, own: None });
        let Some(Message::Route(message)) = messages(layout, &bytes).next() else {
            panic!("a message about a route was read as something else");
        };
        assert_eq!(message.addresses.ip(layout, RTA_DST), Some((ip("198.51.100.7"), 0)));
        assert!(message.addresses.raw(RTA_NETMASK).is_none() && message.flags & RTF_HOST == 0);
        assert_eq!(message.addresses.link(layout, RTA_IFP).map(|(index, _)| index), Some(0));
    }
}

#[test]
fn masks_are_read_whole_and_cut_short() {
    // A mask as macOS lists it: cut off behind its last byte that is not zero, with a family
    // that says nothing.
    let cut = [5u8, 0xff, 0, 0, 0xff];
    let whole = [16u8, 2, 0, 0, 0xff, 0xff, 0xf0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let none = [0u8];
    for (mask, length) in [(&cut[..], 8), (&whole[..], 20), (&none[..], 0)] {
        let mut bytes = vec![0u8; 16];
        bytes[0] = 16;
        bytes[1] = 2;
        bytes[4..8].copy_from_slice(&[10, 0, 0, 0]);
        bytes.extend_from_slice(mask);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        let addresses = Addresses::read(&DARWIN, (1 << RTA_DST) | (1 << RTA_NETMASK), &bytes);
        assert_eq!(addresses.prefix(&DARWIN, RTA_NETMASK, &ip("10.0.0.0")), Some(length));
    }
}

#[test]
fn the_interface_in_a_link_local_address_is_taken_out_of_it() {
    let mut bytes = vec![0u8; 28];
    bytes[0] = 28;
    bytes[1] = DARWIN.inet6;
    bytes[8..12].copy_from_slice(&[0xfe, 0x80, 0, 0x12]);
    bytes[23] = 1;
    let addresses = Addresses::read(&DARWIN, 1 << RTA_GATEWAY, &bytes);
    assert_eq!(addresses.ip(&DARWIN, RTA_GATEWAY), Some((ip("fe80::1"), 0x12)));
}

#[test]
fn bytes_that_are_no_messages_are_read_as_none() {
    for layout in [&DARWIN, &FREEBSD, &NETBSD, &OPENBSD, &ILLUMOS] {
        assert_eq!(messages(layout, &[]).count(), 0);
        assert_eq!(messages(layout, &[3, 0, 5]).count(), 0);
        assert_eq!(messages(layout, &[200, 0, 5, 1, 0, 0]).count(), 0);
        // A message of the right version that ends before its header does.
        let short = [8u8, 0, layout.version, RTM_ADD, 0, 0, 0, 0];
        assert!(matches!(messages(layout, &short).next(), Some(Message::Other)));
        assert_eq!(routes(layout, &short, 0), []);
        assert_eq!(links(layout, &short), []);
    }
}

/// What this system lists is read without anything left over that is not understood.
#[test]
#[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
fn what_this_system_lists_is_read() {
    let links = crate::links::list().unwrap();
    let loopback = links.iter().find(|link| link.kind == LinkKind::Loopback).expect("a loopback interface");
    assert!(loopback.name.starts_with("lo"), "{loopback:?}");
    assert!(loopback.addresses.iter().any(|address| address.net == net("127.0.0.1/8")), "{loopback:?}");
    assert!(loopback.addresses.iter().any(|address| address.net == net("::1/128")), "{loopback:?}");
    let routes = crate::routes::list().unwrap();
    assert!(routes.iter().any(|route| route.link == Some(loopback.index)), "{routes:#?}");
    for route in &routes {
        assert!(route.link.is_none_or(|index| links.iter().any(|link| link.index == index)), "{route:?}");
    }
}
