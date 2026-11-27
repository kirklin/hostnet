//! What the fuzz targets of `fuzz/` reach of the inside: every reader of bytes that a system or
//! a file hands the library. No part of the library's interface.

use std::net::SocketAddr;

use crate::Protocol;
use crate::routes::Route;
use crate::sys::illumos::{mib, procfs};
use crate::sys::rtsock::layout::{DARWIN, FREEBSD, ILLUMOS, Layout, NETBSD, OPENBSD, RTM_ADD};
use crate::sys::rtsock::{self, Message, Request};

/// The layouts of the routing messages of every system that has such messages.
const LAYOUTS: [&Layout; 5] = [&DARWIN, &FREEBSD, &NETBSD, &OPENBSD, &ILLUMOS];

/// Reads `bytes` as the routing messages of each system, in every way the library reads
/// such messages: one by one, as a listing of routes and as a listing of interfaces.
pub fn routing_messages(bytes: &[u8]) {
    for layout in LAYOUTS {
        for message in rtsock::messages(layout, bytes) {
            if let Message::Route(message) = message {
                let _ = message.of_the_table(layout);
                let _ = message.route(layout, 0);
            }
        }
        let _ = rtsock::routes(layout, bytes, 0);
        let _ = rtsock::links(layout, bytes);
    }
}

/// Writes `route` as the message that adds it on each system and reads the message back,
/// which has to give the route again. `own` is the address of the route's interface that
/// names the interface where a system names it so.
pub fn routing_message_written(route: &Route, own: Option<std::net::IpAddr>) {
    for layout in LAYOUTS {
        let bytes = rtsock::write(layout, &Request { kind: RTM_ADD, route, seq: 7, best: false, own });
        let mut read: Vec<Message> = rtsock::messages(layout, &bytes).collect();
        assert_eq!(read.len(), 1, "{route:?} was written as {} messages", read.len());
        let Some(Message::Route(message)) = read.pop() else {
            panic!("{route:?} was written as a message about something else");
        };
        assert_eq!(message.route(layout, 0).as_ref(), Some(route), "version {} of the messages", layout.version);
    }
}

/// Reads `bytes` as each of the lists in which the systems descended from BSD tell of their
/// sockets and of the files their processes have open.
#[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd"))]
pub fn socket_lists(bytes: &[u8], size: u8, local: SocketAddr, remote: SocketAddr) {
    use crate::sys::bsd::owner;

    let mut listed = owner::darwin(bytes);
    for tcp in [false, true] {
        for (socket, number) in owner::freebsd(bytes, tcp) {
            let _ = owner::freebsd_process(bytes, number);
            listed.push(socket);
        }
    }
    for (socket, number) in owner::netbsd(bytes) {
        let _ = owner::netbsd_process(bytes, number);
        listed.push(socket);
    }
    for protocol in [Protocol::Tcp, Protocol::Udp] {
        listed.extend(owner::openbsd(bytes, usize::from(size), protocol));
        let _ = owner::choose(&listed, protocol, local, remote);
    }
    // What the packet filter of each system answers when asked where a connection was
    // going, and the states OpenBSD lists.
    use crate::sys::bsd::pf;
    for layout in [&pf::DARWIN, &pf::FREEBSD, &pf::OPENBSD] {
        for v6 in [false, true] {
            let _ = layout.answer(bytes, v6);
        }
        let question = layout.question(remote, local, size, u16::from(size));
        let _ = layout.answer(&question, local.is_ipv6());
    }
    for family in [2, size] {
        let _ = pf::listed::was_going(bytes, remote, local, family);
    }
}

/// Reads `control` as the control part of a message of illumos's tables, `data` as each table
/// the library looks into, and as what the system tells of an open file and of a process.
pub fn illumos_tables(control: &[u8], level: u32, name: u32, data: &[u8], local: SocketAddr, remote: SocketAddr) {
    let _ = mib::part(control);
    let _ = procfs::socket(data);
    let _ = procfs::user(data);
    // The tables come in groups, of which the first says how long the entries of the
    // others are: the bytes are read as that one, and as one of the others behind it.
    let (first, rest) = data.split_at(data.len().min(256));
    let mut tables = Vec::new();
    // The groups of IP, TCP and UDP, each for IPv4 and for IPv6.
    for group in [260, 268, 262, 270, 263, 271] {
        tables.push(mib::Table { level: group, name: 0, data: first.to_vec() });
    }
    tables.push(mib::Table { level, name, data: rest.to_vec() });
    let _ = mib::routes(&tables);
    for protocol in [Protocol::Tcp, Protocol::Udp] {
        let _ = mib::socket(&tables, protocol, local, remote);
    }
}

/// Reads `text` as a file that keeps what was installed. A file the library wrote is read
/// as the lines it was written with.
pub fn state(text: &str) {
    let Some(lines) = crate::state::parse(text) else {
        return;
    };
    let written: Vec<String> = lines.iter().map(|line| line.join(" ")).collect();
    assert_eq!(crate::state::parse(&crate::state::text(&written)), Some(lines));
}
