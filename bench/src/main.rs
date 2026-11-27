//! How long it takes to find the process behind one TCP connection, while the host has a given
//! number of connections open: with hostnet, with netstat2 or with netsock. The connections are
//! this program's own, over the loopback interface, and the one that is asked about is the
//! last of them.
//!
//!   owner <hostnet|netstat2|netsock> <connections> [rounds]
//!
//! Prints the median, the lowest and the highest time of a lookup, in microseconds.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Instant;

/// The process that has the connection from `local` to `remote`, as each library finds it.
fn owner(library: &str, local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    match library {
        "hostnet" => hostnet::owner(hostnet::Protocol::Tcp, local, remote).expect("a lookup").and_then(|owner| owner.pid),
        "netstat2" => {
            use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, get_sockets_info};
            let sockets = get_sockets_info(AddressFamilyFlags::IPV4, ProtocolFlags::TCP).expect("a listing");
            sockets.into_iter().find_map(|socket| match &socket.protocol_socket_info {
                ProtocolSocketInfo::Tcp(tcp)
                    if SocketAddr::new(tcp.local_addr, tcp.local_port) == local && SocketAddr::new(tcp.remote_addr, tcp.remote_port) == remote =>
                {
                    socket.associated_pids.first().copied()
                }
                _ => None,
            })
        }
        "netsock" => {
            use netsock::family::AddressFamilyFlags;
            use netsock::protocol::ProtocolFlags;
            use netsock::socket::ProtocolSocketInfo;
            let sockets = netsock::iter_sockets(AddressFamilyFlags::IPV4, ProtocolFlags::TCP).expect("a listing");
            sockets.filter_map(Result::ok).find_map(|socket| match &socket.protocol_socket_info {
                ProtocolSocketInfo::Tcp(tcp)
                    if SocketAddr::new(tcp.local_addr, tcp.local_port) == local && SocketAddr::new(tcp.remote_addr, tcp.remote_port) == remote =>
                {
                    socket.processes.first().map(|process| process.pid)
                }
                _ => None,
            })
        }
        other => panic!("{other} is none of hostnet, netstat2 and netsock"),
    }
}

/// Lets the process have as many descriptors open as the system lets it.
#[cfg(unix)]
fn raise_limit() {
    // SAFETY: plain old data, filled in by the call.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: the limit is read into and written from a value of its own type.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) == 0 {
            // macOS names a limit without end and takes no number above this one.
            limit.rlim_cur = limit.rlim_max.min(65_536);
            libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit);
        }
    }
}

#[cfg(not(unix))]
fn raise_limit() {}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [library, connections, rest @ ..] = arguments.as_slice() else {
        eprintln!("usage: owner <hostnet|netstat2|netsock> <connections> [rounds]");
        std::process::exit(2);
    };
    let connections: usize = connections.parse().expect("a number of connections");
    let rounds: usize = rest.first().map_or(200, |rounds| rounds.parse().expect("a number of rounds"));
    raise_limit();

    let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let to = listener.local_addr().expect("the listener's address");
    let mut open = Vec::with_capacity(connections);
    for _ in 0..connections {
        let client = TcpStream::connect(to).expect("a connection");
        let (server, _) = listener.accept().expect("the other end");
        open.push((client, server));
    }
    let (client, _) = open.last().expect("at least one connection");
    let local = client.local_addr().expect("the connection's own address");
    let remote = client.peer_addr().expect("the connection's other address");

    let mut times = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        let found = owner(library, local, remote);
        times.push(start.elapsed());
        assert_eq!(found, Some(std::process::id()), "{library} found another process");
    }
    times.sort_unstable();
    let micros = |index: usize| times[index].as_secs_f64() * 1e6;
    println!("{library} {connections} connections: median {:.1} us, lowest {:.1} us, highest {:.1} us", micros(rounds / 2), micros(0), micros(rounds - 1));
}
