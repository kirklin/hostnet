//! Any bytes as the lists in which macOS, FreeBSD, NetBSD and OpenBSD tell of their sockets
//! and of the files their processes have open, searched for a socket: nothing panics.

#![no_main]

use std::net::SocketAddr;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (Vec<u8>, u8, SocketAddr, SocketAddr)| {
    let (bytes, size, local, remote) = input;
    hostnet::fuzzing::socket_lists(&bytes, size, local, remote);
});
