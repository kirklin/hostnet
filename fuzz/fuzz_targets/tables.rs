//! Any bytes as what illumos hands over when asked for its tables of routes and connections,
//! and as what it tells of a process and of a file the process has open: nothing panics, and
//! a table that is cut short is refused.

#![no_main]

use std::net::SocketAddr;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (Vec<u8>, u16, u8, Vec<u8>, SocketAddr, SocketAddr)| {
    let (control, level, name, data, local, remote) = input;
    hostnet::fuzzing::illumos_tables(&control, u32::from(level), u32::from(name), &data, local, remote);
});
