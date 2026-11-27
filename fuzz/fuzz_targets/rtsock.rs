//! Any bytes as what a routing socket or a listing of routing tables hands over, read as the
//! messages of every system that has such: nothing panics, whatever the bytes say of their
//! own lengths.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    hostnet::fuzzing::routing_messages(bytes);
});
