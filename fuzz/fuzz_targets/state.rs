//! Any text as the file in which an installation keeps what it put into the system: it is
//! refused or read, and what is read is what the library would have written.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    hostnet::fuzzing::state(text);
});
